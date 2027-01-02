//! 拨号期间准备输入队列、原生窗口和解码能力，等待首拨成功后再汇合。

use super::*;

// 使用当前上下文准备首个 Hello 的显示配置、控制队列和解码探测；Windows 将绑定注册到 runtime。
pub(super) fn prepare_presentation(
    context: &StartupContext<'_>,
    runtime: &mut ViewerRuntime,
) -> Result<(InitialDisplaySettings, ViewerInput, PreparedDisplay)> {
    let args = context.options;
    context.trace.record(|| tracing::debug!(target: "session", view_only = args.view_only, detached = args.display.is_some(), "Preparing input queue and display resources"));
    let title = args.name.clone().unwrap_or_else(|| args.endpoint_id.fmt_short().to_string());
    #[cfg(windows)]
    let quality = crate::quality::QualitySession::at(args.key.with_file_name("quality.txt"), &args.endpoint_id.to_string(), args.fps, args.mbps);
    #[cfg(not(windows))]
    let quality = crate::quality::current();
    // 窗口与写任务共用这个时间原点，握手完成后仍可判断早期输入的年龄。
    // 窗口与后台配置同步线程共用同一 QualitySession，不依赖线程当前绑定的设备。
    let _ = quality.trace.set(context.trace.clone());
    let epoch = Instant::now();
    let (sender, receiver) = mpsc::unbounded_channel();
    let control = CtrlTx::with_scroll(sender, epoch, quality.invert_scroll_flag(), args.view_only);
    // Windows 窗口先持有发送端，唯一的接收端随 ViewerInput 交给控制写任务。
    #[cfg(windows)]
    let window_control = control.clone();
    let input = ViewerInput { control, receiver, epoch };

    #[cfg(windows)]
    let presentation = ViewerPresentation::create_window(runtime, args, &title, quality, window_control, &context.trace)?;
    #[cfg(not(windows))]
    let presentation = ViewerPresentation { title };

    // 在窗口上下文内设置终端目标，确保多窗口操作落到正确设备。
    let (key, id) = (args.key.clone(), args.endpoint_id);
    let open_terminal = context.desktop.open_terminal;
    let _ = local().terminal.set(Box::new(move || open_terminal(&key, id)));
    emit_event(ViewEvent::Connecting);
    configure_viewer_window(args, context.desktop.viewer_command).inspect_err(|e| context.trace.failure("window_config", e))?;
    // 先应用父窗口和分屏约束，再计算首次 Hello 的显示配置。
    let settings = prepare_initial_display_settings(args);
    let display = PreparedDisplay {
        presentation,
        #[cfg(not(windows))]
        decoder: std::thread::spawn(crate::session_log::worker(|| {
            let _ = CAN_HEVC444;
            render::hevc_caps()
        })),
    };
    // 此时网络任务可能已完成，也可能仍在绑定。统一在 wait_for_connect 中等待，避免分平台重复拨号。
    context.trace.record(|| tracing::info!(target: "window", window_thread = cfg!(windows), "Input queue ready, decoder probe started"));
    Ok((settings, input, display))
}

// 窗口和控制写任务必须使用同一队列和时钟。即使握手前已经有输入，
// 建连后仍能按原时间戳判断消息是否过期，重连时也无需换队列。
pub(in crate::viewer_node) struct ViewerInput {
    // 窗口和脚本可复制的输入发送端。
    pub control: CtrlTx,
    // 唯一的队列消费端，之后移交给控制写任务。
    pub receiver: mpsc::UnboundedReceiver<StampedMsg>,
    // 判断输入是否过期时使用的共同起点。
    pub epoch: Instant,
}

// Windows 的窗口和渲染线程在拨号时启动。其他平台先保存标题，
// 等握手返回真实尺寸后，由运行事件循环的主线程创建原生窗口。
pub(in crate::viewer_node) struct ViewerPresentation {
    #[cfg(windows)]
    // 已启动的 Windows 原生窗口句柄，窗口可能仍在创建。
    pub viewer: window::ViewerWindowHandle,
    #[cfg(windows)]
    // UI 和会话共用的窗口状态，初始流尺寸允许未知。
    pub state: Arc<WindowState>,
    #[cfg(windows)]
    // 正在探测 GPU 的渲染工作线程及其同步通道。
    pub renderer: video::PreparedRenderer,
    #[cfg(not(windows))]
    // 其他平台等握手给出流尺寸再使用该标题创建窗口。
    pub title: String,
}

#[cfg(windows)]
impl ViewerPresentation {
    // 根据参数、标题、画质和输入发送端创建 Windows 占位窗口；返回可与网络并行初始化的展示对象。
    fn create_window(
        runtime: &mut ViewerRuntime,
        args: &ViewerOptions,
        title: &str,
        quality: Arc<crate::quality::QualitySession>,
        control: CtrlTx,
        trace: &ViewerTrace,
    ) -> Result<Self> {
        // 远端尺寸尚未返回，先以零尺寸初始化输入状态；只读窗口不开放控制。
        let state = WindowState::new(control, (0, 0), !args.view_only, false);

        let key = &args.key;
        let instance = window::current_instance();
        let audio = crate::audio::config::AudioSession::at(key.with_file_name("audio.txt"), &args.endpoint_id.to_string());
        // 960×540 是启动占位尺寸。初始化回调在该窗口实例中绑定快捷键和父子关系。
        let viewer = window::create_instance(instance, state.clone(), quality, audio, title, (960, 540), false, || {
            window::init_hotkeys(key);
            bind_window_display(args);
        })
        .inspect_err(|e| trace.failure("window_create", e))?;
        runtime.bind_window(&viewer);
        let renderer = video::PreparedRenderer::start(viewer.clone(), None, None)
            .inspect_err(|e| trace.failure("renderer_start", e))?;
        Ok(Self { viewer, state, renderer })
    }
}

// 展示准备阶段的中间结果，负责将异步能力探测与首拨结果汇合。
pub(super) struct PreparedDisplay {
    // 平台相关的窗口准备结果。
    presentation: ViewerPresentation,
    #[cfg(not(windows))]
    // 非 Windows 平台的独立解码探测线程。
    decoder: std::thread::JoinHandle<Result<u8>>,
}

impl PreparedDisplay {
    // 只在组装 Hello 时等待能力。Windows 直接向将要显示画面的渲染线程取结果。
    // 消费准备结果，向 timing 写入额外等待时间。窗口和能力探测结果分别返回，探测失败仍能降级。
    pub(super) fn resolve_decoder(self, timing: &mut InitialDial) -> (ViewerPresentation, Result<u8>) {
        #[cfg(windows)]
        {
            let mut presentation = self.presentation;
            let (caps, waited) = presentation.renderer.caps();
            timing.capability_wait = waited;
            (presentation, caps)
        }
        #[cfg(not(windows))]
        {
            // 只统计到达同步点之后仍需等待的时间，线程此前与网络并行的耗时不重复计算。
            let wait_at = Instant::now();
            let waiting = !self.decoder.is_finished();
            let caps = self.decoder.join().unwrap_or_else(|_| Err(anyhow!("HEVC probe panicked")));
            if waiting {
                timing.capability_wait = wait_at.elapsed();
            }
            (self.presentation, caps)
        }
    }
}

// 将父窗口和可选目标屏幕写入平台窗口状态，分屏按稳定标识定位。
fn bind_window_display(args: &ViewerOptions) {
    window::set_parent(args.parent.unwrap_or_default());
    if let Some(display) = &args.display {
        window::set_detached(display);
    }
}

// 区分当前窗口要绑定的屏幕和主窗口要保存的分离参数，确保后续窗口沿用相同的连接策略。
// 根据 args 启用授权读取或注册分屏命令构造器；启动管道失败时返回错误。
fn configure_viewer_window(args: &ViewerOptions, viewer_command: ViewerCommand) -> Result<()> {
    if args.popout_pipe {
        crate::popout_link::start_reader()?;
    }
    // Windows 必须在原生窗口创建前完成绑定，其他平台在此绑定即可。
    #[cfg(not(windows))]
    bind_window_display(args);
    if args.display.is_none() {
        // 只在首次设置时保存参数。这里记录的是启动配置，实际端点和连接由每次拨号单独管理。
        let _ = local().spec.set(Arc::new(DetachSpec {
            viewer_command,
            device: args.endpoint_id.to_string(),
            viewer_log: args.viewer_log,
            device_code: args.device_code.clone(),
            key: args.key.clone(),
            addr: args.addr.clone(),
            no_public: args.no_public,
            read_only: args.view_only,
        }));
    }
    Ok(())
}

// 首次 Hello 的显示参数快照。display 描述本窗口希望使用的屏幕，restore 是设备要恢复的虚拟屏幕列表。
// 首次 Hello 使用的显示配置快照，重连时按最新偏好重新计算。
pub(super) struct InitialDisplaySettings {
    // 根据当前屏幕和用户偏好计算的编码请求。
    pub(super) quality: crate::proto::Quality,
    // 本窗口要求查看的显示器及加入方式。
    pub(super) display: crate::proto::VdisplayHello,
    // 主窗口代为恢复的虚拟显示器列表，分屏不重复申请。
    pub(super) restore: Vec<crate::proto::VdisplaySpec>,
}

// 按设备初始化共享配置，再读取首次握手所需的画质和屏幕。
// 从设备参数构造首次显示配置，并启动对应平台需要的偏好监听。
fn prepare_initial_display_settings(args: &ViewerOptions) -> InitialDisplaySettings {
    // 每个窗口都跟随同一设备的画质选择。
    let id = args.endpoint_id.to_string();
    // Windows 创建窗口时已绑定独立的音频会话。其他平台由主窗口加载音频设置。
    #[cfg(not(windows))]
    if args.display.is_none() {
        crate::audio::config::start_at(args.key.with_file_name("audio.txt"), &id);
    }
    // 主窗口和分离窗口都监听同一设备的配置变化，避免各窗口独立维护画质。
    crate::quality::follow_shared(id.clone());
    // 首拨在后台进行时准备首次 Hello 的画质和显示配置。只有主窗口负责恢复设备的虚拟屏幕列表。
    let primary = args.display.is_none();
    let quality = crate::quality::choice().quality(crate::quality::screen());
    // 最后一个参数 rejoin 为 false，表示首次加入。若窗口已固定屏幕，优先使用该屏幕。
    let display = hello_vdisplay(&id, args.view_only, false);
    let restore = if primary { crate::quality::restore_vdisplays(&id, args.view_only) } else { Vec::new() };
    InitialDisplaySettings { quality, display, restore }
}
