use super::session::ConnectedViewer;
use super::*;

// 会话的拨号材料。重建网络端点时沿用临时身份，地址和中转可以按 Host 的最新回复替换。
pub(super) struct Link {
    // 调用本机 Host，不把 IPC 实现带进网络模块。
    pub(super) node_request: NodeRequest,
    // 要连接的远端设备身份。
    id: EndpointId,
    // 本次会话临时密钥，证明由长期设备密钥签发。
    secret: SecretKey,
    // 用户指定的首选中转组，非空时还影响失败回退策略。
    primary: Vec<RelayUrl>,
    // 打开本地端点所需的中转策略和会话证明。
    relays: net::Relays,
    // 本轮合并后的可拨直连地址。
    addrs: Vec<SocketAddr>,
    // 对端提供的中转候选，用于挑选可达线路。
    via: Vec<RelayUrl>,
    // 启动时的公共中转限制，刷新计划时继续执行。
    no_public: bool,
    // 调用方明确指定的地址，不能随着过期 Host 地址一起清除。
    explicit: Vec<SocketAddr>,
}

impl Link {
    // 消费拨号计划和首选中转，读取 options 指定的身份并保存本机回调；密钥读取或长度校验失败则终止启动。
    pub(super) fn initialize_session_identity(options: &ViewerOptions, plan: DialPlan, primary: Vec<RelayUrl>, node_request: NodeRequest) -> Result<Self> {
        // 父管道的第一行是私有屏幕授权。普通托管窗口不能占用 stdin。
        if options.private_display {
            let grant = std::io::stdin().lines().next().transpose()?.ok_or_else(|| anyhow!("missing private display grant"))?;
            ensure!(grant.parse::<EndpointId>().is_ok(), "invalid private display grant");
            *local().child_grant.lock().unwrap() = Some(grant);
        }
        // Runtime 已有设备身份。密钥丢失时直接失败，禁止在 Viewer 中另建身份。
        let mut bytes = std::fs::read(&options.key)?;
        let device = SecretKey::from_bytes(bytes.as_slice().try_into().map_err(|_| anyhow!("invalid device key length"))?);
        bytes.fill(0);
        let secret = SecretKey::generate();
        let proof = crate::ident::issue(&device, secret.public());
        let relays = net::Relays { own: plan.own, theirs: plan.via.clone(), public: plan.public, token: Some(proof), keep: false };
        Ok(Self {
            node_request,
            id: options.endpoint_id,
            secret,
            primary,
            relays,
            addrs: plan.addrs,
            via: plan.via,
            no_public: options.no_public,
            explicit: options.addr.clone(),
        })
    }
    // 从对端候选排除公共中转；若与 primary 有交集则仅保留交集，否则返回所有自建候选。
    fn own_with_primary(&self, primary: &[RelayUrl]) -> Vec<RelayUrl> {
        let own: Vec<RelayUrl> = self.via.iter().filter(|u| net::public_index(u).is_none()).cloned().collect();
        let only: Vec<RelayUrl> = own.iter().filter(|u| primary.iter().any(|p| rc_net::select::same_relay(p, u))).cloned().collect();
        if only.is_empty() { own } else { only }
    }

    /// 仅中转模式只使用对端提供的自建线路，排除公共节点并优先选择双方都支持的首选中转。
    pub(super) fn own(&self) -> Vec<RelayUrl> {
        self.own_with_primary(&self.primary)
    }

    // 返回直连地址与中转两个列表；仅中转模式必须把直连列表置空。
    fn dial_parts(&self, relay_only: bool) -> (Vec<SocketAddr>, Vec<RelayUrl>) {
        if relay_only { (Vec::new(), self.own()) } else { (self.addrs.clone(), self.via.clone()) }
    }

    // 从当前策略派生本次端点配置，不修改原计划，以便后续切回自动模式。
    fn endpoint_relays(&self, relay_only: bool) -> net::Relays {
        if relay_only { net::Relays { public: false, theirs: self.own(), ..self.relays.clone() } } else { self.relays.clone() }
    }

    // 用当前会话密钥绑定本地端点；仅中转模式同时禁用直连能力，绑定失败返回错误。
    async fn open(&self, relay_only: bool) -> Result<Endpoint> {
        net::viewer_endpoint(self.secret.clone(), &self.endpoint_relays(relay_only), !relay_only, Some(self.primary.clone())).await
    }

    // 复制 Hello 需要的会话证明。初始化时已写入 token，不应在此生成新身份。
    pub(super) fn proof(&self) -> String {
        self.relays.token.clone().expect("session proof")
    }
    // 返回是否指定了首选中转，调用方据此决定能否自动回退。
    pub(super) fn testing_relay(&self) -> bool {
        !self.primary.is_empty()
    }
}

// 尝试关闭指定端点，最多等待两秒；超时也允许上层继续清理其他资源。
pub(super) async fn close_endpoint(endpoint: &Endpoint) {
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
}

/// 普通仅中转模式失败后回退到自动选路的等待上限。
/// 指定首选中转时是在验证该线路，不使用自动回退。
pub(super) const RELAY_TRY: Duration = Duration::from_secs(10);

// 在 ep 上按 link 和 relay_only 拨号，limit 限制单次等待；phase、attempt 只为日志标记轮次。
// 返回拨号结果和同轮探路统计；网络失败也保留统计，供外层决定是否再试。
async fn dial_link(
    ep: &Endpoint,
    link: &mut Link,
    relay_only: bool,
    limit: Duration,
    trace: &ViewerTrace,
    phase: &str,
    attempt: u32,
) -> (net::DialResult, net::DialFunnel) {
    // 候选地址和中转由同一份 Link 生成。返回值同时包含连接结果和本次各阶段的计时。
    let (addrs, relays) = link.dial_parts(relay_only);
    log_effective_plan(trace, link, relay_only, &addrs, &relays);
    trace.record(|| {
        tracing::debug!(target: "dial", phase, attempt, timeout_ms = limit.as_millis(),
        direct_count = addrs.len(), relay_count = relays.len(), "Dial candidates")
    });
    let outcome = net::connect_with_fallback(ep, link.id, &addrs, &relays, &[], crate::proto::ALPN, limit, || None).await;
    let funnel = &outcome.funnel;
    // 建连成功后才有实际路径，候选列表本身不能说明最后走了哪条线路。
    let result = match &outcome.result {
        net::DialResult::Connected(conn) => {
            log_selected_route(trace, conn);
            "connected"
        }
        net::DialResult::TimedOut => "timed_out",
        net::DialResult::Failed(_) => "failed",
    };
    trace.record(|| {
        tracing::debug!(target: "dial", phase, attempt, result,
        lan = funnel.lan_v4, overlay = funnel.overlay_v4, wan = funnel.wan_v4, ipv6 = funnel.ipv6,
        relays = funnel.relay_count, warmup_ms = funnel.warmup_wait_ms, primary_ms = funnel.primary_elapsed_ms,
        total_ms = funnel.total_elapsed_ms, fallback = %funnel.fallback_reason.as_ref().map_or_else(|| "none".into(), |r| format!("{r:?}")),
        clear_timeout = funnel.clear_ip_addrs_timed_out, stale_addresses = outcome.poisoned_addrs, "Dial timing breakdown")
    });
    // 遇到失效地址只清理本次查看器的候选，避免覆盖节点并发学到的新地址。
    if outcome.poisoned_addrs {
        // 查看器持有独立的 UDP 套接字。若让本机节点仅按设备 ID 清空地址，
        // 可能同时删除本次拨号过程中由更新的 Meet 交换学到的地址。
        log!("stale direct address caused handshake abort; cleared this viewer's cached addresses");
        trace.record(|| tracing::debug!(target: "dial", removed = %socket_addresses(&link.addrs), "Cleared stale direct candidates"));
        link.addrs.clear();
    }
    (outcome.result, outcome.funnel)
}

// 管道请求会阻塞。运行中的会话在阻塞线程池中查询，避免占用控制流和媒体读取线程。
// 把 req 交给本机请求回调；超时、阻塞任务异常或 IPC 错误都折叠成 None，由上层决定是否重试。
async fn local_node_reply(request: &NodeRequest, req: String) -> Option<String> {
    let request = request.clone();
    // 外层超时限制异步调用者的等待时间。已经开始的阻塞调用仍由自身的 IPC 超时结束。
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(crate::session_log::worker(move || request(&req))),
    )
    .await
    .ok()?
    .ok()?
    .ok()
}
// 窗口和控制写任务必须使用同一队列和时钟。即使握手前已经有输入，
// 建连后仍能按原时间戳判断消息是否过期，重连时也无需换队列。
pub(super) struct ViewerInput {
    // 窗口和脚本可复制的输入发送端。
    pub control: CtrlTx,
    // 唯一的队列消费端，之后移交给控制写任务。
    pub receiver: mpsc::UnboundedReceiver<StampedMsg>,
    // 判断输入是否过期时使用的共同起点。
    pub epoch: Instant,
}

// Windows 的窗口和渲染线程在拨号时启动。其他平台先保存标题，
// 等握手返回真实尺寸后，由运行事件循环的主线程创建原生窗口。
pub(super) struct ViewerPresentation {
    #[cfg(windows)]
    // 已启动的 Windows 原生窗口句柄，窗口可能仍在创建。
    pub viewer: window::ViewerWindowHandle,
    #[cfg(windows)]
    // UI 和会话共用的窗口状态，初始流尺寸允许未知。
    pub state: Arc<WindowState>,
    #[cfg(windows)]
    // 正在探测 GPU 的渲染工作线程及其同步通道。
    pub renderer: super::decode::PreparedRenderer,
    #[cfg(not(windows))]
    // 其他平台等握手给出流尺寸再使用该标题创建窗口。
    pub title: String,
}

/// 身份与 Host 路线已准备好，尚未打开端点。只有该阶段可以发起首拨。
// 准备对象持有查询结果，只有进入下一阶段才创建运行时和网络任务。
pub(super) struct PreparedViewer<'a> {
    // 保留启动参数借用以及调用方提供的桌面能力。
    pub(super) context: ViewerContext<'a>,
    // 已生成会话身份，尚未打开网络端点。
    pub(super) link: Link,
}

/// 拨号、输入和展示资源属于同一次启动，不能与另一次拨号的结果混用。
// 等待成功后把运行时移交给首拨端点守卫；等待失败则由本阶段回收启动资源。
pub(super) struct ConnectingViewer<'a> {
    // 与本轮首拨配套的停止信号、日志和计时基准。
    context: ViewerContext<'a>,
    // 负责等待并在提前返回时取消首拨。
    dial: InitialDialTask,
    // 提前计算的首次握手显示参数。
    settings: InitialDisplaySettings,
    // 窗口可能在握手前产生输入，队列随阶段对象一起移动。
    input: ViewerInput,
    // 与网络并行准备的展示资源。
    display: PreparedDisplay,
    // 最后释放，保证前面的任务在析构时仍有执行环境。
    runtime: ViewerRuntime,
}

// 展示准备阶段的中间结果，负责将异步能力探测与首拨结果汇合。
struct PreparedDisplay {
    // 平台相关的窗口准备结果。
    presentation: ViewerPresentation,
    #[cfg(not(windows))]
    // 非 Windows 平台的独立解码探测线程。
    decoder: std::thread::JoinHandle<Result<u8>>,
}

impl PreparedDisplay {
    // 只在组装 Hello 时等待能力。Windows 直接向将要显示画面的渲染线程取结果。
    // 消费准备结果，向 timing 写入额外等待时间。窗口和能力探测结果分别返回，探测失败仍能降级。
    fn resolve_decoder(self, timing: &mut InitialDial) -> (ViewerPresentation, Result<u8>) {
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

// 先回收拨号和会话资源，再关闭窗口、恢复线程绑定，最后限时关闭 Runtime。
// 同步入口持有的执行环境。后台任务只借用运行时或复制 Handle，不能决定关闭时机。
struct ViewerRuntime {
    #[cfg(windows)]
    // Windows 窗口的绑定守卫，在移除运行时前先释放。
    window: Option<BoundWindow>,
    // 用 Option 允许析构时取走所有权，调用消费运行时的限时关闭接口。
    runtime: Option<tokio::runtime::Runtime>,
}

impl ViewerRuntime {
    // 创建两条工作线程的异步运行时，失败时不启动首拨。窗口消息循环另有自己的执行线程。
    fn start() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        Ok(Self {
            #[cfg(windows)]
            window: None,
            runtime: Some(runtime),
        })
    }

    // 返回运行时借用；只允许在析构开始前调用。
    fn get(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("runtime is only taken during drop")
    }
}

impl Drop for ViewerRuntime {
    // 先释放 Windows 绑定并请求关窗，再给异步运行时有限的退出时间。
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.window.take());
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(windows)]
// 将窗口操作句柄与当前线程的绑定范围放在一起，覆盖建窗后所有提前退出路径。
struct BoundWindow {
    // 向原生窗口发送关闭请求。
    viewer: window::ViewerWindowHandle,
    // 析构时恢复此前绑定；它不会把调用调度到 UI 线程。
    _binding: window::WindowContextGuard,
}

#[cfg(windows)]
impl Drop for BoundWindow {
    // 请求关闭后由字段析构恢复绑定，此处不阻塞等待消息循环。
    fn drop(&mut self) {
        self.viewer.close();
    }
}

impl<'a> PreparedViewer<'a> {
    // 消费已准备的 Link，返回同时持有拨号任务与展示资源的对象；展示初始化失败由局部变量清理首拨。
    pub(super) fn start_connect(self) -> Result<ConnectingViewer<'a>> {
        let Self { context, link } = self;
        // 局部变量按逆序释放。准备窗口失败时，拨号任务先取消并等待端点回收。
        let mut runtime = ViewerRuntime::start()?;
        let dial = InitialDialTask::start(runtime.get(), &context, link);
        let (settings, input, display) = context.prepare_presentation(&mut runtime)?;
        Ok(ConnectingViewer { context, dial, settings, input, display, runtime })
    }
}

impl ViewerContext<'_> {
    // 使用当前上下文准备首个 Hello 的显示配置、控制队列和解码探测；Windows 将绑定注册到 runtime。
    fn prepare_presentation(&self, runtime: &mut ViewerRuntime) -> Result<(InitialDisplaySettings, ViewerInput, PreparedDisplay)> {
        let args = self.options;
        self.trace.record(|| tracing::debug!(target: "session", view_only = args.view_only, detached = args.display.is_some(), "Preparing input queue and display resources"));
        let title = args.name.clone().unwrap_or_else(|| args.endpoint_id.fmt_short().to_string());
        #[cfg(windows)]
        let quality = crate::quality::QualitySession::at(args.key.with_file_name("quality.txt"), &args.endpoint_id.to_string(), args.fps, args.mbps);
        #[cfg(not(windows))]
        let quality = crate::quality::current();
        // 窗口与写任务共用这个时间原点，握手完成后仍可判断早期输入的年龄。
        // 窗口与后台配置同步线程共用同一 QualitySession，不依赖线程当前绑定的设备。
        let _ = quality.trace.set(self.trace.clone());
        let epoch = Instant::now();
        let (sender, receiver) = mpsc::unbounded_channel();
        let control = CtrlTx::with_scroll(sender, epoch, quality.invert_scroll_flag(), args.view_only);
        // Windows 窗口先持有发送端，唯一的接收端随 ViewerInput 交给控制写任务。
        #[cfg(windows)]
        let window_control = control.clone();
        let input = ViewerInput { control, receiver, epoch };

        #[cfg(windows)]
        let presentation = runtime.create_window(args, &title, quality, window_control, &self.trace)?;
        #[cfg(not(windows))]
        let presentation = ViewerPresentation { title };

        // 在窗口上下文内设置终端目标，确保多窗口操作落到正确设备。
        let (key, id) = (args.key.clone(), args.endpoint_id);
        let open_terminal = self.desktop.open_terminal;
        let _ = local().terminal.set(Box::new(move || open_terminal(&key, id)));
        emit_event(ViewEvent::Connecting);
        configure_viewer_window(args, self.desktop.viewer_command).inspect_err(|e| self.trace.failure("window_config", e))?;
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
        self.trace.record(|| tracing::info!(target: "window", window_thread = cfg!(windows), "Input queue ready, decoder probe started"));
        Ok((settings, input, display))
    }
}

#[cfg(windows)]
impl ViewerRuntime {
    // 根据参数、标题、画质和输入发送端创建 Windows 占位窗口；返回可与网络并行初始化的展示对象。
    fn create_window(
        &mut self,
        args: &ViewerOptions,
        title: &str,
        quality: Arc<crate::quality::QualitySession>,
        control: CtrlTx,
        trace: &ViewerTrace,
    ) -> Result<ViewerPresentation> {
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
        // 先绑定再启动 GPU 探测。守卫随首拨、握手和运行阶段转移，所有提前返回共用清理路径。
        self.window = Some(BoundWindow { viewer: viewer.clone(), _binding: viewer.bind() });
        let renderer = super::decode::PreparedRenderer::start(viewer.clone(), None, None)
            .inspect_err(|e| trace.failure("renderer_start", e))?;
        Ok(ViewerPresentation { viewer, state, renderer })
    }
}

// 首拨任务交还端点后，由同步调用方兜底清理。服务交接后的新端点由会话负责。
pub(super) struct InitialEndpoint {
    // 保留首次端点的清理权；切线后活动端点可能已是另一个实例。
    endpoint: Endpoint,
    // 保持执行环境存活，供阻塞等待异步关闭时使用。
    runtime: ViewerRuntime,
}

impl InitialEndpoint {
    // 向握手和会话借出同一个运行时，不另建线程池。
    pub(super) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.get()
    }
}

impl Drop for InitialEndpoint {
    // 兜底关闭尚未释放的首拨端点，切线或正常退出已关闭时跳过。
    fn drop(&mut self) {
        if !self.endpoint.is_closed() {
            self.runtime().block_on(close_endpoint(&self.endpoint));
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
struct InitialDisplaySettings {
    // 根据当前屏幕和用户偏好计算的编码请求。
    quality: crate::proto::Quality,
    // 本窗口要求查看的显示器及加入方式。
    display: crate::proto::VdisplayHello,
    // 主窗口代为恢复的虚拟显示器列表，分屏不重复申请。
    restore: Vec<crate::proto::VdisplaySpec>,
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

// 首拨结果和耗时来自同一次网络连接。
struct DialAttempt {
    // 本次首拨是否已经执行过补拨。
    retried: bool,
    // 首轮开始时间，计算耗时时包含刷新计划和补拨。
    started_at: Instant,
    // outcome 表示是否连通，funnel 记录同一次拨号的各阶段统计，两者在重试后一起替换。
    outcome: net::DialResult,
    funnel: net::DialFunnel,
}

// 成功取到任务结果仍需检查 DialAttempt 内部的网络结果。
type InitialDialResult = Result<(Route, DialAttempt)>;

// 同步窗口线程持有首拨任务。成功后由会话接管端点，
// 窗口提前退出则由 Drop 通知任务停止，并回收可能已完成的结果。
struct InitialDialTask {
    // 同步线程通过此句柄等待任务退出。
    runtime: tokio::runtime::Handle,
    // 后台任务成功时把线路所有权一起交回。
    task: tokio::task::JoinHandle<InitialDialResult>,
    // 正常等待结束后取走发送端，避免析构时重复等待。
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl InitialDialTask {
    // 在 stop 允许的范围内等待任务，区分任务本身异常和拨号业务失败。
    fn wait(&mut self, stop: &watch::Receiver<bool>) -> InitialDialResult {
        // while_open 返回取消错误时保留 cancel。任务已返回时必须先解除清理，避免重复等待。
        let result = self.runtime.block_on(while_open(stop, None, &mut self.task))?;
        // 任务已经被等待过，取走取消发送端让析构函数跳过二次等待，包括任务返回错误的情况。
        self.cancel.take();
        result.map_err(|e| anyhow!("initial dial task failed: {e}"))?
    }
}

impl Drop for InitialDialTask {
    // 仅在调用方未完成正常等待时发取消信号，并处理取消与成功同时发生的情况。
    fn drop(&mut self) {
        let Some(cancel) = self.cancel.take() else { return };
        // 析构时先通知取消，再等待任务交还资源。不能仅丢弃 JoinHandle，否则任务仍可能继续运行。
        let _ = cancel.send(());
        // 如果拨号恰好先完成，任务已交出端点，由当前线程补做清理。
        if let Ok(Ok((route, _))) = self.runtime.block_on(&mut self.task) {
            self.runtime.block_on(close_endpoint(&route.ep));
        }
    }
}

// 只记录中转主机和端口。URL 可能包含凭据、证书参数及路径，不能直接格式化。
// 将中转 URL 缩减为可记录的主机和端口，缺少主机时使用占位名称。
fn relay_address(url: &RelayUrl) -> String {
    let host = url.host_str().unwrap_or("unknown");
    match url.port_or_known_default() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

// 把直连地址按原次序格式化为诊断列表，不发起探测。
fn socket_addresses(addrs: &[SocketAddr]) -> String {
    format!("[{}]", addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

// 对每个中转先去掉敏感字段，再拼成用于日志的列表。
fn relay_addresses(relays: &[RelayUrl]) -> String {
    format!("[{}]", relays.iter().map(relay_address).collect::<Vec<_>>().join(", "))
}

// 这里记录的是交给底层拨号器的候选。QUIC 会并行探路，不能把未选中的地址一概当作失败。
// 按本轮实际传入的 direct 和 relays 记录策略与候选，供首拨和重拨对比。
fn log_effective_plan(trace: &ViewerTrace, link: &Link, relay_only: bool, direct: &[SocketAddr], relays: &[RelayUrl]) {
    if !trace.enabled(tracing::Level::DEBUG) {
        return;
    }
    trace.record(|| {
        tracing::debug!(target: "dial", plan_source = "runtime",
            relay_only, no_public = link.no_public, public_allowed = link.endpoint_relays(relay_only).public,
            direct = %socket_addresses(direct), relays = %relay_addresses(relays),
            own = %relay_addresses(&link.relays.own), primary = %relay_addresses(&link.primary), "Effective connection plan");
        for (index, addr) in link.addrs.iter().enumerate() {
            let action = if relay_only { "skip_relay_only" } else { "submit" };
            tracing::debug!(target: "dial", index, address = %addr, action, "Direct candidate");
        }
        for (index, relay) in link.via.iter().enumerate() {
            let public = net::public_index(relay).is_some();
            let action = if relays.contains(relay) {
                "submit"
            } else if public {
                "skip_public"
            } else {
                "skip_non_primary"
            };
            tracing::debug!(target: "dial", index, address = %relay_address(relay), public, action, "Relay candidate");
        }
    });
}

// 选路只读取已选路径的类型和脱敏地址，不把底层路径描述或完整 URL 写入会话文件。
// 读取 conn 当前选中路径及往返时间，作为连接建立时的快照写入 trace。
pub(super) fn log_selected_route(trace: &ViewerTrace, conn: &Connection) {
    if !trace.enabled(tracing::Level::DEBUG) {
        return;
    }
    for path in conn.paths().iter().filter(|p| p.is_selected()) {
        trace.record(|| match path.remote_addr() {
            iroh::TransportAddr::Ip(addr) => {
                tracing::debug!(target: "route", transport = "direct", address = %addr, "Selected connection route")
            }
            iroh::TransportAddr::Relay(url) => {
                tracing::debug!(target: "route", transport = "relay", address = %relay_address(url), "Selected connection route")
            }
            _ => (),
        });
    }
}

impl InitialDialTask {
    // 在指定运行时启动绑定与拨号，任务取得 link 所有权；同步返回带取消能力的等待句柄。
    fn start(runtime: &tokio::runtime::Runtime, context: &ViewerContext<'_>, link: Link) -> Self {
        let args = context.options;
        let trace = context.trace.clone();
        // 仅在存在自建中转候选时采用设备记忆的仅中转选项。
        let relay_only = !link.own().is_empty() && crate::quality::load(&args.key.with_file_name("quality.txt"), &args.endpoint_id.to_string()).is_some_and(|choice| choice.relay_only);

        // 一个取消信号同时覆盖端点绑定和实际拨号，发送端由 InitialDialTask 持有。
        let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(crate::session_log::task(async move {
            trace.record(|| tracing::debug!(target: "task", "Initial dial task started"));
            let bind_start = Instant::now();
            trace.record(|| tracing::debug!(target: "dial", relay_only, "Preparing dial endpoint"));
            // 第一次选择借用接收端，以便绑定成功之后仍能在第二次选择中监听同一信号。
            let endpoint = tokio::select! {
                _ = &mut cancelled => bail!(ViewerClosed),
                endpoint = link.open(relay_only) => endpoint?,
            };
            trace.record(|| tracing::info!(target: "dial", elapsed_ms = bind_start.elapsed().as_millis(), "Endpoint ready"));
            let mut route = Route { link, ep: endpoint, relay_only };
            // 取消覆盖首次拨号、刷新 Host 以及换端点后的重拨，始终回收最后一个端点。
            let result = tokio::select! {
                biased;
                _ = cancelled => Err(anyhow!(ViewerClosed)),
                result = dial_initial_route(&mut route, &trace) => result,
            };
            match result {
                Ok(attempt) => Ok((route, attempt)),
                Err(error) => {
                    close_endpoint(&route.ep).await;
                    Err(error)
                }
            }
        }));
        Self { runtime: runtime.handle().clone(), task, cancel: Some(cancel) }
    }
}

// 首拨只补一次。指定中转测试不允许绕过指定线路，普通中转失败则恢复自动选路。
// 允许时刷新计划并补拨一次，返回最后一轮结果及跨轮起始时间；刷新失败直接上抛。
async fn dial_initial_route(route: &mut Route, trace: &ViewerTrace) -> Result<DialAttempt> {
    let started_at = Instant::now();
    let fallback = route.relay_only && !route.link.testing_relay();
    let limit = if fallback { RELAY_TRY } else { Duration::from_secs(15) };
    trace.record(|| tracing::info!(target: "dial", relay_only = route.relay_only, timeout_ms = limit.as_millis(), "Starting initial dial"));
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, route.relay_only, limit, trace, "initial", 1).await;
    // 首轮成功无需刷新；指定中转测试也不能用自动线路的成功掩盖测试失败。
    if matches!(outcome, net::DialResult::Connected(_)) || (route.relay_only && !fallback) {
        return Ok(DialAttempt { started_at, outcome, funnel, retried: false });
    }
    trace.record(|| tracing::warn!(target: "dial", fallback, "Initial dial failed, refreshing Host plan"));
    // 新计划仍从启动参数合并显式地址和公共中转限制，禁止沿用已失效的 Host 候选。
    route.refresh_candidates(false, trace, "initial_retry").await?;
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, false, Duration::from_secs(10), trace, "retry", 2).await;
    Ok(DialAttempt { started_at, outcome, funnel, retried: true })
}

// 消费底层结果，成功交还连接，失败转换成适合展示的错误。
fn connection_from_dial_result(outcome: net::DialResult) -> Result<Connection> {
    let no_answer = tr(
        "连不上对方：没有回应（对方没开机、没联网、睡着了，或者找不到通路）",
        "Cannot connect: no response (remote PC is off, offline, asleep, or unreachable)",
    );
    // 把底层握手超时和外层拨号超时统一显示为无回应，其他错误保留具体原因。
    match outcome {
        net::DialResult::Connected(conn) => Ok(conn),
        // 底层握手超时可能包在多层错误中，用完整错误链识别；外层超时则有独立的 TimedOut 分支。
        net::DialResult::Failed(e) if format!("{e:#}").contains("timed out") => Err(anyhow!(no_answer)),
        net::DialResult::Failed(e) => Err(anyhow!("{}{e:#}", tr("连不上对方：", "Cannot connect: "))),
        net::DialResult::TimedOut => Err(anyhow!(no_answer)),
    }
}

// 把解码、输入和窗口能力合并为协议位掩码。某项能力不可用时只去掉对应的位。
// 以目标窗口角色和探测结果计算 Hello 能力位；不因单项硬件能力缺失而终止会话。
fn initial_hello_capabilities(args: &ViewerOptions, hevc_caps: Result<u8>) -> u8 {
    // 探测失败只回退到 H.264。其余能力按只读权限、主窗口或分离窗口角色分别声明。
    // CAN_NO_WINDOWS 告知主机无需发送应用窗口列表和缩略图。只读会话不请求相对鼠标和锁定键同步。
    // 分离窗口只声明分屏角色。主窗口支持私有分离窗口，且仅在可控制时声明虚拟屏幕记忆能力。
    let caps = match hevc_caps {
        Ok(caps) => caps,
        Err(e) => {
            log!("no HEVC decoding here ({e:#}); asking for H.264");
            0
        }
    } | crate::proto::CAN_NO_WINDOWS
        | if args.view_only { 0 } else { crate::proto::CAN_RELATIVE_MOUSE | crate::proto::CAN_LOCK_KEYS }
        | if args.display.is_some() {
            crate::proto::CAN_DETACHED_DISPLAY
        } else {
            crate::proto::CAN_PRIVATE_POPOUT | if args.view_only { 0 } else { crate::proto::CAN_VDISPLAY_MEMORY }
        };
    // Linux 仅在原生 X11 且支持 XKB 时同步锁定键，其他环境清除这一位并保留其余能力。
    #[cfg(target_os = "linux")]
    let caps = if crate::x11::viewer_lock_keys_supported() != 0 { caps } else { caps & !crate::proto::CAN_LOCK_KEYS };
    caps
}

impl<'a> ConnectingViewer<'a> {
    // 等待首拨任务交还线路和结果，再将当前阶段消费为可进入握手的 ConnectedViewer。
    pub(super) fn wait_for_connect(mut self) -> Result<ConnectedViewer<'a>> {
        let (route, attempt) = self.dial.wait(&self.context.desktop.stop)
            .inspect_err(|e| self.context.trace.failure("initial_dial_task", e))?;
        self.after_connect(route, attempt)
    }

    // 首拨结果只在此处与当前窗口的解码能力汇合。成功返回时已经具备发送 Hello 的全部资源。
    // 用配套的 route 和 attempt 生成首次连接对象，网络未连通时不再阻塞等待 GPU 能力。
    fn after_connect(self, route: Route, attempt: DialAttempt) -> Result<ConnectedViewer<'a>> {
        // 先接管端点，后取出展示资源。首拨失败时先释放渲染准备对象，再解绑窗口并停运行时。
        let endpoint = InitialEndpoint { runtime: self.runtime, endpoint: route.ep.clone() };
        let Self { context, settings, input, display, .. } = self;
        let (args, trace) = (context.options, &context.trace);
        let DialAttempt { retried, started_at: dial_start, outcome, funnel } = attempt;
        // 最终仍未连通时直接返回，不再等待解码线程或发送 Hello。
        let conn = connection_from_dial_result(outcome).inspect_err(|e| trace.failure("quic_connect", e))?;
        // 拨号耗时从发起 QUIC 请求算起，排除端点准备时间。
        let connected_at = Instant::now();
        let dial_ms = connected_at.duration_since(dial_start).as_millis() as u64;
        // 记录握手前的路径快照；首帧显示时会再次取样，两者可能因 QUIC 路径迁移而不同。
        let (init_path, _, init_rtt_ms) = net::selected_path(&conn);
        trace.record(|| {
            tracing::info!(target: "dial", path = path_kind_code(init_path), rtt_ms = %format_rtt_wire(init_path, init_rtt_ms),
            elapsed_ms = dial_ms, retried, "QUIC connection established")
        });
        // t_start 是窗口启动时间，dial_at 是首拨起点。
        let mut initial_dial = InitialDial {
            dial_at: dial_start,
            capability_wait: Duration::ZERO,
            t_start: context.started_at,
            dial_ms,
            connected_at,
            init_path,
            init_rtt_ms,
            funnel,
            retried,
        };

        // 现在才等待解码能力，探测与网络并行的部分不计入额外等待时间。
        let (presentation, hevc_caps) = display.resolve_decoder(&mut initial_dial);
        if hevc_caps.is_err() {
            trace.record(|| tracing::warn!(target: "render", "Decoder probe failed, falling back to H.264"));
        }
        let caps = initial_hello_capabilities(args, hevc_caps);
        trace.record(
            || tracing::debug!(target: "handshake", caps, wait_ms = initial_dial.capability_wait.as_millis(), "Handshake capabilities ready"),
        );
        // 将会话公钥的设备证明和窗口能力装入同一条 Hello。
        trace.record(|| tracing::debug!(target: "handshake", primary = args.display.is_none(), view_only = args.view_only,
            fps = settings.quality.fps, auto_fps = settings.quality.auto_fps, max_kbps = settings.quality.kbps, short_side = settings.quality.short,
            yuv444 = settings.quality.yuv444, hevc = caps & CAN_HEVC != 0, hevc444 = caps & CAN_HEVC444 != 0, "Preparing Desktop Hello"));
        let hello = desktop_hello(caps, route.link.proof(), settings.quality, settings.display, settings.restore);
        // 日志记录的是 QUIC 建连时刻的路径和往返延迟，此时尚未确认主机接受了桌面请求。
        log!(
            "viewer startup: QUIC connected in {dial_ms} ms via {} (rtt {}), funnel: [{}]",
            net::path_label(init_path),
            format_rtt_log(init_path, init_rtt_ms),
            format_dial_funnel(&initial_dial.funnel, retried)
        );
        // 连接、首个握手请求和统计必须来自同一次拨号。
        Ok(ConnectedViewer {
            endpoint,
            context,
            route,
            conn,
            initial_dial,
            first_hello: hello,
            caps,
            input,
            presentation,
        })
    }
}

/// 当前线路及其端点。切线时复用会话身份，先关闭旧端点再打开新端点。
pub(super) struct Route {
    // 包含不随线路更换的身份和可刷新的地址集合。
    pub(super) link: Link,
    // 当前模式绑定的本地端点，切线时由本对象替换。
    pub(super) ep: Endpoint,
    // 实际端点采用的线路模式，切换成功后才更新。
    pub(super) relay_only: bool,
}

impl Route {
    /// 只走中转时不探测直连。
    // 只有允许直连且启用公共中转时才返回暂停探测所需的端点和连接副本。
    pub(super) fn public_pause_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only && self.link.relays.public).then(|| (self.ep.clone(), conn.clone()))
    }

    /// 自动模式返回用于热迁移的句柄；强制中转时不启动局域网升级。
    pub(super) fn lan_upgrade_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only).then(|| (self.ep.clone(), conn.clone()))
    }

    /// 切换到指定模式前先关闭旧端点，避免同一会话密钥重复上线；失败后由调用方决定如何回退。
    pub(super) async fn switch(&mut self, relay_only: bool) -> Result<()> {
        close_endpoint(&self.ep).await;
        self.ep = self.link.open(relay_only).await?;
        self.relay_only = relay_only;
        Ok(())
    }

    // 复用当前线路执行有时限的拨号，只交还连接结果，探路详情在内部记录。
    pub(super) async fn dial(&mut self, limit: Duration, trace: &ViewerTrace, phase: &str, attempt: u32) -> net::DialResult {
        dial_link(&self.ep, &mut self.link, self.relay_only, limit, trace, phase, attempt).await.0
    }

    // 保持当前线路模式并重新查询本机 Host，reason 用来标记触发刷新的原因。
    pub(super) async fn refresh_from_node(&mut self, trace: &ViewerTrace, reason: &str) -> Result<()> {
        self.refresh_candidates(self.relay_only, trace, reason).await
    }

    // 重算候选并按需重建端点；仅 IP 地址变化时清理旧地址，避免不必要的端点切换。
    async fn refresh_candidates(&mut self, relay_only: bool, trace: &ViewerTrace, reason: &str) -> Result<()> {
        let raw = local_node_reply(&self.link.node_request, format!("dial\t{}", self.link.id)).await.ok_or_else(|| anyhow!("Host unavailable"))?;
        let plan = DialPlan::parse(&raw, &self.link.explicit, self.link.no_public)?;
        // 上一次重建失败后即使计划相同，也必须重新打开已关闭的端点。
        let rebuild = self.ep.is_closed() || self.relay_only != relay_only || self.link.relays.public != plan.public
            || self.link.relays.own != plan.own || self.link.via != plan.via;
        if !rebuild {
            self.ep.clear_ip_addrs(self.link.id).await;
        }
        self.link.addrs = plan.addrs;
        self.link.via = plan.via.clone();
        self.link.relays.theirs = plan.via;
        self.link.relays.own = plan.own;
        self.link.relays.public = plan.public;
        trace.record(|| tracing::debug!(target: "node", reason, rebuild, "Refreshed Host plan"));
        if rebuild {
            self.switch(relay_only).await?;
        }
        Ok(())
    }
}

mod probes;
pub(super) use probes::{watch_lan_upgrade, watch_public_pause};

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::{RelayMode, presets};

    #[test]
    // 验证握手前提前返回仍会关闭本地端点，测试使用回环地址。
    fn dropping_initial_endpoint_before_session_closes_it() -> Result<()> {
        let runtime = ViewerRuntime::start()?;
        let endpoint = runtime.get().block_on(async {
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")?
                .bind()
                .await
                .map_err(anyhow::Error::from)
        })?;
        // 保留另一份句柄，确认提前返回时主动关闭了端点，而非等待最后一个句柄析构。
        let guard = InitialEndpoint { runtime, endpoint: endpoint.clone() };
        assert!(!endpoint.is_closed());
        drop(guard);
        assert!(endpoint.is_closed());
        Ok(())
    }
}
