//! 首拨的三个阶段依次消费前一阶段的资源，只有 ConnectedViewer 能开始桌面握手。

use super::session::SessionResources;
use super::*;

/// 首拨任务和主线程共用的启动环境。借用已校验的参数，窗口回调不进入后台会话。
// 生命周期参数只约束借用的启动选项，身份和网络资源由后续阶段接管。
pub(in crate::viewer_node) struct StartupContext<'a> {
    // 借用入口参数，避免在首拨和窗口准备之间复制整份配置。
    pub options: &'a ViewerOptions,
    // 仅启动阶段需要的桌面回调及退出监听端。
    pub desktop: ViewerDesktop,
    // 不同线程记录到同一份会话日志。
    pub trace: ViewerTrace,
    // 启动计时基准，用于区分总耗时与纯网络耗时。
    pub started_at: Instant,
}

/// 身份与 Host 路线已准备好，尚未打开端点。只有该阶段可以发起首拨。
// 准备对象持有查询结果，只有进入下一阶段才创建运行时和网络任务。
pub(in crate::viewer_node) struct PreparedViewer<'a> {
    // 保留启动参数借用以及调用方提供的桌面能力。
    pub(in crate::viewer_node) context: StartupContext<'a>,
    // 已生成会话身份，尚未打开网络端点。
    pub(in crate::viewer_node) link: Link,
}

impl<'a> PreparedViewer<'a> {
    // 消费已准备的 Link，返回同时持有拨号任务与展示资源的对象；展示初始化失败由局部变量清理首拨。
    pub(in crate::viewer_node) fn start_connect(self) -> Result<ConnectingViewer<'a>> {
        let Self { context, link } = self;
        // 局部变量按逆序释放。准备窗口失败时，拨号任务先取消并等待端点回收。
        let mut runtime = ViewerRuntime::start()?;
        let dial = InitialDialTask::start(runtime.get(), &context, link);
        let (settings, input, display) = presentation::prepare_presentation(&context, &mut runtime)?;
        Ok(ConnectingViewer { context, dial, settings, input, display, runtime })
    }
}

/// 拨号、输入和展示资源属于同一次启动，不能与另一次拨号的结果混用。
// 等待成功后把运行时移交给首拨端点守卫；等待失败则由本阶段回收启动资源。
pub(in crate::viewer_node) struct ConnectingViewer<'a> {
    // 与本轮首拨配套的停止信号、日志和计时基准。
    context: StartupContext<'a>,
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

impl<'a> ConnectingViewer<'a> {
    // 等待首拨任务交还线路和结果，再将当前阶段消费为可进入握手的 ConnectedViewer。
    pub(in crate::viewer_node) fn wait_for_connect(mut self) -> Result<ConnectedViewer<'a>> {
        let (route, attempt) = self.dial.wait(&self.context.desktop.stop)
            .inspect_err(|e| self.context.trace.failure("initial_dial_task", e))?;
        self.after_connect(route, attempt)
    }

    // 首拨结果只在此处与当前窗口的解码能力汇合。成功返回时已经具备发送 Hello 的全部资源。
    // 用配套的 route 和 attempt 生成首次连接对象，网络未连通时不再阻塞等待 GPU 能力。
    fn after_connect(self, route: Route, attempt: DialAttempt) -> Result<ConnectedViewer<'a>> {
        // 先接管端点，后取出展示资源。首拨失败时先释放渲染准备对象，再解绑窗口并停运行时。
        let endpoint = InitialEndpointGuard::new(self.runtime, &route.ep);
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

// 只交接一次首次连接和待发送的桌面握手消息。
// QUIC 已经连通，但主机尚未接受桌面请求。只有 before_handshake 能把这组资源移交给握手阶段。
pub(in crate::viewer_node) struct ConnectedViewer<'a> {
    // 入口借出的参数和本次启动环境。
    context: StartupContext<'a>,
    // 首拨后实际使用的线路，服务交接时允许替换。
    route: Route,
    // 本轮 QUIC 连接，尚未取得控制读写流。
    conn: Connection,
    // 首拨路径和分阶段计时，后续重连不覆盖。
    initial_dial: InitialDial,
    // 按首拨解码能力预制的握手消息，首次发送时消费。
    first_hello: Msg,
    // 协议能力掩码，后续可由渲染器收紧。
    caps: u8,
    // 早期输入和时间基准，由唯一写任务接管。
    input: ViewerInput,
    // Windows 已有占位窗口，其他平台保留建窗参数。
    presentation: ViewerPresentation,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    endpoint: InitialEndpointGuard,
}

impl<'a> ConnectedViewer<'a> {
    // 消费已连通对象，初始化共享状态、控制写任务和线路事件通道；返回可执行握手的独占对象。
    pub(in crate::viewer_node) fn before_handshake(self) -> Result<HandshakingSession<'a>> {
        let Self { endpoint, context, route, conn, initial_dial, first_hello, caps, input, presentation } = self;
        // 只建立一次会话级通道。服务交接时替换连接，继续使用这组资源。
        let resources = SessionResources::start(endpoint.runtime(), context, input, initial_dial, caps, &route, &conn)?;
        Ok(HandshakingSession { resources, route, conn, first_hello: Some(first_hello), presentation, endpoint })
    }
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
