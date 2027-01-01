use super::session::ConnectedViewer;
use super::*;

pub(super) struct Link {
    pub(super) node_request: NodeRequest,
    id: EndpointId,
    secret: SecretKey,
    primary: Vec<RelayUrl>,
    relays: net::Relays,
    addrs: Vec<SocketAddr>,
    via: Vec<RelayUrl>,
    no_public: bool,
    explicit: Vec<SocketAddr>,
}

impl Link {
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
    fn own_with_primary(&self, primary: &[RelayUrl]) -> Vec<RelayUrl> {
        let own: Vec<RelayUrl> = self.via.iter().filter(|u| net::public_index(u).is_none()).cloned().collect();
        let only: Vec<RelayUrl> = own.iter().filter(|u| primary.iter().any(|p| rc_net::select::same_relay(p, u))).cloned().collect();
        if only.is_empty() { own } else { only }
    }

    /// The self-hosted relays to the host: what 只走中转 goes through (a
    /// public relay carries no session, see `rc_net::select`). With a
    /// primary relay set and offered by the host, only that one.
    pub(super) fn own(&self) -> Vec<RelayUrl> {
        self.own_with_primary(&self.primary)
    }

    fn dial_parts(&self, relay_only: bool) -> (Vec<SocketAddr>, Vec<RelayUrl>) {
        if relay_only { (Vec::new(), self.own()) } else { (self.addrs.clone(), self.via.clone()) }
    }

    fn endpoint_relays(&self, relay_only: bool) -> net::Relays {
        if relay_only { net::Relays { public: false, theirs: self.own(), ..self.relays.clone() } } else { self.relays.clone() }
    }

    async fn open(&self, relay_only: bool) -> Result<Endpoint> {
        net::viewer_endpoint(self.secret.clone(), &self.endpoint_relays(relay_only), !relay_only, Some(self.primary.clone())).await
    }

    pub(super) fn proof(&self) -> String {
        self.relays.token.clone().expect("session proof")
    }
    pub(super) fn testing_relay(&self) -> bool {
        !self.primary.is_empty()
    }
}

pub(super) async fn close_endpoint(endpoint: &Endpoint) {
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
}

/// How long 只走中转 tries the relay before it goes 自动 again; never with a
/// primary relay set: 只走中转 then tests that relay (see [`testing_relay`]).
pub(super) const RELAY_TRY: Duration = Duration::from_secs(10);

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
        // This viewer has its own UDP socket. The node's id-only clear would
        // discard addresses learned by a newer Meet while our dial was in flight.
        log!("stale direct address caused handshake abort; cleared this viewer's cached addresses");
        trace.record(|| tracing::debug!(target: "dial", removed = %socket_addresses(&link.addrs), "Cleared stale direct candidates"));
        link.addrs.clear();
    }
    (outcome.result, outcome.funnel)
}

// 管道请求会阻塞。运行中的会话在阻塞线程池中查询，避免占用控制流和媒体读取线程。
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
    pub control: CtrlTx,
    pub receiver: mpsc::UnboundedReceiver<StampedMsg>,
    pub epoch: Instant,
}

// Windows 的窗口和渲染线程在拨号时启动。其他平台先保存标题，
// 等握手返回真实尺寸后，由运行事件循环的主线程创建原生窗口。
pub(super) struct ViewerPresentation {
    #[cfg(windows)]
    pub viewer: window::ViewerWindowHandle,
    #[cfg(windows)]
    pub state: Arc<WindowState>,
    #[cfg(windows)]
    pub renderer: super::decode::PreparedRenderer,
    #[cfg(not(windows))]
    pub title: String,
}

/// 身份与 Host 路线已准备好，尚未打开端点。只有该阶段可以发起首拨。
pub(super) struct PreparedViewer<'a> {
    pub(super) context: ViewerContext<'a>,
    pub(super) link: Link,
}

/// 拨号、输入和展示资源属于同一次启动，不能与另一次拨号的结果混用。
pub(super) struct ConnectingViewer<'a> {
    context: ViewerContext<'a>,
    dial: InitialDialTask,
    settings: InitialDisplaySettings,
    input: ViewerInput,
    display: PreparedDisplay,
    runtime: ViewerRuntime,
}

struct PreparedDisplay {
    presentation: ViewerPresentation,
    #[cfg(not(windows))]
    decoder: std::thread::JoinHandle<Result<u8>>,
}

impl PreparedDisplay {
    // 只在组装 Hello 时等待能力。Windows 直接向将要显示画面的渲染线程取结果。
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
struct ViewerRuntime {
    #[cfg(windows)]
    window: Option<BoundWindow>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl ViewerRuntime {
    fn start() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        Ok(Self {
            #[cfg(windows)]
            window: None,
            runtime: Some(runtime),
        })
    }

    fn get(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("runtime is only taken during drop")
    }
}

impl Drop for ViewerRuntime {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.window.take());
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(windows)]
struct BoundWindow {
    viewer: window::ViewerWindowHandle,
    _binding: window::WindowContextGuard,
}

#[cfg(windows)]
impl Drop for BoundWindow {
    fn drop(&mut self) {
        self.viewer.close();
    }
}

impl<'a> PreparedViewer<'a> {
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
    endpoint: Endpoint,
    runtime: ViewerRuntime,
}

impl InitialEndpoint {
    pub(super) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.get()
    }
}

impl Drop for InitialEndpoint {
    fn drop(&mut self) {
        if !self.endpoint.is_closed() {
            self.runtime().block_on(close_endpoint(&self.endpoint));
        }
    }
}

fn bind_window_display(args: &ViewerOptions) {
    window::set_parent(args.parent.unwrap_or_default());
    if let Some(display) = &args.display {
        window::set_detached(display);
    }
}

// 区分当前窗口要绑定的屏幕和主窗口要保存的分离参数，确保后续窗口沿用相同的连接策略。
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
struct InitialDisplaySettings {
    quality: crate::proto::Quality,
    display: crate::proto::VdisplayHello,
    restore: Vec<crate::proto::VdisplaySpec>,
}

// 按设备初始化共享配置，再读取首次握手所需的画质和屏幕。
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
    retried: bool,
    started_at: Instant,
    // outcome 表示是否连通，funnel 记录同一次拨号的各阶段统计，两者在重试后一起替换。
    outcome: net::DialResult,
    funnel: net::DialFunnel,
}

type InitialDialResult = Result<(Route, DialAttempt)>;

// 同步窗口线程持有首拨任务。成功后由会话接管端点，
// 窗口提前退出则由 Drop 通知任务停止，并回收可能已完成的结果。
struct InitialDialTask {
    runtime: tokio::runtime::Handle,
    task: tokio::task::JoinHandle<InitialDialResult>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl InitialDialTask {
    fn wait(&mut self, stop: &watch::Receiver<bool>) -> InitialDialResult {
        // while_open 返回取消错误时保留 cancel。任务已返回时必须先解除清理，避免重复等待。
        let result = self.runtime.block_on(while_open(stop, None, &mut self.task))?;
        // 任务已经被等待过，取走取消发送端让析构函数跳过二次等待，包括任务返回错误的情况。
        self.cancel.take();
        result.map_err(|e| anyhow!("initial dial task failed: {e}"))?
    }
}

impl Drop for InitialDialTask {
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
fn relay_address(url: &RelayUrl) -> String {
    let host = url.host_str().unwrap_or("unknown");
    match url.port_or_known_default() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

fn socket_addresses(addrs: &[SocketAddr]) -> String {
    format!("[{}]", addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

fn relay_addresses(relays: &[RelayUrl]) -> String {
    format!("[{}]", relays.iter().map(relay_address).collect::<Vec<_>>().join(", "))
}

// 这里记录的是交给底层拨号器的候选。QUIC 会并行探路，不能把未选中的地址一概当作失败。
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
    fn start(runtime: &tokio::runtime::Runtime, context: &ViewerContext<'_>, link: Link) -> Self {
        let args = context.options;
        let trace = context.trace.clone();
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
async fn dial_initial_route(route: &mut Route, trace: &ViewerTrace) -> Result<DialAttempt> {
    let started_at = Instant::now();
    let fallback = route.relay_only && !route.link.testing_relay();
    let limit = if fallback { RELAY_TRY } else { Duration::from_secs(15) };
    trace.record(|| tracing::info!(target: "dial", relay_only = route.relay_only, timeout_ms = limit.as_millis(), "Starting initial dial"));
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, route.relay_only, limit, trace, "initial", 1).await;
    if matches!(outcome, net::DialResult::Connected(_)) || (route.relay_only && !fallback) {
        return Ok(DialAttempt { started_at, outcome, funnel, retried: false });
    }
    trace.record(|| tracing::warn!(target: "dial", fallback, "Initial dial failed, refreshing Host plan"));
    // 新计划仍从启动参数合并显式地址和公共中转限制，禁止沿用已失效的 Host 候选。
    route.refresh_candidates(false, trace, "initial_retry").await?;
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, false, Duration::from_secs(10), trace, "retry", 2).await;
    Ok(DialAttempt { started_at, outcome, funnel, retried: true })
}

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
    pub(super) fn wait_for_connect(mut self) -> Result<ConnectedViewer<'a>> {
        let (route, attempt) = self.dial.wait(&self.context.desktop.stop)
            .inspect_err(|e| self.context.trace.failure("initial_dial_task", e))?;
        self.after_connect(route, attempt)
    }

    // 首拨结果只在此处与当前窗口的解码能力汇合。成功返回时已经具备发送 Hello 的全部资源。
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

/// The connection's endpoint and 线路, replaced when 线路 changes.
pub(super) struct Route {
    pub(super) link: Link,
    pub(super) ep: Endpoint,
    pub(super) relay_only: bool,
}

impl Route {
    /// 只走中转时不探测直连。
    pub(super) fn public_pause_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only && self.link.relays.public).then(|| (self.ep.clone(), conn.clone()))
    }

    /// Eligible for seamless physical-LAN hot migration (node-managed routes that allow direct IP).
    pub(super) fn lan_upgrade_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only).then(|| (self.ep.clone(), conn.clone()))
    }

    /// Over to `relay_only`: the old endpoint goes first, so the relays never
    /// see this session key twice.
    pub(super) async fn switch(&mut self, relay_only: bool) -> Result<()> {
        close_endpoint(&self.ep).await;
        self.ep = self.link.open(relay_only).await?;
        self.relay_only = relay_only;
        Ok(())
    }

    pub(super) async fn dial(&mut self, limit: Duration, trace: &ViewerTrace, phase: &str, attempt: u32) -> net::DialResult {
        dial_link(&self.ep, &mut self.link, self.relay_only, limit, trace, phase, attempt).await.0
    }

    pub(super) async fn refresh_from_node(&mut self, trace: &ViewerTrace, reason: &str) -> Result<()> {
        self.refresh_candidates(self.relay_only, trace, reason).await
    }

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
