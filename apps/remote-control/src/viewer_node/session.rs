use super::connect::{RELAY_TRY, Route, ViewerInput, ViewerPresentation};
use super::control::{coalesce_ctrl, drain_stale_inputs_for_reconnect, encode_stamped_batch, spawn_ctrl_read, spawn_watchdog};
use super::script::script_loop;
use super::stats::{StatsOptions, stats_loop};
use super::*;
#[cfg(not(target_os = "macos"))]
use crate::audio::PlayerSignal as PlaybackSignal;
#[cfg(target_os = "macos")]
use crate::audio::wasapi::PlaybackSignal;
use rc_viewer::control::{MousePacer, terminal_close_code};
use rc_viewer::session::{CloseAction, REJOIN_FOR, Rejoin as CoreRejoin, RejoinAttempts, classify_close};


mod handshake;
mod reconnect;
mod shutdown;
mod writer;
use handshake::{handshake, send_hello};
use reconnect::ReconnectManager;
use shutdown::after_session;
use writer::start_session_controls;

// 只交接一次首次连接和待发送的桌面握手消息。
pub(super) struct ConnectedViewer {
    pub trace: ViewerTrace,
    pub route: Route,
    pub conn: Connection,
    pub initial_dial: InitialDial,
    pub first_hello: Msg,
    pub caps: u8,
    pub input: ViewerInput,
    pub presentation: ViewerPresentation,
}

// 接手 wait_for_connect 的首次连接和 Hello 配置，管理一个查看窗口的整个会话。
// 窗口、渲染线程和控制写任务跨重连复用。控制读流、视频接收、单向流分发和看门狗
// 随 QUIC 连接更换。首次握手在当前线程等待，运行中的重连交给后台任务。
pub(super) fn run_session(runtime: &tokio::runtime::Runtime, args: &ViewerOptions, connected: ConnectedViewer, mut stop: watch::Receiver<bool>) -> Result<()> {
    // 拆开首拨移交的资源。route 可能在服务交接时被替换，输入和渲染资源则归整个窗口持有。
    let ConnectedViewer { trace, mut route, conn, initial_dial, first_hello, caps, input, presentation } = connected;
    // 会话级资源一直保留到窗口退出。每次重连只替换网络连接及其接收任务。
    #[cfg(windows)]
    let _wlan_lifetime = keep_wlan_low_latency_until_exit()?;
    // 先接管输入队列，再接入配置消息。早期窗口的时间基准必须和已入队的事件一起保留。
    let controls = start_session_controls(runtime, input, trace.clone())?;
    // 把长期共享状态、只由监督任务消费的事件、退出时需要回收的服务分别交给对应持有者。
    let (session, mut events, mut services) = before_handshake(args, &route, &conn, initial_dial, caps, controls, trace);

    // 首次握手可能跨越主机服务交接。成功后接管的是最终连接，不能再使用最初的流和任务。
    // 在握手前保存父窗口授权版本，隐私屏切换后据此识别过期的分屏连接。
    let bound_scope = crate::popout_link::revision();
    let trace = &session.shared.trace;
    // 此计时从发送 Hello 前开始，包含等待主机响应和可能发生的服务交接。
    let handshake_started = Instant::now();
    let (active, picture) =
        handshake(runtime, args, &session, &mut services, &mut route, conn, first_hello, &mut events.hello_caps, &stop)
            .inspect_err(|e| {
                trace.failure("desktop_handshake", e);
                // 服务交接可能已经更换端点，失败时回收当前线路。
                runtime.block_on(connect::close_endpoint(&route.ep));
            })?;
    // 没有编码器名称时使用占位尺寸。此日志只表示可以进入窗口阶段，真正呈现由 on_first_frame 记录。
    trace.record(|| tracing::info!(target: "handshake", width = picture.width, height = picture.height,
        placeholder = picture.encoder.is_empty(), elapsed_ms = handshake_started.elapsed().as_millis(), "Desktop handshake complete"));
    // 让首拨期间准备好的展示资源接入会话帧队列。失败时不会创建后续的重连监督任务。
    trace.record(|| tracing::debug!(target: "window", width = picture.width, height = picture.height, platform = std::env::consts::OS, "Preparing presentation"));
    let window = after_handshake(args, &session, &picture, presentation)
        .inspect_err(|e| {
            trace.failure("window_render", e);
            runtime.block_on(connect::close_endpoint(&route.ep));
        })?;
    trace.record(|| tracing::info!(target: "session", "Renderer attached, monitoring connection"));

    // 窗口和渲染线程已经就绪，后台任务可以开始监测连接、处理切线和重连。
    before_window_loop(runtime, args, &session, &window.state, picture.encoder);
    // 重连任务独占线路和事件接收端，主线程仅保留等待窗口退出和清理服务所需的句柄。
    let reconnect = ReconnectManager {
        session: session.clone(),
        state: window.state.clone(),
        route,
        events,
        bound_scope,
        // 普通指定屏幕的窗口不一定有父管道。只有配对的分屏才能等待父窗口提供新授权。
        paired_child: args.popout_pipe && !session.primary,
        clipboard: services.clipboard.clone(),
        // 这里只复制复位信号，播放器的停止句柄留给 after_session。
        audio_reset: services.audio_stop.as_ref().map(|stop| stop.0.clone()),
    };
    // 从这一步起由监督任务维护活动连接。主线程不能再假定首拨连接一直有效。
    let monitor = runtime.spawn(crate::session_log::task(reconnect.monitor_connection(active)));
    let parent = runtime.spawn(crate::session_log::task(async move {
        let _ = stop.wait_for(|v| *v).await;
        window::close();
    }));
    if let Some(path) = args.script.clone() {
        // 可选脚本与真实窗口使用相同的共享状态和帧队列。
        let (sh, frames) = (session.shared.clone(), session.frames.clone());
        runtime.spawn(crate::session_log::task(async move { script_loop(&sh, &frames, &path).await }));
    }

    // 在当前线程等待窗口退出，先停本地生产者和播放器，再关闭最后一条活动线路。
    window.wait_until_closed();
    // 先停止线路监督，避免清理期间重连任务再次发布活动端点或绑定剪贴板。
    parent.abort();
    monitor.abort();
    let _ = runtime.block_on(monitor);
    after_session(runtime, &session, window, services);
    Ok(())
}

// 只要会话还持有 keep，工作线程就会保持 WLAN 低延迟模式。函数返回时发送端释放，
// 接收端随即结束等待，在工作线程上恢复原模式。
#[cfg(windows)]
fn keep_wlan_low_latency_until_exit() -> Result<std::sync::mpsc::Sender<()>> {
    let (keep, done) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new().name("viewer-wlan".into()).spawn(crate::session_log::worker(move || {
        if let Some(_mode) = crate::wlan::LowLatency::enter() {
            // 在工作线程内等待发送端释放，避免恢复 WLAN 模式阻塞渲染线程。
            let _ = done.recv();
        }
    }))?;
    Ok(keep)
}

// 写任务绑定到一条连接时，同时切换写流、锁定键能力和该连接独有的消息队列。
type WriterBinding = (SendStream, watch::Receiver<u8>, mpsc::UnboundedReceiver<Msg>);
type WriterTx = mpsc::UnboundedSender<Option<WriterBinding>>;

struct SessionControls {
    control: CtrlTx,
    plain_tx: mpsc::UnboundedSender<Msg>,
    writer_tx: WriterTx,
    #[cfg(target_os = "macos")]
    playback: Arc<PlaybackSignal>,
}

// 会话跨连接保留的资源。帧队列和统计由窗口、接收任务、渲染线程共享，线路变化不重新创建。
#[derive(Clone)]
struct ViewerSession {
    shared: Arc<Shared>,
    frames: Arc<FrameQueue>,
    counters: Arc<Mutex<RxCounters>>,
    plain_tx: mpsc::UnboundedSender<Msg>,
    writer_tx: WriterTx,
    audio_tx: Option<mpsc::Sender<bytes::Bytes>>,
    primary: bool,
    view_only: bool,
    device_id: String,
    initial_screen: crate::quality::Screen,
}

// 首次握手读取能力快照，之后由重连任务独占两个接收端，避免其他任务消费切线请求。
struct SessionEvents {
    hello_caps: watch::Receiver<u8>,
    line_rx: mpsc::UnboundedReceiver<bool>,
}

// 即便窗口初始化失败提前返回，也要通知阻塞中的播放线程退出。
struct StopPlayback(Arc<PlaybackSignal>);
impl Drop for StopPlayback {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

struct SessionServices {
    audio_rx: Option<mpsc::Receiver<bytes::Bytes>>,
    audio_stop: Option<StopPlayback>,
    player: Option<tokio::task::JoinHandle<()>>,
    clipboard: Option<crate::clipsync::ViewerClipboard>,
    #[cfg(target_os = "macos")]
    playback: Arc<PlaybackSignal>,
}

// Hello 写入后才启动本地服务，避免播放器和剪贴板初始化延迟握手。只有主窗口接管这些服务。
impl SessionServices {
    fn start_primary_services(&mut self, rt: &tokio::runtime::Runtime, view_only: bool) -> Result<()> {
        // 取走唯一的接收端。服务交接后再次进入这里时，沿用原播放器和剪贴板。
        let Some(rx) = self.audio_rx.take() else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        let signal = self.playback.clone();
        #[cfg(not(target_os = "macos"))]
        let signal = Arc::new(PlaybackSignal::new()?);
        self.audio_stop = Some(StopPlayback(signal.clone()));
        self.player = Some(rt.spawn_blocking(crate::session_log::worker(move || crate::audio::wasapi::Player::run_with_reset(rx, signal))));
        // 只读窗口可以听声音，但不监听或写入本机剪贴板。
        if view_only {
            return Ok(());
        }
        // 剪贴板不可用不影响画面和输入。
        self.clipboard = crate::clipsync::ViewerClipboard::start(rt.handle().clone()).map_err(|e| log!("clipboard sharing off: {e:#}")).ok();
        Ok(())
    }
}

fn before_handshake(
    a: &ViewerOptions,
    route: &Route,
    conn: &Connection,
    initial_dial: InitialDial,
    caps: u8,
    controls: SessionControls,
    trace: ViewerTrace,
) -> (ViewerSession, SessionEvents, SessionServices) {
    let SessionControls {
        control: ctrl_tx,
        plain_tx,
        writer_tx,
        #[cfg(target_os = "macos")]
        playback,
    } = controls;
    // 渲染端可以更新解码能力。运行中的连接据此请求切换编码，下一次 Hello 也读取最新值。
    // Shared 让窗口和后台任务能找到当前连接及端点，重连后两者都可能与首次拨号不同。
    let (caps, hello_caps) = watch::channel(caps);
    // 跨线程共享的是本窗口的状态。连接切换时替换其中的活动句柄，保留统计、帧队列及日志归属。
    let sh = Arc::new(Shared {
        node_request: route.link.node_request.clone(),
        trace,
        // 只有可控制的主窗口可申请桌面分辨率。无效尺寸按未指定处理。
        desktop_resolution: if !a.view_only && a.display.is_none() {
            a.desktop_resolution.as_deref().and_then(|size| {
                let (w, h) = size.split_once('x')?;
                Some((w.parse().ok()?, h.parse().ok()?))
            })
        } else {
            None
        },
        ctrl: ctrl_tx,
        caps,
        // 退出时从这里读取最后一次绑定的连接和端点，避免关错首拨连接。
        active_conn: Mutex::new(conn.clone()),
        active_ep: Mutex::new(route.ep.clone()),
        reconnecting: AtomicBool::new(false),
        quit: AtomicBool::new(false),
        user_exit: AtomicBool::new(false),
        render: Mutex::default(),
        host: Mutex::default(),
        input_rtt: Mutex::default(),
        probe: Mutex::default(),
        // 启动计时跨越服务交接，首帧只报告一次。最后收到消息的时刻供看门狗检测静默。
        first_present: Once::new(),
        startup: StartupTiming::new(initial_dial),
        last_picture: Mutex::default(),
        last_heard: Mutex::new(Instant::now()),
        silent: AtomicBool::new(false),
        shot: Mutex::default(),
        waiting: AtomicBool::new(false),
        paused: PauseStatus::default(),
        hint: Default::default(),
        no_sas: Mutex::default(),
        gamepad: Mutex::default(),
        gamepad_ready: Arc::new(AtomicBool::new(false)),
        rx_events: Mutex::default(),
    });
    let id = a.endpoint_id.to_string();
    // 线路选择单独交给重连任务处理。画质和音频配置通过控制流发送，只有主窗口接管音频。
    crate::quality::line_used(route.relay_only, true);
    // 切线会重建端点，必须由监督任务串行执行；画质等普通配置仍沿控制流发送。
    let (line_tx, line_rx) = mpsc::unbounded_channel::<bool>();
    if !route.link.own().is_empty() {
        crate::quality::connect_line(line_tx);
    }
    let init_screen = crate::quality::screen();
    crate::quality::connect(plain_tx.clone());
    let primary = a.display.is_none();
    // 主窗口用有界队列接收音频，分离窗口不创建队列，也不订阅音频配置。
    let (audio_tx, audio_rx) = primary.then(|| {
        crate::audio::config::connect(plain_tx.clone());
        mpsc::channel(crate::uni_demux::AUDIO_PACKETS)
    }).unzip();
    let frames = Arc::new(FrameQueue::default());
    let counters = Arc::new(Mutex::new(RxCounters::default()));
    let session = ViewerSession {
        shared: sh,
        frames,
        counters,
        plain_tx,
        writer_tx,
        audio_tx,
        primary,
        view_only: a.view_only,
        device_id: id,
        initial_screen: init_screen,
    };
    // 先保存音频接收端，主窗口首次成功写入 Hello 后再启动服务，避免交接期间重复启动。
    let services = SessionServices {
        audio_rx,
        audio_stop: None,
        player: None,
        clipboard: None,
        #[cfg(target_os = "macos")]
        playback,
    };
    (session, SessionEvents { hello_caps, line_rx }, services)
}

// 每条 QUIC 连接各自拥有读任务和首帧标记。旧连接的首帧不能让新连接的看门狗误判。
struct ActiveConnection {
    conn: Connection,
    read: AbortHandle,
    video: tokio::task::JoinHandle<()>,
    uni: AbortHandle,
    first_video: rc_viewer::session::FirstVideo,
}

struct PictureInfo {
    width: u32,
    height: u32,
    encoder: String,
}

type PictureReceiver = mpsc::UnboundedReceiver<(u32, u32, String)>;

// 候选连接先接收主机状态，确认可用后才接管共享写流。隐私窗口还需等授权确认后才能启动视频。
struct PendingConnection {
    conn: Connection,
    read: AbortHandle,
    uni: AbortHandle,
    info_rx: PictureReceiver,
    clip: Option<Arc<crate::clipsync::PendingClip>>,
    binding: WriterBinding,
    dpi: Arc<Mutex<super::control::DpiRestore>>,
    first_video: rc_viewer::session::FirstVideo,
    video_ctrl_tx: mpsc::UnboundedSender<Msg>,
    video_events: Option<mpsc::UnboundedReceiver<rc_viewer::video_rx::RxEvent>>,
}

impl ViewerSession {
    // 每轮都创建独立的读流、剪贴板暂存区和视频事件队列，防止旧连接的数据进入新连接。
    fn start_connection_readers(
        &self,
        rt: &tokio::runtime::Handle,
        route: &Route,
        conn: &Connection,
        send: SendStream,
        recv: RecvStream,
        clipboard: Option<&crate::clipsync::ViewerClipboard>,
    ) -> PendingConnection {
        let sh = &self.shared;
        // 清除上一轮的阻塞提示。只有本轮控制流报告的状态能决定本轮是否已就绪。
        sh.hint.store(crate::proto::HINT_NONE, Ordering::SeqCst);
        window::set_no_display(false);
        sh.waiting.store(false, Ordering::SeqCst);
        window::set_privacy_screen(false, String::new(), true, false);
        window::set_remote_lock_state(false, false);
        // 画面参数决定能否激活连接，视频事件交给接收任务；两个通道都只服务本轮连接。
        let (info_tx, info_rx) = mpsc::unbounded_channel();
        let (rx_ev_tx, video_events) = mpsc::unbounded_channel();
        *sh.rx_events.lock().unwrap() = Some(rx_ev_tx.clone());
        // 单向流按类型分发。剪贴板尚未绑定，先用弱引用把数据交给本轮暂存区。
        let clip = clipboard.map(|_| Arc::new(crate::clipsync::PendingClip::default()));
        let uni = rt
            .spawn(crate::session_log::task(crate::uni_demux::dispatch(
                conn.clone(),
                crate::uni_demux::ClipTarget::Viewer(clip.as_ref().map(Arc::downgrade)),
                self.audio_tx.clone(),
                Some(rx_ev_tx),
            )))
            .abort_handle();
        // 控制读任务报告画面参数和输入能力，线路策略允许时同时探测局域网直连。
        let (read, lock_keys, dpi) =
            spawn_ctrl_read(rt, sh.clone(), self.frames.clone(), recv, clip.clone(), info_tx, route.public_pause_route(conn), !self.view_only);
        if let Some((lan_ep, lan_conn)) = route.lan_upgrade_route(conn) {
            rt.spawn(crate::session_log::task(connect::watch_lan_upgrade(lan_ep, lan_conn, sh.node_request.clone(), sh.trace.clone())));
        }
        // 关键帧请求只属于当前连接。写任务解绑时会一起丢弃这个接收端。
        let (video_ctrl_tx, video_ctrl_rx) = mpsc::unbounded_channel();
        // 暂存写流和接收任务，等主机允许显示后再把写流装入长期运行的控制写任务。
        PendingConnection {
            conn: conn.clone(),
            read,
            uni,
            info_rx,
            clip,
            binding: (send, lock_keys, video_ctrl_rx),
            dpi,
            first_video: Default::default(),
            video_ctrl_tx,
            video_events: Some(video_events),
        }
    }

    // video_rx::run 会重置帧队列代次，因此必须在允许接收新画面时才调用。
    fn start_video_receiver(&self, rt: &tokio::runtime::Handle, pending: &mut PendingConnection) -> tokio::task::JoinHandle<()> {
        self.shared.trace.record(|| tracing::debug!(target: "task", "Starting video receiver"));
        rt.spawn(crate::session_log::task(video_rx::run(
            pending.conn.clone(),
            self.frames.clone(),
            pending.first_video.received.clone(),
            pending.video_ctrl_tx.clone(),
            pending.video_events.take(),
            self.counters.clone(),
            None,
            self.audio_tx.clone(),
        )))
    }

    // 绑定新写流后再同步 DPI 和断开锁屏策略，避免把设置写到上一条连接。
    fn activate_connection(&self, pending: PendingConnection, video: tokio::task::JoinHandle<()>) -> ActiveConnection {
        let sh = &self.shared;
        // 先公布活动连接，再发送绑定通知，让退出路径和首帧统计读到当前连接。
        *sh.active_conn.lock().unwrap() = pending.conn.clone();
        let _ = self.writer_tx.send(Some(pending.binding));
        pending.dpi.lock().unwrap().connected(&sh.ctrl, sh.hint.load(Ordering::Acquire));
        if window::privacy_allowed() && !window::detached() {
            let _ = sh.ctrl.send(Msg::SetLockOnDisconnect { on: crate::quality::lock_on_disconnect() });
        }
        window::game_mouse::connected(true);
        ActiveConnection { conn: pending.conn, read: pending.read, video, uni: pending.uni, first_video: pending.first_video }
    }
}

struct SessionWindow {
    state: Arc<WindowState>,
    render: std::thread::JoinHandle<()>,
    #[cfg(windows)]
    viewer: window::ViewerWindowHandle,
}

impl SessionWindow {
    fn wait_until_closed(&self) {
        // Windows 的 UI 线程已在拨号时启动，其他平台在当前主线程运行消息循环。
        #[cfg(windows)]
        self.viewer.wait_closed();
        #[cfg(not(windows))]
        window::run_loop();
    }
}

// 按平台接入画面。这里仅依赖已准备的显示资源，不再判断窗口由哪个入口启动。
fn after_handshake(
    a: &ViewerOptions,
    session: &ViewerSession,
    picture: &PictureInfo,
    presentation: ViewerPresentation,
) -> Result<SessionWindow> {
    let (sh, frames) = (&session.shared, &session.frames);
    let ctrl_tx = &sh.ctrl;
    let (width, height, encoder) = (picture.width, picture.height, &picture.encoder);
    log!("stream {width}x{height}, host encoder {encoder}");
    // Windows 的占位窗口在拿到有效流尺寸后更新。编码器为空表示主机还未返回真实画面信息。
    #[cfg(windows)]
    let ViewerPresentation { viewer, state: wstate, renderer } = presentation;
    #[cfg(windows)]
    {
        viewer.ready()?;
        if !encoder.is_empty() {
            window::set_stream((width, height));
        }
        viewer.reveal();
    }
    // macOS 和 Linux 要在主线程创建窗口，此时可以直接采用主机返回的尺寸。
    #[cfg(not(windows))]
    let wstate = WindowState::new(ctrl_tx.clone(), (width, height), !a.view_only, false);
    #[cfg(not(windows))]
    let hwnd = window::create(wstate.clone(), &presentation.title, window::initial_client_size((width, height)))?;
    // 窗口就绪后、渲染线程开始呈现前上报，确保首帧不会早于 connected。
    sh.paused.report_connected(status);
    // 手柄只由可控制的主窗口转发，分离窗口不重复捕获。
    if session.primary && !a.view_only {
        #[cfg(windows)]
        let gamepad = crate::gamepad::GamepadViewer::start_with_window(
            ctrl_tx.clone(),
            wstate.focused.clone(),
            sh.gamepad_ready.clone(),
            viewer.clone(),
        );
        #[cfg(not(windows))]
        let gamepad = crate::gamepad::GamepadViewer::start(ctrl_tx.clone(), wstate.focused.clone(), sh.gamepad_ready.clone());
        *sh.gamepad.lock().unwrap() = Some(Arc::new(gamepad));
    }
    #[cfg(windows)]
    {
        let frames_wake = frames.clone();
        window::set_resize_wake(Arc::new(move || frames_wake.wake()));
    }
    // 没有新视频帧时，光标更新也需要唤醒渲染线程。
    {
        let frames_wake = frames.clone();
        window::set_cursor_wake(Arc::new(move || frames_wake.wake()));
    }

    // Windows 让已经完成探测的线程接管帧队列，避免再次选择 GPU 或跨线程传递 D3D 上下文。
    #[cfg(windows)]
    let render = renderer.attach(sh.clone(), frames.clone())?;
    #[cfg(not(windows))]
    let render = {
        let (sh, frames) = (sh.clone(), frames.clone());
        std::thread::Builder::new().name("render".into()).spawn(crate::session_log::worker(move || {
            if let Err(e) = render::render_loop(&sh, frames, hwnd) {
                render_error(&sh, e);
            }
        }))?
    };
    Ok(SessionWindow {
        state: wstate,
        render,
        #[cfg(windows)]
        viewer,
    })
}

// 心跳和统计跨重连持续运行。重连期间暂停 Ping，避免旧请求堆积到新连接。
fn before_window_loop(
    rt: &tokio::runtime::Runtime,
    a: &ViewerOptions,
    session: &ViewerSession,
    wstate: &Arc<WindowState>,
    encoder: String,
) {
    let (sh, counters) = (&session.shared, &session.counters);
    {
        let sh = sh.clone();
        rt.spawn(crate::session_log::task(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(200));
            while !sh.quit.load(Ordering::Relaxed) {
                tick.tick().await;
                // 重连期间暂停 Ping，避免旧连接的心跳被排进即将绑定的新控制流。
                if !sh.reconnecting.load(Ordering::Relaxed) {
                    let _ = sh.ctrl.send(Msg::Ping { t_us: now_us() });
                }
            }
        }));
    }
    // 统计失败仅写日志，不中断正在显示的桌面。
    {
        let (sh, wstate, counters) = (sh.clone(), wstate.clone(), counters.clone());
        let options = StatsOptions::new(a);
        rt.spawn(crate::session_log::task(async move {
            if let Err(e) = stats_loop(sh, wstate, counters, encoder, options).await {
                log!("stats: {e:#}");
            }
        }));
    }
}

pub(super) fn render_error(sh: &Shared, e: anyhow::Error) {
    let why = format!("{}: {e:#}", tr("本机无法显示远程画面", "This PC cannot display the remote picture"));
    log!("render: {e:#}");
    sh.quit.store(true, Ordering::Release);
    closed_status(why.clone());
    crate::toolbar::closed(&why);
    std::thread::sleep(CLOSED_NOTICE);
    window::close();
}

pub(super) fn viewer_close(voluntary: bool) -> (u32, &'static [u8]) {
    if voluntary { (net::CLOSE_USER_EXIT, b"window closed") } else { (0, b"viewer stopped") }
}

#[test]
fn only_voluntary_window_close_signals_user_exit() {
    assert_eq!(viewer_close(true).0, net::CLOSE_USER_EXIT);
    assert_ne!(viewer_close(false).0, net::CLOSE_USER_EXIT);
}

fn send_codec_change(ctrl: &CtrlTx, caps: u8, epoch: &mut u32) -> Result<()> {
    // At most two downgrades per session: HEVC 4:4:4 -> HEVC 4:2:0 -> H.264.
    *epoch += 1;
    let hevc = caps & CAN_HEVC != 0;
    ctrl.send(Msg::SetCodec { hevc, yuv444: hevc && caps & CAN_HEVC444 != 0, epoch: *epoch }).map_err(|_| anyhow!("control writer stopped"))
}

fn silent_text() -> &'static str {
    tr("对方没有回应，连接已断开", "Remote PC stopped responding; disconnected")
}

fn peer_close_text(code: u64, reason: &[u8]) -> String {
    if code == u64::from(crate::proto::CLOSE_CAPTURE_FAILED) {
        return rc_viewer::session::capture_failure_text(close_text(code as u32), reason);
    }
    close_text(code as u32).into()
}

/// Why the connection ended, for the window title; None when this side closed it.
fn why_closed(e: &iroh::endpoint::ConnectionError) -> Option<String> {
    use iroh::endpoint::ConnectionError;
    if let Some(failure) = private_capture_failure(e) {
        return Some(failure.text().into());
    }
    Some(match e {
        ConnectionError::LocallyClosed => return None,
        ConnectionError::ApplicationClosed(c) => peer_close_text(c.error_code.into_inner(), c.reason.as_ref()),
        ConnectionError::TimedOut => silent_text().into(),
        _ => tr("连接已断开", "Disconnected").into(),
    })
}

/// Why the host closed the connection, in words, if it did.
fn refusal(reason: ConnectionError, privacy_error: Option<&str>) -> Option<String> {
    if let Some(failure) = private_capture_failure(&reason) {
        return Some(failure.text().into());
    }
    Some(match reason {
        ConnectionError::LocallyClosed => return None,
        ConnectionError::ApplicationClosed(c) => {
            let code = c.error_code.into_inner();
            let why = peer_close_text(code, c.reason.as_ref());
            if code == u64::from(crate::proto::CLOSE_DISPLAY_UNAVAILABLE)
                && let Some(detail) = privacy_error.map(str::trim).filter(|s| !s.is_empty())
            {
                // The parent reads one @status line; preserve that boundary.
                format!("{why}: {}", detail.replace(['\r', '\n', '\t'], " "))
            } else {
                why
            }
        }
        ConnectionError::TimedOut => silent_text().to_string(),
        e => format!("{}{e}", tr("连接断开：", "Disconnected: ")),
    })
}

/// Only the active writer publishes its reader's negotiated mask.
fn set_lock_keys_supported(supported: u8) {
    local().lock_keys_supported.store(supported, Ordering::Release);
    window::enable_lock_keys(supported != 0);
}

fn is_blocking_hint(hint: u8) -> bool {
    !matches!(hint, crate::proto::HINT_NONE | crate::proto::HINT_ELEVATED)
}

fn is_handoff_close(conn: &Connection) -> bool {
    classify_close(conn.close_reason().as_ref()) == CloseAction::Retry(CoreRejoin::Handoff)
}

async fn check_terminal_refusal(conn: &Connection) -> Option<ConnectionError> {
    if conn.close_reason().is_none() {
        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
    }
    conn.close_reason()
        .filter(|reason| matches!(classify_close(Some(reason)), CloseAction::LayoutBusy | CloseAction::PrivacyRebind | CloseAction::End(Some(1..))))
}

#[derive(Debug, PartialEq, Eq)]
enum ReconnectRefusal {
    CloseImmediately(String),
    NotifyAndClose(String),
}

fn reconnect_refusal_action(detached: bool, reason: &ConnectionError, privacy_err: Option<&str>) -> ReconnectRefusal {
    let why = refusal(reason.clone(), privacy_err).unwrap_or_else(|| tr("对方结束了会话", "Session ended by remote PC").to_owned());
    if detached && (terminal_close_code(reason) == Some(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) || private_capture_failure(reason).is_some()) {
        ReconnectRefusal::CloseImmediately(why)
    } else {
        ReconnectRefusal::NotifyAndClose(why)
    }
}

/// Why a running session is dialed again by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rejoin {
    /// The host is moving the session to its background service (`CLOSE_HANDOFF`).
    Handoff,
    /// Old frames have been revoked; this same window waits for its own parent.
    Privacy,
    /// The host went silent or the connection broke without the host saying why.
    Lost,
}

/// Whether a session that ended with `reason` is dialed again. A host that
/// closed with a reason of its own (refused, busy, locked, 断开, stopped,
/// shutting down...) is not, and neither is a close from this side.
pub(super) fn privacy_rebind(reason: &ConnectionError) -> bool {
    classify_close(Some(reason)) == CloseAction::PrivacyRebind
}

// A temporary CCD/driver refusal can settle without the parent roster changing. Retry
// twice on the identical authorized route; then park until the parent publishes again.
fn park_refused_scope(reason: &ConnectionError, attempt: u64, bound: &mut u64, retries: &mut (u64, u8)) -> bool {
    match classify_close(Some(reason)) {
        CloseAction::LayoutBusy => {
            if retries.0 != attempt {
                *retries = (attempt, 0);
            }
            if retries.1 < 2 {
                retries.1 += 1;
            } else {
                *bound = attempt;
            }
            true
        }
        CloseAction::PrivacyRebind => {
            *bound = attempt;
            true
        }
        CloseAction::End(Some(code)) if code == u64::from(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) => {
            *bound = attempt;
            true
        }
        _ => false,
    }
}

pub(super) fn rejoin_for(reason: &ConnectionError, silent: bool) -> Option<Rejoin> {
    match classify_close(Some(reason)) {
        CloseAction::Retry(CoreRejoin::Lost) => Some(Rejoin::Lost),
        CloseAction::Retry(CoreRejoin::Handoff) => Some(Rejoin::Handoff),
        CloseAction::End(None) if silent && matches!(reason, ConnectionError::LocallyClosed) => Some(Rejoin::Lost),
        _ => None,
    }
}

/// Subclassify only a terminal capture failure, for its local presentation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrivateCaptureFailure {
    Unavailable,
    Interrupted,
}

impl PrivateCaptureFailure {
    fn text(self) -> &'static str {
        match self {
            Self::Unavailable => capture_unavailable_text(),
            Self::Interrupted => capture_interrupted_text(),
        }
    }
}

fn private_capture_failure(reason: &ConnectionError) -> Option<PrivateCaptureFailure> {
    match (classify_close(Some(reason)), reason) {
        (CloseAction::End(Some(code)), ConnectionError::ApplicationClosed(c)) if code == u64::from(crate::proto::CLOSE_CAPTURE_FAILED) => {
            match c.reason.as_ref() {
                crate::host::POPOUT_CAPTURE_UNAVAILABLE => Some(PrivateCaptureFailure::Unavailable),
                crate::host::POPOUT_CAPTURE_INTERRUPTED => Some(PrivateCaptureFailure::Interrupted),
                _ => None,
            }
        }
        _ => None,
    }
}
