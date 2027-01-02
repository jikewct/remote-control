use super::connect::{RELAY_TRY, Route, ViewerInput, ViewerPresentation};
use super::control::{coalesce_ctrl, drain_stale_inputs_for_reconnect, encode_stamped_batch, spawn_ctrl_read};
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
#[path = "connection.rs"]
mod connection;
mod tasks;
mod shutdown;
mod writer;
use handshake::send_hello;
use connection::{ConnectionManager, ConnectionState};
use tasks::{SessionStart, SessionTasks};
use writer::start_session_controls;

// 只交接一次首次连接和待发送的桌面握手消息。
// QUIC 已经连通，但主机尚未接受桌面请求。只有 before_handshake 能把这组资源移交给握手阶段。
pub(super) struct ConnectedViewer<'a> {
    // 入口借出的参数和本次启动环境。
    pub context: ViewerContext<'a>,
    // 首拨后实际使用的线路，服务交接时允许替换。
    pub route: Route,
    // 本轮 QUIC 连接，尚未取得控制读写流。
    pub conn: Connection,
    // 首拨路径和分阶段计时，后续重连不覆盖。
    pub initial_dial: InitialDial,
    // 按首拨解码能力预制的握手消息，首次发送时消费。
    pub first_hello: Msg,
    // 协议能力掩码，后续可由渲染器收紧。
    pub caps: u8,
    // 早期输入和时间基准，由唯一写任务接管。
    pub input: ViewerInput,
    // Windows 已有占位窗口，其他平台保留建窗参数。
    pub presentation: ViewerPresentation,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    pub endpoint: connect::InitialEndpoint,
}

/// 握手阶段独占候选线路。服务交接可以替换连接，不重新创建输入队列和播放器。
// 可以重复交换 Hello 的阶段。服务交接只更换网络资源，不重新创建窗口和播放器。
pub(super) struct HandshakingSession<'a> {
    // 启动配置仍由入口持有，只在同步握手期间借用。
    options: &'a ViewerOptions,
    // 父进程取消信号，握手等待也必须响应。
    stop: watch::Receiver<bool>,
    // 跨轮次保持不变的共享资源和发送端。
    handle: SessionHandle,
    // 服务的唯一所有者，失败时负责停止已启动的任务。
    services: SessionServices,
    // 交接完成后移交给连接管理器的事件接收端。
    events: SessionEvents,
    // 当前端点的所有者，可能因刷新候选而更换。
    route: Route,
    // 下一次打开控制流时使用的连接。
    conn: Connection,
    // 首次使用后置空，后续握手按当前许可重新构造消息。
    first_hello: Option<Msg>,
    // 收到有效画面参数后才接入渲染。
    presentation: ViewerPresentation,
    // 启动时的父窗口授权版本，供隐私分屏识别后续变更。
    bound_scope: u64,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    endpoint: connect::InitialEndpoint,
}

/// 每个窗口只有一个会话所有者。后台任务只拿 SessionHandle，无法接管窗口或释放服务。
// T 表达后台任务是否已启动。启动参数只能消费一次，运行阶段使用任务句柄执行退出清理。
pub(super) struct ViewerSession<T = SessionStart> {
    // 供后台任务克隆的访问入口。
    handle: SessionHandle,
    // 持有原生窗口状态和渲染线程回收权。
    window: SessionWindow,
    // 跨网络重连保留的控制、音频及剪贴板服务。
    services: SessionServices,
    // 运行前是 SessionStart，运行后是 SessionTasks。
    tasks: T,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    endpoint: connect::InitialEndpoint,
}

impl<'a> ConnectedViewer<'a> {
    // 消费已连通对象，初始化共享状态、控制写任务和线路事件通道；返回可执行握手的独占对象。
    pub(super) fn before_handshake(self) -> Result<HandshakingSession<'a>> {
        let Self { endpoint, context, route, conn, initial_dial, first_hello, caps, input, presentation } = self;
        let ViewerContext { options, trace, desktop, .. } = context;
        #[cfg(windows)]
        let wlan_lifetime = keep_wlan_low_latency_until_exit()?;
        // 保留提前建窗时已入队的事件及其时间基准，再接入音频、画质等配置。
        let SessionControls {
            tasks,
            control: ctrl_tx,
            plain_tx,
            writer_tx,
            #[cfg(target_os = "macos")]
            playback,
        } = start_session_controls(endpoint.runtime(), input, trace.clone())?;
        // 渲染端可以更新解码能力。运行中的连接据此请求切换编码，下一次 Hello 也读取最新值。
        // 窗口通过只读快照获取连接统计，端点和线路由连接管理器独占。
        let (caps, hello_caps) = watch::channel(caps);
        // 线路选择单独交给连接管理器处理。画质和音频配置通过控制流发送，只有主窗口接管音频。
        crate::quality::line_used(route.relay_only, true);
        // 切线会重建端点，必须由监督任务串行执行；画质等普通配置仍沿控制流发送。
        let (line_tx, line_rx) = mpsc::unbounded_channel::<bool>();
        if !route.link.own().is_empty() {
            crate::quality::connect_line(line_tx);
        }
        let context = SessionContext::new(options, route.link.node_request.clone(), trace);
        let primary = context.primary;
        let (publish, current) = watch::channel(conn.clone());
        // 发送端仅在激活新连接时发布快照，统计和退出路径从接收端读取最后一次发布的连接。
        let sh = Arc::new(Shared {
            context,
            controls: ControlState::new(ctrl_tx, caps),
            metrics: SessionMetrics::new(initial_dial),
            presentation: PresentationState::default(),
            lifecycle: SessionLifecycle::default(),
            connection: ConnectionStatus::new(current),
        });
        crate::quality::connect(plain_tx.clone());
        // 主窗口用有界队列接收音频，分离窗口不创建队列，也不订阅音频配置。
        let (audio_tx, audio_rx) = primary.then(|| {
            crate::audio::config::connect(plain_tx.clone());
            mpsc::channel(crate::uni_demux::AUDIO_PACKETS)
        }).unzip();
        let handle = SessionHandle {
            shared: sh,
            publish,
            frames: Arc::default(),
            counters: Arc::default(),
            plain_tx,
            writer_tx,
            audio_tx,
        };
        // 先保存音频接收端，主窗口首次成功写入 Hello 后再启动服务，避免交接期间重复启动。
        let services = SessionServices {
            control_tasks: tasks,
            #[cfg(windows)]
            _wlan_lifetime: wlan_lifetime,
            audio_rx,
            audio_stop: None,
            player: None,
            clipboard: None,
            #[cfg(target_os = "macos")]
            playback,
        };
        Ok(HandshakingSession {
            endpoint,
            options,
            stop: desktop.stop,
            handle,
            services,
            events: SessionEvents { hello_caps, line_rx },
            route,
            conn,
            first_hello: Some(first_hello),
            presentation,
            // 握手前记录父窗口授权版本，隐私屏切换后据此识别过期分屏。
            bound_scope: crate::popout_link::revision(),
        })
    }
}

impl<'a> HandshakingSession<'a> {
    // 消费握手资源，用 active 接管当前传输、用 picture 接入窗口。失败时就地清理，成功时返回尚未启动后台任务的会话。
    fn after_handshake(self, mut active: ActiveConnection, picture: PictureInfo) -> Result<ViewerSession> {
        let Self { endpoint, options, stop, handle, mut services, events, route, presentation, bound_scope, .. } = self;
        let trace = &handle.shared.context.trace;
        trace.record(|| tracing::debug!(target: "window", width = picture.width, height = picture.height, platform = std::env::consts::OS, "Preparing presentation"));
        let window = match SessionWindow::attach(&handle, &picture, presentation) {
            Ok(window) => window,
            Err(error) => {
                trace.failure("window_render", &error);
                // 渲染未就绪，窗口循环不会接管清理责任。先停本轮接收，再关跨连接服务。
                endpoint.runtime().block_on(active.tasks.shutdown());
                services.stop_before_window(endpoint.runtime(), &route.ep, trace);
                return Err(error);
            }
        };
        trace.record(|| tracing::info!(target: "session", "Renderer attached, monitoring connection"));

        // 窗口就绪后才交出线路及两个事件接收端。播放器的停止权留在会话内。
        let manager = ConnectionManager {
            connection: ConnectionState::Connected(active),
            codec_epoch: 0,
            session: handle.clone(),
            state: window.state.clone(),
            route,
            events,
            bound_scope,
            paired_child: options.popout_pipe && !handle.shared.context.primary,
            clipboard: services.clipboard.clone(),
            audio_reset: services.audio_stop.as_ref().map(|stop| stop.0.clone()),
        };
        let tasks = SessionStart {
            manager, stop, encoder: picture.encoder, stats: StatsOptions::new(options), script: options.script.clone(),
        };
        Ok(ViewerSession { endpoint, handle, window, services, tasks })
    }
}

impl ViewerSession {
    // 会话主线。消费准备好的窗口和服务，等待原生窗口循环结束，向启动层返回清理结果。
    pub(super) fn run(self) -> Result<()> {
        // 将启动参数换成可等待退出的任务集合。
        let session = self.start_background_tasks();
        // 此时连接管理器在后台处理事件，当前线程只负责窗口生命周期。
        session.window.wait_until_closed();
        // 消费整个会话，避免同一组线程和端点被回收两次。
        session.after_session()
    }

    // 保持窗口、服务和运行时的所有权不变，只把任务字段转换为运行中的句柄。
    fn start_background_tasks(self) -> ViewerSession<SessionTasks> {
        let Self { handle, window, services, tasks, endpoint } = self;
        let tasks = tasks.start(endpoint.runtime(), &handle, &window.state);
        ViewerSession { handle, window, services, tasks, endpoint }
    }
}

// 只要会话还持有 keep，工作线程就会保持 WLAN 低延迟模式。函数返回时发送端释放，
// 接收端随即结束等待，在工作线程上恢复原模式。
#[cfg(windows)]
// Windows 工作线程持有 WLAN 低延迟模式；返回的发送端作为存活凭证，释放后通知线程恢复设置。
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
// 每次绑定同时移交控制写流、锁定键能力和本轮专用消息，防止不同连接的资源交叉使用。
type WriterBinding = (SendStream, watch::Receiver<u8>, mpsc::UnboundedReceiver<Msg>);
// 发送 Some 替换写入目标，发送 None 暂时解绑；所有发送端释放才结束写任务。
type WriterTx = mpsc::UnboundedSender<Option<WriterBinding>>;

// 输入队列初始化的结果。任务所有权交给服务，消息入口交给会话和窗口。
struct SessionControls {
    // 控制转发及写任务，跨重连复用。
    tasks: tokio::task::JoinSet<()>,
    // 键鼠等带时间戳消息的入口。
    control: CtrlTx,
    // 工具栏、音频等普通配置的入口。
    plain_tx: mpsc::UnboundedSender<Msg>,
    // 用来切换写流的独立通道。
    writer_tx: WriterTx,
    #[cfg(target_os = "macos")]
    // macOS 播放器的配置变更唤醒信号。
    playback: Arc<PlaybackSignal>,
}

// 会话跨连接保留的资源。帧队列和统计由窗口、接收任务、渲染线程共享，线路变化不重新创建。
#[derive(Clone)]
// 复制句柄只共享数据和发送能力，不复制窗口、接收队列或线程所有权。
struct SessionHandle {
    // 发布当前连接，供只读观察者查看路径和延迟。
    publish: watch::Sender<Connection>,
    // 同一窗口的上下文、运行状态和控制接口。
    shared: Arc<Shared>,
    // 接收任务放入视频数据，渲染线程消费，退出时显式关闭。
    frames: Arc<FrameQueue>,
    // 视频接收计数，统计任务按周期读取。
    counters: Arc<Mutex<RxCounters>>,
    // 向普通控制队列投递配置和剪贴板通知。
    plain_tx: mpsc::UnboundedSender<Msg>,
    // 向长期运行的写任务提交本轮控制流。
    writer_tx: WriterTx,
    // 主窗口用于接收音频，分屏没有此发送端。
    audio_tx: Option<mpsc::Sender<bytes::Bytes>>,
}

// 首次握手读取能力快照，之后由连接管理器独占两个接收端，避免其他任务消费切线请求。
struct SessionEvents {
    // 当前可声明的解码能力；渲染降级时通知管理器。
    hello_caps: watch::Receiver<u8>,
    // 用户线路选择，布尔值表示是否强制中转。
    line_rx: mpsc::UnboundedReceiver<bool>,
}

// 即便窗口初始化失败提前返回，也要通知阻塞中的播放线程退出。
// 播放停止守卫，覆盖握手后尚未进入窗口循环就失败的路径。
struct StopPlayback(Arc<PlaybackSignal>);
impl Drop for StopPlayback {
    // 析构只发停止请求，真正等待播放器退出由持有 JoinHandle 的一方执行。
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

// 服务按窗口而非按连接创建。断线后保留服务实例，最后一个会话所有者负责回收。
struct SessionServices {
    // 控制流跨重连保留，直到释放按键、关闭活动连接后才停止写入。
    control_tasks: tokio::task::JoinSet<()>,
    #[cfg(windows)]
    // 保持 WLAN 设置有效，随服务销毁自动释放。
    _wlan_lifetime: std::sync::mpsc::Sender<()>,
    // 启动播放器时取走，避免服务交接重复创建播放器。
    audio_rx: Option<mpsc::Receiver<bytes::Bytes>>,
    // 释放时唤醒可能正在阻塞等待数据的播放线程。
    audio_stop: Option<StopPlayback>,
    // 阻塞播放任务的回收句柄。
    player: Option<tokio::task::JoinHandle<()>>,
    // 仅有权限的主窗口创建；重连时解绑旧通道并绑定新通道。
    clipboard: Option<crate::clipsync::ViewerClipboard>,
    #[cfg(target_os = "macos")]
    // macOS 上与配置转发任务共享的唤醒对象。
    playback: Arc<PlaybackSignal>,
}

// Hello 写入后才启动本地服务，避免播放器和剪贴板初始化延迟握手。只有主窗口接管这些服务。
impl SessionServices {
    // 握手失败和渲染初始化失败都不会进入窗口循环。服务交接可能已更换端点，必须关闭当前线路。
    // 使用 rt 等待已启动的服务退出，关闭当前 endpoint，并在 trace 记录完成；不依赖窗口循环。
    fn stop_before_window(&mut self, rt: &tokio::runtime::Runtime, endpoint: &Endpoint, trace: &ViewerTrace) {
        if let Some(clipboard) = self.clipboard.take() {
            clipboard.disconnect();
        }
        drop(self.audio_stop.take());
        if let Some(player) = self.player.take() {
            let _ = rt.block_on(player);
        }
        rt.block_on(self.control_tasks.shutdown());
        rt.block_on(connect::close_endpoint(endpoint));
        trace.record(|| tracing::debug!(target: "shutdown", "Startup services stopped"));
    }

    // 主窗口首次完成 Hello 写入后启动媒体服务；只读时跳过剪贴板，重复进入不再取第二次接收端。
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

// 每条 QUIC 连接各自拥有读任务和首帧标记。旧连接的首帧不能让新连接的看门狗误判。
// 已通过握手并绑定写流的连接。退休时只回收这一代的接收任务。
struct ActiveConnection {
    // 判断当前连接是否已收到完整视频帧，独立于窗口首次呈现统计。
    first_video: rc_viewer::session::FirstVideo,
    // 用于监听关闭事件和读取路径的 QUIC 连接。
    conn: Connection,
    // 本轮控制、媒体和探路任务集合，重拨前取消并等待。
    tasks: tokio::task::JoinSet<()>,
}

// 主机返回的流参数，允许暂停或阻塞时用占位尺寸初始化窗口。
struct PictureInfo {
    // 流宽度，单位为像素。
    width: u32,
    // 流高度，单位为像素。
    height: u32,
    // 主机编码器名称；空字符串表示还未得到真实参数。
    encoder: String,
}

// 控制读任务向握手逻辑交付宽、高及编码器，通道关闭也会结束等待。
type PictureReceiver = mpsc::UnboundedReceiver<(u32, u32, String)>;

// 候选连接先接收主机状态，确认可用后才接管共享写流。隐私窗口还需等授权确认后才能启动视频。
// 候选连接已能读取消息，但尚不能向持续运行的写任务发布。通过画面和授权检查后才激活。
struct PendingConnection {
    // 候选传输，失败时不能作为当前连接继续使用。
    conn: Connection,
    // 仅属于本候选的任务，放弃候选时一并回收。
    tasks: tokio::task::JoinSet<()>,
    // 等待本轮控制流报告画面参数。
    info_rx: PictureReceiver,
    // 剪贴板绑定前暂存本轮通知和数据。
    clip: Option<Arc<crate::clipsync::PendingClip>>,
    // 激活时一次性转交给控制写任务。
    binding: WriterBinding,
    // 暂存先于激活到达的显示信息，激活后应用设置。
    dpi: Arc<Mutex<super::control::DpiRestore>>,
    // 视频接收端与首帧超时检查共享的标志。
    first_video: rc_viewer::session::FirstVideo,
    // 接收器发送关键帧等连接专属请求的通道。
    video_ctrl_tx: mpsc::UnboundedSender<Msg>,
    // 启动视频任务时消费一次，之后的事件由该任务处理。
    video_events: Option<mpsc::UnboundedReceiver<rc_viewer::video_rx::RxEvent>>,
}

impl SessionHandle {
    // 每轮都创建独立的读流、剪贴板暂存区和视频事件队列，防止旧连接的数据进入新连接。
    // 使用 rt 和 route 启动 conn 的接收任务；recv 立即交给读任务，send 暂存到待绑定对象。
    // clipboard 决定是否建立暂存区。返回 PendingConnection，此时仍可因授权变化放弃候选。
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
        sh.presentation.hint.store(crate::proto::HINT_NONE, Ordering::SeqCst);
        window::set_no_display(false);
        sh.presentation.waiting.store(false, Ordering::SeqCst);
        window::set_privacy_screen(false, String::new(), true, false);
        window::set_remote_lock_state(false, false);
        // 画面参数决定能否激活连接，视频事件交给接收任务；两个通道都只服务本轮连接。
        let (info_tx, info_rx) = mpsc::unbounded_channel();
        let (rx_ev_tx, video_events) = mpsc::unbounded_channel();
        *sh.controls.rx_events.lock().unwrap() = Some(rx_ev_tx.clone());
        // 单向流按类型分发。剪贴板尚未绑定，先用弱引用把数据交给本轮暂存区。
        let clip = clipboard.map(|_| Arc::new(crate::clipsync::PendingClip::default()));
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn_on(crate::session_log::task(crate::uni_demux::dispatch(
                conn.clone(),
                crate::uni_demux::ClipTarget::Viewer(clip.as_ref().map(Arc::downgrade)),
                self.audio_tx.clone(),
                Some(rx_ev_tx),
            )), rt);
        // 控制读任务报告画面参数和输入能力，线路策略允许时同时探测局域网直连。
        let (lock_keys, dpi) =
            spawn_ctrl_read(&mut tasks, rt, sh.clone(), self.frames.clone(), recv, clip.clone(), info_tx, route.public_pause_route(conn), !sh.context.view_only);
        if let Some((lan_ep, lan_conn)) = route.lan_upgrade_route(conn) {
            tasks.spawn_on(crate::session_log::task(connect::watch_lan_upgrade(lan_ep, lan_conn, sh.context.node_request.clone(), sh.context.trace.clone())), rt);
        }
        // 关键帧请求只属于当前连接。写任务解绑时会一起丢弃这个接收端。
        let (video_ctrl_tx, video_ctrl_rx) = mpsc::unbounded_channel();
        // 暂存写流和接收任务，等主机允许显示后再把写流装入长期运行的控制写任务。
        PendingConnection {
            conn: conn.clone(),
            tasks,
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
    // 在 rt 上为 pending 启动视频接收，复用会话帧队列和音频通道；私有分屏须先确认授权。
    fn start_video_receiver(&self, rt: &tokio::runtime::Handle, pending: &mut PendingConnection) {
        self.shared.context.trace.record(|| tracing::debug!(target: "task", "Starting video receiver"));
        pending.tasks.spawn_on(crate::session_log::task(video_rx::run(
            pending.conn.clone(),
            self.frames.clone(),
            pending.first_video.received.clone(),
            pending.video_ctrl_tx.clone(),
            pending.video_events.take(),
            self.counters.clone(),
            None,
            self.audio_tx.clone(),
        )), rt);
    }

    // 绑定新写流后再同步 DPI 和断开锁屏策略，避免把设置写到上一条连接。
    // 消费候选并发布快照、写流和显示偏好，返回只保留连接级生命周期资源的 ActiveConnection。
    fn activate_connection(&self, pending: PendingConnection) -> ActiveConnection {
        let sh = &self.shared;
        // 先公布活动连接，再发送绑定通知，让退出路径和首帧统计读到当前连接。
        self.publish.send_replace(pending.conn.clone());
        let _ = self.writer_tx.send(Some(pending.binding));
        pending.dpi.lock().unwrap().connected(&sh.controls.ctrl, sh.presentation.hint.load(Ordering::Acquire));
        if window::privacy_allowed() && !window::detached() {
            let _ = sh.controls.ctrl.send(Msg::SetLockOnDisconnect { on: crate::quality::lock_on_disconnect() });
        }
        window::game_mouse::connected(true);
        ActiveConnection { conn: pending.conn, tasks: pending.tasks, first_video: pending.first_video }
    }
}

// 窗口循环及渲染线程共同构成的展示端。网络重连不重复创建它们。
struct SessionWindow {
    // 焦点、关闭标志等平台窗口状态。
    state: Arc<WindowState>,
    // 等待渲染退出前必须先关闭帧队列。
    render: std::thread::JoinHandle<()>,
    #[cfg(windows)]
    // Windows 独立 UI 线程的操作句柄，调用方通过它等待关窗。
    viewer: window::ViewerWindowHandle,
}

impl SessionWindow {
    // Windows 等待窗口线程通知，其他平台在调用线程驱动事件循环，直至窗口关闭。
    fn wait_until_closed(&self) {
        // Windows 的 UI 线程已在拨号时启动，其他平台在当前主线程运行消息循环。
        #[cfg(windows)]
        self.viewer.wait_closed();
        #[cfg(not(windows))]
        window::run_loop();
    }

    // 按平台接入画面。这里仅依赖已准备的显示资源，不再判断窗口由哪个入口启动。
    // 从 session 借用队列和控制入口，按 picture 更新尺寸并消费 presentation；返回带渲染线程的窗口。
    fn attach(
        session: &SessionHandle,
        picture: &PictureInfo,
        presentation: ViewerPresentation,
    ) -> Result<Self> {
        #[cfg(all(debug_assertions, target_os = "macos"))]
        if std::env::var_os("AIDESK_TEST_VIEWER_FAIL_RENDER").is_some() && std::env::var_os("AIDESK_TEST_VIEWER_SECOND_SCREEN").is_some() {
            bail!("test renderer initialization failure");
        }
        let (sh, frames) = (&session.shared, &session.frames);
        let ctrl_tx = &sh.controls.ctrl;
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
        let wstate = WindowState::new(ctrl_tx.clone(), (width, height), !sh.context.view_only, false);
        #[cfg(not(windows))]
        let hwnd = window::create(wstate.clone(), &presentation.title, window::initial_client_size((width, height)))?;
        // 窗口就绪后、渲染线程开始呈现前上报，确保首帧不会早于 connected。
        sh.presentation.paused.report_connected(status);
        // 手柄只由可控制的主窗口转发，分离窗口不重复捕获。
        if sh.context.primary && !sh.context.view_only {
            #[cfg(windows)]
            let gamepad = crate::gamepad::GamepadViewer::start_with_window(
                ctrl_tx.clone(),
                wstate.focused.clone(),
                sh.controls.gamepad_ready.clone(),
                viewer.clone(),
            );
            #[cfg(not(windows))]
            let gamepad = crate::gamepad::GamepadViewer::start(ctrl_tx.clone(), wstate.focused.clone(), sh.controls.gamepad_ready.clone());
            *sh.controls.gamepad.lock().unwrap() = Some(gamepad);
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
        Ok(Self {
            state: wstate,
            render,
            #[cfg(windows)]
            viewer,
        })
    }
}

// 把渲染错误转成关闭状态，先标记后台停止再延时关窗，避免误判为用户主动退出。
pub(super) fn render_error(sh: &Shared, e: anyhow::Error) {
    let why = format!("{}: {e:#}", tr("本机无法显示远程画面", "This PC cannot display the remote picture"));
    log!("render: {e:#}");
    sh.lifecycle.request_stop();
    closed_status(why.clone());
    crate::toolbar::closed(&why);
    std::thread::sleep(CLOSED_NOTICE);
    window::close();
}

// 将退出意图转换成 QUIC 应用关闭码及线上的原因字节，只给主动退出使用用户关闭码。
pub(super) fn viewer_close(voluntary: bool) -> (u32, &'static [u8]) {
    if voluntary { (net::CLOSE_USER_EXIT, b"window closed") } else { (0, b"viewer stopped") }
}

#[test]
// 验证后台失败与主动关窗使用不同关闭码。
fn only_voluntary_window_close_signals_user_exit() {
    assert_eq!(viewer_close(true).0, net::CLOSE_USER_EXIT);
    assert_ne!(viewer_close(false).0, net::CLOSE_USER_EXIT);
}

// 递增编码代次并按 caps 投递编码请求；控制写任务已退出时返回错误。
fn send_codec_change(ctrl: &CtrlTx, caps: u8, epoch: &mut u32) -> Result<()> {
    // 能力只会收紧，最多从 HEVC 4:4:4 降至 HEVC 4:2:0，再降至 H.264。
    *epoch += 1;
    let hevc = caps & CAN_HEVC != 0;
    ctrl.send(Msg::SetCodec { hevc, yuv444: hevc && caps & CAN_HEVC444 != 0, epoch: *epoch }).map_err(|_| anyhow!("control writer stopped"))
}

// 返回按当前语言选择的主机无响应提示。
fn silent_text() -> &'static str {
    tr("对方没有回应，连接已断开", "Remote PC stopped responding; disconnected")
}

// 根据关闭码选择本地提示，必要时结合协议约定的采集失败原因生成说明。
fn peer_close_text(code: u64, reason: &[u8]) -> String {
    if code == u64::from(crate::proto::CLOSE_CAPTURE_FAILED) {
        return rc_viewer::session::capture_failure_text(close_text(code as u32), reason);
    }
    close_text(code as u32).into()
}

/// 将连接错误映射为可显示的断开原因；无需提示的本地关闭允许返回 None。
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

/// 将关闭原因转换成拒绝说明；本地关闭返回 None。隐私失败时可附带已经清洗的补充信息。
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
                // 父进程按行解析状态，附加说明不能引入新行或额外字段。
                format!("{why}: {}", detail.replace(['\r', '\n', '\t'], " "))
            } else {
                why
            }
        }
        ConnectionError::TimedOut => silent_text().to_string(),
        e => format!("{}{e}", tr("连接断开：", "Disconnected: ")),
    })
}

/// 发布当前写流对应的锁定键掩码，并同步平台窗口是否启用该功能。
fn set_lock_keys_supported(supported: u8) {
    local().lock_keys_supported.store(supported, Ordering::Release);
    window::enable_lock_keys(supported != 0);
}

// 判断提示是否会阻塞画面。普通状态和权限提升提示不触发占位显示。
fn is_blocking_hint(hint: u8) -> bool {
    !matches!(hint, crate::proto::HINT_NONE | crate::proto::HINT_ELEVATED)
}

// 检查当前连接的关闭原因是否明确要求服务交接，不把一般丢包当成交接。
fn is_handoff_close(conn: &Connection) -> bool {
    classify_close(conn.close_reason().as_ref()) == CloseAction::Retry(CoreRejoin::Handoff)
}

// 给协议关闭码短暂到达时间，返回明确的布局、授权或终止原因；无明确拒绝时返回 None。
async fn check_terminal_refusal(conn: &Connection) -> Option<ConnectionError> {
    if conn.close_reason().is_none() {
        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
    }
    conn.close_reason()
        .filter(|reason| matches!(classify_close(Some(reason)), CloseAction::LayoutBusy | CloseAction::PrivacyRebind | CloseAction::End(Some(1..))))
}

#[derive(Debug, PartialEq, Eq)]
// 终止重连后给窗口的指令，两个分支都携带用户可读原因。
enum ReconnectRefusal {
    // 分屏目标不可用时立即退出，避免保留无效窗口。
    CloseImmediately(String),
    // 其余拒绝先展示原因，再关闭窗口。
    NotifyAndClose(String),
}

// 根据是否分屏、关闭原因和隐私错误决定立即退出还是保留短暂提示。
fn reconnect_refusal_action(detached: bool, reason: &ConnectionError, privacy_err: Option<&str>) -> ReconnectRefusal {
    let why = refusal(reason.clone(), privacy_err).unwrap_or_else(|| tr("对方结束了会话", "Session ended by remote PC").to_owned());
    if detached && (terminal_close_code(reason) == Some(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) || private_capture_failure(reason).is_some()) {
        ReconnectRefusal::CloseImmediately(why)
    } else {
        ReconnectRefusal::NotifyAndClose(why)
    }
}

/// 自动重新加入的原因；用户主动切线由单独事件处理。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rejoin {
    /// 主机切换到后台服务，允许重新建立连接。
    Handoff,
    /// 等父窗口再次授权后再恢复本屏画面。
    Privacy,
    /// 非预期断线或主机长时间静默。
    Lost,
}

/// 仅识别需要刷新私有显示授权的协议关闭原因。
pub(super) fn privacy_rebind(reason: &ConnectionError) -> bool {
    classify_close(Some(reason)) == CloseAction::PrivacyRebind
}

// 显示布局或驱动可能在父窗口列表不变时自行恢复。
// 同一授权允许额外重试两次，之后等待父窗口发布新版本。
// 按授权版本 attempt 统计布局繁忙次数，必要时更新已消费版本 bound；返回真表示已按授权规则处理。
fn park_refused_scope(reason: &ConnectionError, attempt: u64, bound: &mut u64, retries: &mut (u64, u8)) -> bool {
    match classify_close(Some(reason)) {
        CloseAction::LayoutBusy => {
            if retries.0 != attempt {
                *retries = (attempt, 0);
            }
            // 同一版本允许额外重试两次，耗尽后等待父窗口发布更高版本，避免无限重拨。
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

// 将关闭原因及本地静默标志映射到可恢复原因；正常关闭和明确拒绝不重拨。
pub(super) fn rejoin_for(reason: &ConnectionError, silent: bool) -> Option<Rejoin> {
    match classify_close(Some(reason)) {
        CloseAction::Retry(CoreRejoin::Lost) => Some(Rejoin::Lost),
        CloseAction::Retry(CoreRejoin::Handoff) => Some(Rejoin::Handoff),
        CloseAction::End(None) if silent && matches!(reason, ConnectionError::LocallyClosed) => Some(Rejoin::Lost),
        _ => None,
    }
}

/// 仅区分协议明确报告的私有分屏采集故障。
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrivateCaptureFailure {
    // 目标屏幕暂时无法启动采集。
    Unavailable,
    // 已经建立的采集过程中断。
    Interrupted,
}

impl PrivateCaptureFailure {
    // 返回与采集故障阶段对应的本地化提示。
    fn text(self) -> &'static str {
        match self {
            Self::Unavailable => capture_unavailable_text(),
            Self::Interrupted => capture_interrupted_text(),
        }
    }
}

// 先校验应用关闭码，再匹配约定的原因字节；未知原因返回 None，交给通用路径处理。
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
