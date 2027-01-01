use super::connection::{RELAY_TRY, Route, ViewerInput, ViewerPresentation};
use super::control::{coalesce_ctrl, drain_stale_inputs_for_reconnect, encode_stamped_batch, spawn_ctrl_read, spawn_watchdog};
use super::stats::{StatsOptions, script_loop, stats_loop};
use super::*;
#[cfg(not(target_os = "macos"))]
use crate::audio::PlayerSignal as PlaybackSignal;
#[cfg(target_os = "macos")]
use crate::audio::wasapi::PlaybackSignal;
use rc_viewer::control::{MousePacer, terminal_close_code};
use rc_viewer::session::{CloseAction, REJOIN_FOR, Rejoin as CoreRejoin, RejoinAttempts, classify_close};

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

fn make_sim(a: &ViewArgs) -> Option<crate::lossim::LossSim> {
    (a.sim_loss > 0.0).then(|| crate::lossim::LossSim::new(a.sim_loss, a.sim_burst, now_us() ^ 0x9E37_79B9_7F4A_7C15))
}

pub(super) type HelloStreams = Result<(SendStream, RecvStream, Instant), String>;

pub(super) async fn send_hello(conn: &Connection, hello: Msg, primary: bool) -> HelloStreams {
    // Hello 和后续输入共用这一条双向流。先取得读写两端，握手成功后分别交给读任务和写任务。
    let (mut send, recv) = conn.open_bi().await.map_err(|e| format!("{}: {e:#}", tr("打开控制通道失败", "Failed to open control channel")))?;
    let send_err = |e| format!("{}: {e:#}", tr("发送连接请求失败", "Failed to send connection request"));
    send.write_all(&hello.encode()).await.map_err(send_err)?;
    // 时间戳只覆盖 Hello 写入，不等主机回复，也不包含后续音频配置的写入时间。
    let sent = Instant::now();
    if primary {
        // 只有主窗口发送音频偏好，避免分屏窗口反复改变同一台主机的音频设置。
        send.write_all(&Msg::Audio(crate::audio::config::choice()).encode()).await.map_err(send_err)?;
    }
    Ok((send, recv, sent))
}

// 只交接一次首次连接。first_stream 保留 Hello 的发送错误，供服务交接恢复流程判断。
pub(super) struct ConnectedViewer {
    pub trace: ViewerTrace,
    pub route: Route,
    pub conn: Connection,
    pub initial_dial: InitialDial,
    pub first_stream: HelloStreams,
    pub caps: u8,
    pub input: ViewerInput,
    pub presentation: ViewerPresentation,
}

// 接手 run_core 的首次连接和 Hello 发送结果，管理一个查看窗口的整个会话。
// 窗口、渲染线程和控制写任务跨重连复用。控制读流、视频接收、单向流分发和看门狗
// 随 QUIC 连接更换。首次握手在当前线程等待，运行中的重连交给后台任务。
pub(super) fn run_connected(runtime: &tokio::runtime::Runtime, args: &ViewArgs, connected: ConnectedViewer) -> Result<()> {
    // 拆开首拨移交的资源。route 可能在服务交接时被替换，输入和渲染资源则归整个窗口持有。
    let ConnectedViewer { trace, mut route, conn, initial_dial, first_stream, caps, input, presentation } = connected;
    // 会话级资源一直保留到窗口退出。每次重连只替换网络连接及其接收任务。
    #[cfg(windows)]
    let _wlan_lifetime = keep_wlan_low_latency_until_exit()?;
    // 准备可选的光标调试目录并记录此刻选中的线路。这里还没有收到桌面画面参数。
    prepare_connected_viewer(args, &conn, &initial_dial)?;

    // 先接管输入队列，再接入配置消息。早期窗口的时间基准必须和已入队的事件一起保留。
    let controls = start_session_controls(runtime, input, trace.clone())?;
    // 把长期共享状态、只由监督任务消费的事件、退出时需要回收的服务分别交给对应持有者。
    let (session, mut events, mut services) = initialize_session(args, &route, &conn, initial_dial, caps, controls, trace);

    // 首次握手可能跨越主机服务交接。成功后接管的是最终连接，不能再使用最初的流和任务。
    // 在握手前保存父窗口授权版本，隐私屏切换后据此识别过期的分屏连接。
    let bound_scope = crate::popout_link::revision();
    let trace = &session.shared.trace;
    // 此计时从接管首流后开始，包含等待主机响应和可能发生的服务交接。
    let handshake_started = Instant::now();
    let (active, picture) =
        complete_initial_handshake(runtime, args, &session, &mut services, &mut route, conn, first_stream, &mut events.hello_caps)
            .inspect_err(|e| trace.failure("desktop_handshake", e))?;
    // 没有编码器名称时使用占位尺寸。此日志只表示可以进入窗口阶段，真正呈现由 on_first_frame 记录。
    trace.record(|| tracing::info!(target: "handshake", width = picture.width, height = picture.height,
        placeholder = picture.encoder.is_empty(), elapsed_ms = handshake_started.elapsed().as_millis(), "Desktop handshake complete"));
    // 让首拨期间准备好的展示资源接入会话帧队列。失败时不会创建后续的重连监督任务。
    trace.record(|| tracing::debug!(target: "window", width = picture.width, height = picture.height, platform = std::env::consts::OS, "Preparing presentation"));
    let window = open_window_and_start_rendering(args, &session, &picture, presentation)
        .inspect_err(|e| trace.failure("window_render", e))?;
    trace.record(|| tracing::info!(target: "session", "Renderer attached, monitoring connection"));

    // 窗口和渲染线程已经就绪，后台任务可以开始监测连接、处理切线和重连。
    start_session_monitoring(runtime, args, &session, &window.state, picture.encoder, route.link.uses_node());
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
        // 这里只复制复位信号，播放器的停止句柄留给 shutdown_session。
        audio_reset: services.audio_stop.as_ref().map(|stop| stop.0.clone()),
    };
    // 从这一步起由监督任务维护活动连接。主线程不能再假定首拨连接一直有效。
    runtime.spawn(crate::session_log::task(reconnect.monitor_connection(active)));
    if let Some(path) = args.script.clone() {
        // 可选脚本与真实窗口使用相同的共享状态和帧队列。
        let (sh, frames) = (session.shared.clone(), session.frames.clone());
        runtime.spawn(crate::session_log::task(async move { script_loop(&sh, &frames, &path).await }));
    }

    // 在当前线程等待窗口退出，先停本地生产者和播放器，再关闭最后一条活动线路。
    window.wait_until_closed();
    // 窗口事件循环结束后统一回收服务，随后调用者 run_core 还会处理保留的拨号租约。
    shutdown_session(runtime, &session, window, services);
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

// 光标转储是可选的诊断功能。这里记录首次 QUIC 路径，主机仍可能在握手时要求交接。
fn prepare_connected_viewer(a: &ViewArgs, conn: &Connection, initial_dial: &InitialDial) -> Result<()> {
    if let Some(dir) = &a.cursor_dump {
        std::fs::create_dir_all(dir)?;
        window::set_cursor_dump(dir.clone());
    }
    let (k, addr, rtt) = net::selected_path(conn);
    log!("connected in {} ms via {} {addr} (rtt {rtt:.0} ms)", initial_dial.t_start.elapsed().as_millis(), net::path_label(k));
    Ok(())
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

// 转发任务和写任务只启动一次。窗口输入自带时间戳，配置消息由转发任务包装后进入同一队列。
fn start_session_controls(rt: &tokio::runtime::Runtime, input: ViewerInput, trace: ViewerTrace) -> Result<SessionControls> {
    // 同一个发送端也保存在窗口状态中，不能在这里重建队列或重置输入时钟。
    let ViewerInput { control: ctrl_tx, receiver: ctrl_rx, epoch: input_epoch } = input;
    let plain_ctrl = ctrl_tx.clone();
    #[cfg(target_os = "macos")]
    let playback = Arc::new(PlaybackSignal::new()?);
    #[cfg(target_os = "macos")]
    let config_wake = playback.clone();
    // 画质和音频配置通过 plain_tx 发送普通消息，再由转发任务汇入窗口输入共用的控制队列。
    let (plain_tx, mut plain_rx) = mpsc::unbounded_channel::<Msg>();
    rt.spawn(crate::session_log::task(async move {
        while let Some(m) = plain_rx.recv().await {
            // macOS 音频配置变化时唤醒播放器，使静音期间的变更也能生效。
            #[cfg(target_os = "macos")]
            if matches!(m, Msg::Audio(_)) {
                config_wake.notify();
            }
            if plain_ctrl.send_plain(m).is_err() {
                break;
            }
        }
    }));
    // writer_tx 只负责切换写入目标。Some 交付新控制流、锁定键能力和该连接专用的消息队列，
    // None 解除绑定，发送端全部释放才结束写任务。断线期间共享队列仍可接收设置变更。
    let (writer_tx, writer_rx) = mpsc::unbounded_channel();
    rt.spawn(crate::session_log::task(run_control_writer(writer_rx, ctrl_rx, input_epoch, trace)));
    Ok(SessionControls {
        control: ctrl_tx,
        plain_tx,
        writer_tx,
        #[cfg(target_os = "macos")]
        playback,
    })
}

// 高频鼠标移动按约 125 Hz 合并。空闲后的第一次移动立即发出，点击、按键和滚轮前先发待处理的位置。
async fn run_control_writer(
    mut writer_rx: mpsc::UnboundedReceiver<Option<WriterBinding>>,
    mut ctrl_rx: mpsc::UnboundedReceiver<StampedMsg>,
    input_epoch: Instant,
    trace: ViewerTrace,
) {
    trace.record(|| tracing::debug!(target: "task", "Control writer started"));
    let mut pacer = MousePacer::default();
    let mut current: Option<(SendStream, Option<mpsc::UnboundedReceiver<Msg>>)> = None;
    let mut active_lock_keys: Option<watch::Receiver<u8>> = None;
    let mut carried: Vec<StampedMsg> = Vec::with_capacity(8);
    let mut batch: Vec<StampedMsg> = Vec::with_capacity(16);
    let mut wire: Vec<u8> = Vec::with_capacity(256);
    // writer_rx 的外层 Option 表示通道是否还存在，内层 Option 表示当前是否绑定了连接。
    // 多个分支同时就绪时按顺序处理，先切换连接，再处理能力和连接专属消息，最后处理窗口输入。
    // carried 暂存断线时保留的设置，batch 和 wire 分别复用消息批次与编码缓冲区。
    loop {
        tokio::select! {
            biased;
            w = writer_rx.recv() => match w {
                Some(Some((mut stream, mut lock_keys, mut conn_ctrl_rx))) => {
                    set_lock_keys_supported(0);
                    pacer = MousePacer::default();
                    // 先写入断线期间保留的设置和新连接的待发消息，成功后再发布锁定键能力。
                    if !write_pending_controls_on_bind(
                        &mut stream, &mut ctrl_rx, &mut conn_ctrl_rx, &mut carried, &mut batch, &mut wire, &trace,
                    ).await {
                        current = None;
                        active_lock_keys = None;
                        continue;
                    }
                    trace.record(|| tracing::debug!(target: "control", "Control writer bound"));
                    current = Some((stream, Some(conn_ctrl_rx)));
                    set_lock_keys_supported(*lock_keys.borrow_and_update());
                    active_lock_keys = Some(lock_keys);
                    continue;
                }
                Some(None) => {
                    set_lock_keys_supported(0);
                    active_lock_keys = None;
                    pacer = MousePacer::default();
                    current = None;
                    trace.record(|| tracing::debug!(target: "control", "Control writer unbound"));
                    // 丢弃旧输入，仅保留持久设置。释放旧队列后，旧连接的关键帧请求不会进入新流。
                    let mut drained = Vec::new();
                    drain_stale_inputs_for_reconnect(&mut ctrl_rx, &mut drained);
                    carried.extend(drained);
                    continue;
                }
                None => break,
            },
            // 只接受当前读任务协商的锁定键能力。读端退出时清零，防止沿用旧掩码。
            changed = async {
                active_lock_keys.as_mut().expect("guarded").changed().await
            }, if current.is_some() && active_lock_keys.is_some() => {
                if changed.is_ok() {
                    set_lock_keys_supported(*active_lock_keys.as_mut().unwrap().borrow_and_update());
                } else {
                    set_lock_keys_supported(0);
                    active_lock_keys = None;
                }
                continue;
            }
            // 专属通道关闭只停用这个分支，共享输入仍可继续发送。
            m = async {
                current.as_mut().expect("guarded").1.as_mut().expect("guarded").recv().await
            }, if current.as_ref().is_some_and(|(_, rx)| rx.is_some()) => {
                let Some(first) = m else {
                    if let Some((_, rx)) = current.as_mut() {
                        *rx = None;
                    }
                    continue;
                };
                batch.clear();
                batch.push(StampedMsg::plain(first));
                if let Some((_, Some(rx))) = current.as_mut() {
                    while let Ok(next) = rx.try_recv() {
                        batch.push(StampedMsg::plain(next));
                    }
                }
            }
            m = ctrl_rx.recv(), if current.is_some() => {
                let Some(first) = m else { break };
                // 只过滤共享输入。连接专属的关键帧请求不能被鼠标节流延迟。
                prepare_window_input_batch(first, &mut ctrl_rx, &mut batch, &mut pacer, input_epoch);
            }
            // 即使鼠标已经停止移动，也要在节流期限到达后发送最后一个仍有效的位置。
            _ = async {
                tokio::time::sleep_until(pacer.deadline().expect("pending move").into()).await;
            }, if pacer.deadline().is_some() => {
                pacer.discard_stale(|t| window::game_mouse::accepts_motion(false, t, input_epoch.elapsed().as_millis() as u64));
                if let Some(m) = pacer.flush(Instant::now())
                    && let Some((s, _)) = current.as_mut()
                {
                    wire.clear();
                    encode_stamped_batch(&mut wire, std::iter::once(m));
                    if s.write_all(&wire).await.is_err() {
                        set_lock_keys_supported(0);
                        current = None;
                    }
                }
                continue;
            }
        }
        // 只有连接专属消息和窗口输入会留下非空批次。写入失败时解除绑定，等待下一条写流。
        if batch.is_empty() {
            continue;
        }
        let (stream, _) = current.as_mut().expect("batch requires an active stream");
        wire.clear();
        let controls = logged_controls(&trace, batch.iter());
        encode_stamped_batch(&mut wire, batch.drain(..));
        let sent = stream.write_all(&wire).await.is_ok();
        report_controls(&trace, controls, sent);
        if !sent {
            set_lock_keys_supported(0);
            active_lock_keys = None;
            current = None;
            pacer = MousePacer::default();
        }
    }
    set_lock_keys_supported(0);
}

// 只保留白名单中的设置。不能输出整个 Msg，输入、剪贴板和授权数据也经由此处。
fn logged_controls<'a>(trace: &ViewerTrace, batch: impl Iterator<Item = &'a StampedMsg>) -> Vec<Msg> {
    if !trace.enabled(tracing::Level::INFO) { return Vec::new(); }
    batch.filter_map(|item| match &item.msg {
        m @ (Msg::Quality(_) | Msg::SetDesktopResolution { .. } | Msg::SelectMonitor { .. } | Msg::Audio(_)) => Some(m.clone()),
        _ => None,
    }).collect()
}

fn report_controls(trace: &ViewerTrace, controls: Vec<Msg>, sent: bool) {
    for msg in controls {
        trace.record(|| match msg {
            Msg::Quality(q) => tracing::debug!(target: "control", sent, fps = q.fps, max_kbps = q.kbps,
                short_side = q.short, yuv444 = q.yuv444, "Quality request write result"),
            Msg::SetDesktopResolution { width, height } => tracing::info!(target: "display", sent, width, height, "Desktop resolution request"),
            Msg::SelectMonitor { index } => tracing::info!(target: "display", sent, index, "Display selection request"),
            Msg::Audio(cfg) => tracing::debug!(target: "audio", sent, enabled = cfg.enabled, channels = cfg.channels,
                lossless = cfg.lossless, "Audio request write result"),
            _ => (),
        });
    }
}

// 输入控制流优先于音频和剪贴板。重绑时丢弃旧鼠标、按键等瞬时消息，避免在新桌面重放。
async fn write_pending_controls_on_bind(
    stream: &mut SendStream,
    ctrl_rx: &mut mpsc::UnboundedReceiver<StampedMsg>,
    conn_ctrl_rx: &mut mpsc::UnboundedReceiver<Msg>,
    carried: &mut Vec<StampedMsg>,
    batch: &mut Vec<StampedMsg>,
    wire: &mut Vec<u8>,
    trace: &ViewerTrace,
) -> bool {
    let _ = stream.set_priority(100);
    // Windows 还要同步重置指针状态，避免清空队列时产生跨连接的拖动。
    #[cfg(windows)]
    window::reset_pointer_and_drain(|| drain_stale_inputs_for_reconnect(ctrl_rx, batch));
    #[cfg(not(windows))]
    drain_stale_inputs_for_reconnect(ctrl_rx, batch);
    // 新连接可能在绑定前已请求关键帧。这些消息必须保留，排列在先前积累的设置之后。
    while let Ok(message) = conn_ctrl_rx.try_recv() {
        batch.push(StampedMsg::plain(message));
    }
    if carried.is_empty() && batch.is_empty() {
        return true;
    }
    wire.clear();
    let controls = logged_controls(trace, carried.iter().chain(batch.iter()));
    encode_stamped_batch(wire, carried.drain(..).chain(batch.drain(..)));
    let sent = stream.write_all(wire).await.is_ok();
    report_controls(trace, controls, sent);
    sent
}

// 只取当前已经到达的输入，避免等待下一条消息拖慢这一批。相对和绝对移动分别检查有效期。
fn prepare_window_input_batch(
    first: StampedMsg,
    ctrl_rx: &mut mpsc::UnboundedReceiver<StampedMsg>,
    batch: &mut Vec<StampedMsg>,
    pacer: &mut MousePacer,
    input_epoch: Instant,
) {
    batch.clear();
    batch.push(first);
    while let Ok(next) = ctrl_rx.try_recv() {
        batch.push(next);
    }
    // 节流器中也可能有上次暂存的移动，和新输入使用同一时间基准判定是否过期。
    let now = input_epoch.elapsed().as_millis() as u64;
    pacer.discard_stale(|t| window::game_mouse::accepts_motion(false, t, now));
    batch.retain(|p| match p.msg {
        Msg::LockKeys { valid, .. } => valid & local().lock_keys_supported.load(Ordering::Acquire) != 0,
        Msg::MouseMove { .. } => window::game_mouse::accepts_motion(false, p.tick_ms, now),
        Msg::MouseDelta { .. } => window::game_mouse::accepts_motion(true, p.tick_ms, now),
        _ => true,
    });
    if batch.is_empty() {
        return;
    }
    // 先合并连续移动，再按发送间隔节流。按键和点击仍保持原顺序。
    coalesce_ctrl(batch);
    pacer.pace(batch, Instant::now());
}

// 会话跨连接保留的资源。帧队列和统计由窗口、接收任务、渲染线程共享，线路变化不重新创建。
#[derive(Clone)]
struct ViewerSession {
    shared: Arc<Shared>,
    frames: Arc<FrameQueue>,
    counters: Arc<Mutex<RxCounters>>,
    plain_tx: mpsc::UnboundedSender<Msg>,
    writer_tx: WriterTx,
    audio_tx: mpsc::Sender<bytes::Bytes>,
    primary: bool,
    view_only: bool,
    device_id: String,
    initial_screen: crate::quality::Screen,
    sim_loss: f64,
    sim_burst: f64,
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
    fn start_once(&mut self, rt: &tokio::runtime::Runtime) -> Result<()> {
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
        // 剪贴板不可用不影响画面和输入。
        self.clipboard = crate::clipsync::ViewerClipboard::start(rt.handle().clone()).map_err(|e| log!("clipboard sharing off: {e:#}")).ok();
        Ok(())
    }
}

fn initialize_session(
    a: &ViewArgs,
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
    #[cfg(windows)]
    if let Some(spec) = local().spec.get() {
        spec.caps.set(hello_caps.clone()).expect("single initial desktop session");
    }
    // 跨线程共享的是本窗口的状态。连接切换时替换其中的活动句柄，保留统计、帧队列及日志归属。
    let sh = Arc::new(Shared {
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
        active_ep: Mutex::new(route.lease.clone()),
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
    let id = a.id.to_string();
    // 线路选择单独交给重连任务处理。画质和音频配置通过控制流发送，只有主窗口接管音频。
    crate::quality::line_used(route.relay_only, !a.relay_only);
    // 切线会重建端点，必须由监督任务串行执行；画质等普通配置仍沿控制流发送。
    let (line_tx, line_rx) = mpsc::unbounded_channel::<bool>();
    if !route.link.own().is_empty() {
        crate::quality::connect_line(line_tx);
    }
    let init_screen = crate::quality::screen();
    crate::quality::connect(plain_tx.clone());
    let primary = a.display.is_none();
    if primary {
        crate::audio::config::connect(plain_tx.clone());
    }
    // 有界音频队列限制积压；帧队列由渲染线程持续消费，恢复连接时无需重建窗口。
    let (audio_tx, audio_rx) = mpsc::channel::<bytes::Bytes>(crate::uni_demux::AUDIO_PACKETS);
    let frames = Arc::new(FrameQueue::default());
    let counters = Arc::new(Mutex::new(RxCounters::default()));
    let sim = make_sim(a);
    if let Some(s) = &sim {
        log!("simulated loss: {} of the video datagrams", s.describe());
    }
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
        sim_loss: a.sim_loss,
        sim_burst: a.sim_burst,
    };
    // 先保存音频接收端，主窗口首次成功写入 Hello 后再启动服务，避免交接期间重复启动。
    let services = SessionServices {
        audio_rx: Some(audio_rx),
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
                self.primary.then(|| self.audio_tx.clone()),
                Some(rx_ev_tx),
            )))
            .abort_handle();
        // 控制读任务报告画面参数和输入能力，线路策略允许时同时探测局域网直连。
        let (read, lock_keys, dpi) =
            spawn_ctrl_read(rt, sh.clone(), self.frames.clone(), recv, clip.clone(), info_tx, route.public_pause_route(conn), !self.view_only);
        if let Some((lan_ep, lan_conn)) = route.lan_upgrade_route(conn) {
            rt.spawn(crate::session_log::task(connection::watch_lan_upgrade(lan_ep, lan_conn, sh.trace.clone())));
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
        let sim = (self.sim_loss > 0.0).then(|| crate::lossim::LossSim::new(self.sim_loss, self.sim_burst, now_us() ^ 0x9E37_79B9_7F4A_7C15));
        self.shared.trace.record(|| tracing::debug!(target: "task", "Starting video receiver"));
        rt.spawn(crate::session_log::task(video_rx::run(
            pending.conn.clone(),
            self.frames.clone(),
            pending.first_video.received.clone(),
            pending.video_ctrl_tx.clone(),
            pending.video_events.take(),
            self.counters.clone(),
            sim,
            self.primary.then(|| self.audio_tx.clone()),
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

// 首次握手只在服务交接时重拨。窗口关闭由 while_open 传回，主机拒绝则优先展示其具体原因。
#[allow(clippy::too_many_arguments)]
fn complete_initial_handshake(
    rt: &tokio::runtime::Runtime,
    a: &ViewArgs,
    session: &ViewerSession,
    services: &mut SessionServices,
    route: &mut Route,
    mut conn: Connection,
    first_stream: HelloStreams,
    hello_caps: &mut watch::Receiver<u8>,
) -> Result<(ActiveConnection, PictureInfo)> {
    let sh = &session.shared;
    let primary = session.primary;
    let id = &session.device_id;
    let init_screen = session.initial_screen;
    // 用 take 消费一次首拨结果。后续循环一定属于服务交接，需要重新打开控制流。
    let mut first_stream = Some(first_stream);
    let mut handoff_deadline: Option<Instant> = None;
    loop {
        let mut privacy_error = None;
        // Windows 为每条连接更新输入注入标记，避免把本次注入的事件再次发回。
        #[cfg(windows)]
        window::set_inject_loop_guard(crate::keys::connection_inject_tag(id, &conn)?);
        if primary {
            window::reset_vdisplay_memory();
            window::reset_session_monitor_dpi();
        }
        // 首次直接消费 run_core 传入的结果，包括发送失败的情况。交接后原流已失效，
        // 必须使用新连接和当前配置重新发送 Hello。
        let opened = match first_stream.take() {
            Some(first) => first,
            None => {
                let choice = crate::quality::choice();
                let restore = if primary { crate::quality::restore_vdisplays(id, a.view_only) } else { Vec::new() };
                let hello =
                    desktop_hello(hello_caps, route.link.proof(), choice.quality(init_screen), hello_vdisplay(id, a.view_only, true), restore);
                rt.block_on(while_open(Some(&conn), send_hello(&conn, hello, primary)))?
            }
        };
        let open_error = match opened {
            Ok((send, recv, sent)) => {
                // 记录首次写入成功的时间，服务交接时不覆盖它。
                let _ = sh.startup.hello.set(sent);
                if primary {
                    services.start_once(rt)?;
                }
                // 先启动控制和媒体接收，再等待画面参数，避免阻塞负责产生这些参数的任务。
                let mut pending = session.start_connection_readers(rt.handle(), route, &conn, send, recv, services.clipboard.as_ref());
                sh.trace.record(|| tracing::debug!(target: "stream", "Control stream opened and readers started"));
                let video = session.start_video_receiver(rt.handle(), &mut pending);
                sh.trace.record(|| tracing::debug!(target: "handshake", timeout_ms = 18000, approval_timeout_ms = 55000, "Waiting for host response"));
                let picture = rt.block_on(while_open(Some(&conn), wait_for_initial_picture(sh, &conn, &mut pending.info_rx)))?;
                match picture {
                    Ok((width, height, encoder)) => {
                        // 收到参数或允许占位显示后，才向主机转发本地输入和剪贴板。
                        if let (Some(clipboard), Some(clip)) = (&services.clipboard, pending.clip.take()) {
                            clipboard.bind(&conn, session.plain_tx.clone(), clip);
                        }
                        *sh.last_heard.lock().unwrap() = Instant::now();
                        let active = session.activate_connection(pending, video);
                        return Ok((active, PictureInfo { width, height, encoder }));
                    }
                    Err(message) => {
                        // 停止本轮任务，保留主机报告的隐私错误供拒绝提示使用。
                        if let Some(clipboard) = &services.clipboard {
                            clipboard.disconnect();
                        }
                        pending.read.abort();
                        video.abort();
                        pending.uni.abort();
                        if conn.close_reason().is_none() {
                            conn.close(0u32.into(), b"timeout");
                        }
                        privacy_error = window::privacy_error();
                        message
                    }
                }
            }
            Err(message) => {
                // 控制流先于 QUIC 关闭原因到达时，短暂等待主机的交接或拒绝通知。
                rt.block_on(async {
                    if conn.close_reason().is_none() {
                        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
                    }
                });
                message
            }
        };
        if is_handoff_close(&conn) {
            sh.trace.record(|| tracing::warn!(target: "handshake", "Host handoff in progress, reconnecting"));
            // 多次服务交接共用同一截止时间，不能每次重发 Hello 都重新计时。
            let deadline = *handoff_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(45));
            conn = rt.block_on(while_open(Some(&conn), redial_during_initial_handoff(route, sh, deadline)))??;
            continue;
        }
        // 私有屏幕不可用时额外通知父进程，让它处理分离窗口的失败状态。
        let closed = conn.close_reason();
        if let Some(code) = closed.as_ref().and_then(terminal_close_code) {
            sh.trace.record(|| tracing::warn!(target: "handshake", code, "Host closed connection during handshake"));
        }
        if a.private_display && closed.as_ref().and_then(private_capture_failure) == Some(PrivateCaptureFailure::Unavailable) {
            println!("@popout-capture-failed {}", std::process::id());
        }
        bail!("{}", closed.and_then(|r| refusal(r, privacy_error.as_deref())).unwrap_or(open_error));
    }
}

// 等待的是画面参数，首帧到达由看门狗单独跟踪。暂停或阻塞时允许先用占位尺寸显示窗口。
async fn wait_for_initial_picture(sh: &Shared, conn: &Connection, info_rx: &mut PictureReceiver) -> Result<(u32, u32, String), String> {
    // 普通等待和主机用户确认共用起点。周期性唤醒以重新检查暂停、确认和关闭状态。
    let asked = Instant::now();
    loop {
        if sh.paused.load(Ordering::SeqCst) || is_blocking_hint(sh.hint.load(Ordering::SeqCst)) {
            break Ok((1280, 720, String::new()));
        }
        // 主机等待用户批准时放宽限时，仍从同一个 asked 起点计算，状态变化不会重新计时。
        let limit = if sh.waiting.load(Ordering::SeqCst) { 55 } else { 18 };
        if conn.close_reason().is_some() || asked.elapsed() > Duration::from_secs(limit) {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let msg = if is_en() { format!("No video from remote PC within {limit}s") } else { format!("对方 {limit} 秒内没有发来画面") };
            break Err(msg);
        }
        tokio::select! {
            r = info_rx.recv() => {
                match r {
                    Some(i) => break Ok(i),
                    None => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        let msg = if is_en() {
                            "Control stream closed before video started".to_string()
                        } else {
                            "未收到画面前控制流已关闭".to_string()
                        };
                        break Err(msg);
                    }
                }
            }
            _ = conn.closed() => {}
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }
}

// 主机切换后台服务时，先让出启动时间，再刷新线路。单次拨号失败仍可在截止时间内重试。
async fn redial_during_initial_handoff(route: &mut Route, sh: &Shared, deadline: Instant) -> Result<Connection> {
    let mut attempt = 0;
    log!("host is handing off during initial connect; retrying...");
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(anyhow!("{}", close_text(net::CLOSE_HANDOFF)));
        }
        tokio::time::sleep(Duration::from_secs(1).min(deadline - now)).await;
        attempt += 1;
        sh.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Retrying initial host handoff"));
        if let Err(e) = route.refresh_from_node(&sh.trace, "handoff").await {
            sh.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Handoff route refresh failed"));
            log!("refresh route: {e:#}");
            continue;
        }
        *sh.active_ep.lock().unwrap() = route.lease.clone();
        match route.dial(Duration::from_secs(5), &sh.trace, "handoff", attempt).await {
            net::DialResult::Connected(c) => return Ok(c),
            net::DialResult::Failed(e) => log!("initial handoff reconnect dial failed: {e:#}"),
            net::DialResult::TimedOut => log!("initial handoff reconnect dial timed out"),
        }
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
fn open_window_and_start_rendering(
    a: &ViewArgs,
    session: &ViewerSession,
    picture: &PictureInfo,
    presentation: ViewerPresentation,
) -> Result<SessionWindow> {
    let (sh, frames) = (&session.shared, &session.frames);
    let ctrl_tx = &sh.ctrl;
    let (width, height, encoder) = (picture.width, picture.height, &picture.encoder);
    log!("stream {width}x{height}, host encoder {encoder}");
    // 这里可以报告 connected，但首帧还可能在等待关键帧、解码或呈现。
    sh.paused.report_connected(status);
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
    let wstate = WindowState::new(ctrl_tx.clone(), (width, height), !a.view_only, a.hook_test);
    #[cfg(not(windows))]
    let hwnd = window::create(wstate.clone(), &presentation.title, window::initial_client_size((width, height)))?;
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
fn start_session_monitoring(
    rt: &tokio::runtime::Runtime,
    a: &ViewArgs,
    session: &ViewerSession,
    wstate: &Arc<WindowState>,
    encoder: String,
    uses_node: bool,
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
        let options = StatsOptions::new(a, uses_node);
        rt.spawn(crate::session_log::task(async move {
            if let Err(e) = stats_loop(sh, wstate, counters, encoder, options).await {
                log!("stats: {e:#}");
            }
        }));
    }
}

// 后台任务独占线路和事件接收端。窗口线程只通过 Shared 查询当前连接，不直接替换线路。
struct ReconnectManager {
    session: ViewerSession,
    state: Arc<WindowState>,
    route: Route,
    events: SessionEvents,
    bound_scope: u64,
    paired_child: bool,
    clipboard: Option<crate::clipsync::ViewerClipboard>,
    audio_reset: Option<Arc<PlaybackSignal>>,
}

// 区分可重试的传输错误、主机明确拒绝和本地退出，避免把这些情况都显示为超时。
enum ReconnectFailure {
    Retry,
    Refused(ConnectionError),
    Stop,
    Exhausted,
}

impl ReconnectManager {
    // 每条连接只配一个看门狗。编码降级只发控制消息，不重建连接，也不重置会话的编码代次。
    async fn monitor_connection(mut self, mut active: ActiveConnection) {
        let mut codec_epoch = 0;
        let runtime = tokio::runtime::Handle::current();
        loop {
            // 每轮只监视当前连接的首包与活性。恢复成功后循环会用新连接重新建立看门狗。
            let watchdog = spawn_watchdog(&runtime, self.session.shared.clone(), active.conn.clone(), active.first_video);
            // 同时收到关闭和切线时优先处理关闭原因，避免丢失主机的明确拒绝。
            let change = loop {
                tokio::select! {
                    biased;
                    reason = active.conn.closed() => break Err(reason),
                    Ok(()) = self.events.hello_caps.changed() => {
                        // 解码能力变化沿现有控制流协商，只有切线或连接关闭才退出内层循环。
                        let caps = *self.events.hello_caps.borrow_and_update();
                        if let Err(e) = send_codec_change(&self.session.shared.ctrl, caps, &mut codec_epoch) {
                            log!("codec fallback: {e}");
                            return;
                        }
                    }
                    Some(want) = self.events.line_rx.recv() => {
                        if want != self.route.relay_only { break Ok(want); }
                    }
                }
            };

            // 解绑旧连接关联的外设状态，再判断是主动切线、允许恢复的中断，还是永久关闭。
            if let Some(clipboard) = &self.clipboard {
                clipboard.disconnect();
            }
            window::game_mouse::connected(false);
            window::set_remote_lock_state(false, false);
            let (rejoin, message) = match &change {
                Ok(want) => {
                    self.session.shared.trace.record(|| tracing::info!(target: "reconnect", relay_only = *want, "User requested route change"));
                    log!("route: {}; connecting again", if *want { "relay only" } else { "auto" });
                    (None, tr("正在切换线路…", "Switching route…"))
                }
                Err(reason) => {
                    let Some((why, text)) = self.classify_disconnect(reason).await else {
                        return;
                    };
                    (Some(why), text)
                }
            };

            // 先停止旧连接的所有接收任务，再解绑写流。窗口、播放器和共享控制队列继续使用。
            self.begin_reconnect(message);
            self.session.shared.trace.record(|| tracing::debug!(target: "task", "Cancelling previous connection readers"));
            active.read.abort();
            active.video.abort();
            active.uni.abort();
            watchdog.abort();
            let _ = self.session.writer_tx.send(None);
            if let Ok(want) = change {
                active.conn.close(0u32.into(), b"route");
                if !self.switch_route_or_restore_previous(want).await {
                    return;
                }
            }
            if rejoin == Some(Rejoin::Privacy) {
                // 必须等旧视频生产者完全停止再清空队列，防止授权撤销后仍显示上一块屏幕。
                let _ = (&mut active.video).await;
                let _ = self.session.frames.take_wait(Duration::ZERO);
            }
            let Some(next) = self.reconnect(rejoin).await else {
                return;
            };
            // 把本轮成功的连接交给下一轮监督，窗口和事件接收端保持不变。
            active = next;
        }
    }

    // 主动退出不再重拨。只有受父窗口管理的分离窗口可以进入等待新授权的状态。
    async fn classify_disconnect(&self, reason: &ConnectionError) -> Option<(Rejoin, &'static str)> {
        let sh = &self.session.shared;
        let wstate = &self.state;
        let silent = sh.silent.load(Ordering::SeqCst);
        let leaving = sh.quit.load(Ordering::Relaxed) || wstate.closed.load(Ordering::Relaxed);
        let why = if leaving {
            None
        } else if self.paired_child && privacy_rebind(reason) {
            Some(Rejoin::Privacy)
        } else {
            rejoin_for(reason, silent)
        };
        if !leaving {
            // 只记录本地分类和协议关闭码，不写入对端提供的自由文本。
            sh.trace.record(|| tracing::warn!(target: "reconnect", silent, code = ?terminal_close_code(reason),
                reason = ?why, "Connection interrupted"));
        }
        let Some(why_rejoin) = why else {
            if window::detached()
                && (terminal_close_code(reason) == Some(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) || private_capture_failure(reason).is_some())
            {
                log!("detached display closed/unavailable; closing window immediately");
                sh.quit.store(true, Ordering::Release);
                closed_status(why_closed(reason).unwrap_or_else(|| close_text(crate::proto::CLOSE_DISPLAY_UNAVAILABLE).into()));
                window::close();
                return None;
            }
            let why = why_closed(reason).or_else(|| silent.then(|| silent_text().into()));
            let Some(why) = why else { return None };
            let since = sh.last_picture.lock().unwrap().map_or(f64::NAN, |t| t.elapsed().as_secs_f64());
            log!("connection closed: {reason} ({why}); last picture {since:.2} s before");
            sh.quit.store(true, Ordering::Release);
            closed_status(why.clone());
            crate::toolbar::closed(&why);
            tokio::time::sleep(CLOSED_NOTICE).await;
            window::close();
            return None;
        };
        let text = match why_rejoin {
            Rejoin::Privacy => {
                popout_picture_wait(true);
                self.session.frames.wake();
                tr("窗口已暂停，等待此屏可用", "Window paused until this display is available")
            }
            Rejoin::Handoff => {
                log!("host is handing off (CLOSE_HANDOFF); reconnecting...");
                tr("对方正在切换后台服务，正在重连…", "Remote PC switching to service, reconnecting…")
            }
            Rejoin::Lost => {
                log!("connection lost ({}); reconnecting...", if silent { "host silent".to_string() } else { reason.to_string() });
                tr("连接中断，正在重连…", "Connection lost, reconnecting…")
            }
        };
        Some((why_rejoin, text))
    }

    // 旧的分离窗口列表和隐私切换状态属于上一条连接，重连时由新控制流重新发布。
    fn begin_reconnect(&self, text: &str) {
        let sh = &self.session.shared;
        local().popouts.store(false, Ordering::Release);
        local().private_switch.store(false, Ordering::Release);
        local().hub.clear();
        clear_private_popout();
        sh.reconnecting.store(true, Ordering::SeqCst);
        sh.paused.begin_reconnect(status);
        crate::toolbar::update(crate::toolbar::Tone::Fair, text.into(), vec![], true);
    }

    // 用户请求的线路无法创建端点时，重新打开原线路。两次都失败才关闭窗口。
    async fn switch_route_or_restore_previous(&mut self, want: bool) -> bool {
        let route = &mut self.route;
        let sh = &self.session.shared;
        if let Err(e) = route.switch(want).await {
            sh.trace.record(|| tracing::warn!(target: "route", relay_only = want, "Route switch failed, restoring previous route"));
            log!("route: {e:#}; back to the one before");
            let back = !want;
            if let Err(e) = route.switch(back).await {
                sh.trace.failure("restore_route", &e);
                log!("route: {e:#}");
                sh.quit.store(true, Ordering::Release);
                closed_status(tr("连接已断开", "Disconnected").to_string());
                crate::toolbar::closed(tr("连接已断开", "Disconnected"));
                tokio::time::sleep(CLOSED_NOTICE).await;
                window::close();
                return false;
            }
            crate::quality::line_used(back, true);
        }
        *sh.active_ep.lock().unwrap() = route.lease.clone();
        true
    }

    fn closing(&self) -> bool {
        self.session.shared.quit.load(Ordering::Relaxed) || self.state.closed.load(Ordering::Relaxed)
    }

    // 一次重连过程共用截止时间和授权重试计数。切线立即尝试，丢线与服务交接采用各自的退避策略。
    async fn reconnect(&mut self, rejoin: Option<Rejoin>) -> Option<ActiveConnection> {
        let rescope = rejoin == Some(Rejoin::Privacy);
        let started = Instant::now();
        // 截止时间控制是否发起下一轮尝试。已开始的拨号、握手各有自己的等待限制。
        self.session.shared.trace.record(|| tracing::debug!(target: "reconnect", rescope, refresh_node = self.route.link.uses_node(),
            budget_ms = (!rescope).then_some(REJOIN_FOR.as_millis()).unwrap_or_default(), "Preparing reconnection"));
        let deadline = started + REJOIN_FOR;
        let mut attempts = match rejoin {
            Some(Rejoin::Lost) => Some(RejoinAttempts::new(CoreRejoin::Lost, started, deadline)),
            Some(Rejoin::Handoff) => Some(RejoinAttempts::new(CoreRejoin::Handoff, started, deadline)),
            _ => None,
        };
        let mut first_attempt = true;
        let mut attempt_number = 0u32;
        let mut layout_retries = (self.bound_scope, 0);
        loop {
            if self.closing() {
                return None;
            }
            let now = Instant::now();
            if !rescope && now >= deadline {
                break;
            }

            // 隐私重绑定不使用普通重连时限。父窗口结束时保留暂停窗口，不再向主机拨号。
            let mut attempt_scope = self.bound_scope;
            if rescope {
                if crate::popout_link::ended() {
                    crate::toolbar::update(
                        crate::toolbar::Tone::Fair,
                        tr("主窗口已断开，此窗口已暂停", "Parent disconnected; this window is paused").into(),
                        vec![],
                        true,
                    );
                    return None;
                }
                let pin = window::pinned_display().unwrap_or_default();
                let Some((revision, grant)) = crate::popout_link::next(self.bound_scope, &pin) else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                // 取到新版本后再替换窗口授权。等待期间不允许复用上一版的私有画面。
                attempt_scope = revision;
                *local().child_grant.lock().unwrap() = grant;
            }
            // 指定中转测试保持原策略，其他中转线路在等待超时后允许恢复自动选择。
            if !self.fallback_to_auto_if_needed(started).await {
                break;
            }
            let wait = match &mut attempts {
                Some(attempts) => match attempts.next_delay(now) {
                    Some(d) => d,
                    None => break,
                },
                None if first_attempt => Duration::ZERO,
                None if rescope => Duration::from_secs(1),
                None => Duration::from_secs(1).min(deadline.saturating_duration_since(now)),
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            first_attempt = false;
            if self.closing() {
                return None;
            }

            // 一轮尝试包括刷新线路、拨号、重发 Hello 和确认画面。只有明确拒绝才进入拒绝处理。
            attempt_number += 1;
            self.session.shared.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, delay_ms = wait.as_millis(), "Starting reconnect attempt"));
            match self.try_reconnect(rescope, attempt_scope, rejoin.is_some(), attempt_number).await {
                Ok(active) => {
                    let (path, _, rtt) = net::selected_path(&active.conn);
                    self.session.shared.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, rtt_ms = %format_rtt_wire(path, rtt), "Connection restored"));
                    self.session.shared.trace.reconnected(started.elapsed(), path_kind_code(path));
                    return Some(active);
                }
                Err(ReconnectFailure::Retry) => {
                    self.session.shared.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, "Reconnect attempt incomplete, scheduling retry"));
                    continue;
                }
                Err(ReconnectFailure::Stop) => return None,
                Err(ReconnectFailure::Exhausted) => break,
                Err(ReconnectFailure::Refused(reason)) => {
                    // 布局尚未稳定时允许有限次重试；旧授权无效时等待父窗口发布下一版。
                    if rescope && park_refused_scope(&reason, attempt_scope, &mut self.bound_scope, &mut layout_retries) {
                        continue;
                    }
                    self.session.shared.trace.record(|| tracing::error!(target: "reconnect", code = ?terminal_close_code(&reason), "Host rejected reconnection"));
                    self.close_after_refusal(reason).await;
                    return None;
                }
            }
        }
        let sh = &self.session.shared;
        if !self.closing() {
            sh.trace.record(|| tracing::error!(target: "reconnect", attempt_number, elapsed_ms = started.elapsed().as_millis(), "Reconnection timed out"));
            log!("reconnect timed out after {} s", REJOIN_FOR.as_secs());
            sh.quit.store(true, Ordering::Release);
            closed_status(tr("Reconnection timed out", "Reconnect timed out").to_string());
            crate::toolbar::closed(tr("重连超时，连接已断开", "Reconnect timed out; disconnected"));
            tokio::time::sleep(CLOSED_NOTICE).await;
            window::close();
        }
        None
    }

    // 成功切线后同时更新退出清理所用的租约和工具栏记录的线路。
    async fn fallback_to_auto_if_needed(&mut self, started: Instant) -> bool {
        let route = &mut self.route;
        let sh = &self.session.shared;
        if route.relay_only && !route.link.testing_relay() && started.elapsed() >= RELAY_TRY {
            log!("no connection through the relay in {} s: 自动 instead", RELAY_TRY.as_secs());
            crate::toolbar::update(crate::toolbar::Tone::Fair, tr("中转连不上，改回自动…", "Relay unreachable, back to Auto…").into(), vec![], true);
            sh.trace.record(|| tracing::debug!(target: "reconnect", elapsed_ms = started.elapsed().as_millis(), "Retrying with automatic route selection"));
            if let Err(e) = route.switch(false).await {
                sh.trace.failure("switch_to_auto", &e);
                log!("route: {e:#}");
                return false;
            }
            *sh.active_ep.lock().unwrap() = route.lease.clone();
            crate::quality::line_used(false, true);
        }
        true
    }

    // 刷新可能更换端点。在耗时操作后重复检查窗口是否关闭，避免退出后仍发布新连接。
    async fn try_reconnect(&mut self, rescope: bool, attempt_scope: u64, automatic: bool, attempt: u32) -> Result<ActiveConnection, ReconnectFailure> {
        let sh = &self.session.shared;
        let wstate = &self.state;
        if let Err(e) = self.route.refresh_from_node(&sh.trace, "reconnect").await {
            sh.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Route refresh failed"));
            log!("refresh route: {e:#}");
            return Err(ReconnectFailure::Retry);
        }
        // 刷新可能替换端点，拨号之前就同步给退出路径，即使本轮没有连通也能释放正确资源。
        *sh.active_ep.lock().unwrap() = self.route.lease.clone();
        if sh.quit.load(Ordering::Relaxed) || wstate.closed.load(Ordering::Relaxed) {
            return Err(ReconnectFailure::Stop);
        }

        let new_conn = match self.route.dial(Duration::from_secs(5), &sh.trace, "reconnect", attempt).await {
            net::DialResult::Connected(c) => c,
            net::DialResult::Failed(e) => {
                log!("reconnect dial failed: {e:#}");
                return Err(ReconnectFailure::Retry);
            }
            net::DialResult::TimedOut => {
                log!("reconnect dial timed out");
                return Err(ReconnectFailure::Retry);
            }
        };
        // 连接成功与用户关窗可能同时发生。此处再次检查，避免关闭后发布新的活动连接。
        if sh.quit.load(Ordering::Acquire) || wstate.closed.load(Ordering::Acquire) {
            let (code, reason) = viewer_close(sh.leaving_voluntarily(wstate));
            new_conn.close(code.into(), reason);
            return Err(ReconnectFailure::Stop);
        }
        // 新连接使用新的防回环标记。无法设置时停止本轮恢复，不能在缺少保护的情况下转发输入。
        #[cfg(windows)]
        match crate::keys::connection_inject_tag(&self.session.device_id, &new_conn) {
            Ok(tag) => window::set_inject_loop_guard(tag),
            Err(e) => {
                log!("reconnect: {e:#}");
                new_conn.close(0u32.into(), b"input loop guard unavailable");
                return Err(ReconnectFailure::Exhausted);
            }
        }
        let (send, recv) = self.send_reconnect_hello(&new_conn).await?;
        let runtime = tokio::runtime::Handle::current();
        let mut pending = self.session.start_connection_readers(&runtime, &self.route, &new_conn, send, recv, self.clipboard.as_ref());
        // 普通重连并行接收视频；隐私重绑定必须先确认指定屏幕和授权版本。
        let mut video = (!rescope).then(|| self.session.start_video_receiver(&runtime, &mut pending));
        let ready = self.wait_for_reconnect_picture(&mut pending, rescope, video.as_ref()).await?;
        // 等待画面参数期间主窗口可能再次更改授权。提交新连接前重新核对版本，
        // 若已过期就撤销本轮任务，不能把旧授权对应的画面交给渲染线程。
        let scope_current = !rescope
            || crate::popout_link::next(self.bound_scope, &window::pinned_display().unwrap_or_default()).is_some_and(|(v, _)| v == attempt_scope);
        if ready && scope_current && new_conn.close_reason().is_none() {
            if let (Some(clipboard), Some(clip)) = (&self.clipboard, pending.clip.take()) {
                clipboard.bind(&new_conn, self.session.plain_tx.clone(), clip);
            }
            if rescope {
                self.bound_scope = attempt_scope;
                popout_picture_wait(false);
                self.session.frames.wake();
            }
            let running = video.take().unwrap_or_else(|| self.session.start_video_receiver(&runtime, &mut pending));
            return Ok(self.resume_session(pending, running, automatic));
        }

        // 候选连接未通过检查，等待视频任务退出后才能尝试下一条连接。
        if let Some(clipboard) = &self.clipboard {
            clipboard.disconnect();
        }
        pending.read.abort();
        if let Some(video) = video {
            video.abort();
            let _ = video.await;
        }
        pending.uni.abort();
        let _ = self.session.writer_tx.send(None);
        Err(reconnect_failure_or_retry(&new_conn).await)
    }

    // 打开双向控制流有单独的超时。写入失败时先查询主机拒绝原因，避免把拒绝误判为临时断网。
    async fn send_reconnect_hello(&mut self, new_conn: &Connection) -> Result<(SendStream, RecvStream), ReconnectFailure> {
        let (mut new_send, new_recv) = match tokio::time::timeout(Duration::from_secs(5), new_conn.open_bi()).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                log!("reconnect open_bi failed: {e:#}");
                return Err(reconnect_failure_or_retry(new_conn).await);
            }
            Err(_) => {
                log!("reconnect open_bi timed out");
                new_conn.close(0u32.into(), b"retry");
                return Err(ReconnectFailure::Retry);
            }
        };
        // 重连期间用户可能修改画质。窗口尺寸暂时未知时使用启动时的屏幕参数。
        let primary = self.session.primary;
        let dev_id = &self.session.device_id;
        let view_only = self.session.view_only;
        let choice = crate::quality::choice();
        let screen = match crate::quality::screen() {
            s if s.size == (0, 0) => self.session.initial_screen,
            s => s,
        };
        if primary {
            window::reset_vdisplay_memory();
            window::reset_session_monitor_dpi();
        }
        let quality = choice.quality(screen);
        let restore = if primary { crate::quality::restore_vdisplays(dev_id, view_only) } else { Vec::new() };
        let hello = desktop_hello(&mut self.events.hello_caps, self.route.link.proof(), quality, hello_vdisplay(dev_id, view_only, true), restore);
        if let Err(e) = async {
            new_send.write_all(&hello.encode()).await?;
            if primary { new_send.write_all(&Msg::Audio(crate::audio::config::choice()).encode()).await } else { Ok(()) }
        }
        .await
        {
            log!("reconnect send hello failed: {e:#}");
            return Err(reconnect_failure_or_retry(new_conn).await);
        }
        Ok((new_send, new_recv))
    }

    // 等待画面参数时每隔至多 100 毫秒检查一次窗口状态。用户退出时直接撤销候选任务。
    async fn wait_for_reconnect_picture(
        &self,
        pending: &mut PendingConnection,
        rescope: bool,
        video: Option<&tokio::task::JoinHandle<()>>,
    ) -> Result<bool, ReconnectFailure> {
        let sh = &self.session.shared;
        let new_conn = &pending.conn;
        let info_started = Instant::now();
        let info_deadline = info_started + Duration::from_secs(18);
        let waiting_deadline = info_started + Duration::from_secs(55);
        loop {
            if self.closing() {
                if let Some(clipboard) = &self.clipboard {
                    clipboard.disconnect();
                }
                pending.read.abort();
                if let Some(video) = video {
                    video.abort();
                }
                pending.uni.abort();
                let (code, reason) = viewer_close(sh.leaving_voluntarily(&self.state));
                new_conn.close(code.into(), reason);
                return Err(ReconnectFailure::Stop);
            }
            // 暂停和阻塞提示只允许普通重连提前就绪，隐私窗口必须收到画面参数。
            if !rescope && (sh.paused.load(Ordering::SeqCst) || is_blocking_hint(sh.hint.load(Ordering::SeqCst))) {
                return Ok(true);
            }
            // 主机等待用户确认时放宽到 55 秒，两个期限均从同一时刻计算。
            let active_deadline = if sh.waiting.load(Ordering::SeqCst) { waiting_deadline } else { info_deadline };
            let rem = active_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Ok(false);
            }
            tokio::select! {
                r = pending.info_rx.recv() => {
                    return Ok(r.is_some());
                }
                _ = new_conn.closed() => {
                    return Ok(false);
                }
                _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
            }
        }
    }

    // 先清空旧音频，再绑定新控制流。更新时间和静默标记后才通知窗口恢复正常。
    fn resume_session(&self, pending: PendingConnection, video: tokio::task::JoinHandle<()>, automatic: bool) -> ActiveConnection {
        let sh = &self.session.shared;
        let (k, addr, rtt) = net::selected_path(&pending.conn);
        log!("reconnected via {} {addr} (rtt {rtt:.0} ms)", net::path_label(k));
        if let Some(signal) = &self.audio_reset {
            signal.request_reset();
        }
        // 复用激活流程重新绑定写流。随后才清除断线标记，让心跳和界面恢复正常。
        let active = self.session.activate_connection(pending, video);
        *sh.last_heard.lock().unwrap() = Instant::now();
        sh.silent.store(false, Ordering::SeqCst);
        sh.reconnecting.store(false, Ordering::SeqCst);
        sh.paused.report_connected(|line| {
            status(line);
            let done = match (automatic, self.route.relay_only) {
                (true, _) => tr("已重连", "Reconnected"),
                (false, true) => tr("已切到只走中转", "Now relay only"),
                (false, false) => tr("已切到自动线路", "Now on Auto route"),
            };
            crate::toolbar::update(crate::toolbar::Tone::Good, done.into(), vec![], false);
        });
        active
    }

    // 分离屏幕失效时立即关闭；其他明确拒绝先展示主机给出的原因。
    async fn close_after_refusal(&self, reason: ConnectionError) {
        let sh = &self.session.shared;
        match reconnect_refusal_action(window::detached(), &reason, window::privacy_error().as_deref()) {
            ReconnectRefusal::CloseImmediately(why) => {
                log!("detached display closed/unavailable during reconnect ({reason}); closing window immediately");
                sh.quit.store(true, Ordering::Release);
                closed_status(why.clone());
                window::close();
            }
            ReconnectRefusal::NotifyAndClose(why) => {
                log!("reconnect refused ({reason}): {why}");
                sh.quit.store(true, Ordering::Release);
                closed_status(why.clone());
                crate::toolbar::closed(&why);
                tokio::time::sleep(CLOSED_NOTICE).await;
                window::close();
            }
        }
    }
}

// 主机给出终止原因时保留原始错误，交给授权判断和界面提示。否则关闭本轮连接，允许继续尝试。
async fn reconnect_failure_or_retry(conn: &Connection) -> ReconnectFailure {
    if let Some(reason) = check_terminal_refusal(conn).await {
        return ReconnectFailure::Refused(reason);
    }
    conn.close(0u32.into(), b"retry");
    ReconnectFailure::Retry
}

fn shutdown_session(rt: &tokio::runtime::Runtime, session: &ViewerSession, window: SessionWindow, services: SessionServices) {
    let sh = &session.shared;
    // 先区分用户主动关闭和后台触发的退出，再设置 quit 阻止继续重连。关闭帧队列并通知
    // 播放器停止后再等待线程退出，同时趁控制流仍可用请求主机释放按键。
    if let Some(c) = &services.clipboard {
        c.disconnect();
    }
    // 先读清楚退出原因，再置 quit。若次序反过来，主动关闭也会被判为后台退出。
    let voluntary = window.state.closed.load(Ordering::Acquire) && !sh.quit.load(Ordering::Acquire);
    sh.trace.record(|| tracing::info!(target: "shutdown", voluntary, "Window closed, stopping session services"));
    sh.user_exit.store(voluntary, Ordering::Release);
    sh.quit.store(true, Ordering::Release);
    if let Some(gp) = sh.gamepad.lock().unwrap().take() {
        drop(gp);
    }
    // 关闭队列唤醒正在等待新帧的渲染线程，再等待它退出，避免双方相互等待。
    sh.trace.record(|| tracing::debug!(target: "shutdown", audio = services.player.is_some(), clipboard = services.clipboard.is_some(), "Closing frame queue"));
    session.frames.close();
    drop(services.audio_stop);
    // 尽力通知主机释放按键，发送入队不保证对端已经处理。
    let _ = sh.ctrl.send(Msg::ReleaseAll);
    let joined = window.render.join().is_ok();
    sh.trace.record(|| tracing::debug!(target: "shutdown", joined, "Render thread stopped"));
    if let Some(player) = services.player {
        let _ = rt.block_on(player);
        sh.trace.record(|| tracing::debug!(target: "shutdown", "Audio player stopped"));
    }
    // 关闭分离窗口后从 Shared 取出最后一次使用的连接和端点。给待发送的控制消息留出时间，
    // 再按退出原因关闭连接，并释放本会话拥有的端点。
    // 先停止父子窗口联动，再对仍存活的分屏发出关闭请求并限制等待时间。
    local().hub.close();
    window::close_all_detached(Duration::from_millis(1500));
    // 在进入异步等待前复制句柄并释放锁，不能跨 await 持有共享状态的互斥锁。
    sh.trace.record(|| tracing::debug!(target: "shutdown", "Detached window close wait finished"));
    let final_conn = sh.active_conn.lock().unwrap().clone();
    let final_ep = sh.active_ep.lock().unwrap().clone();
    rt.block_on(async {
        // 留出短暂的发送时间；若对端已经关闭，保留先到的关闭原因。
        tokio::time::sleep(Duration::from_millis(100)).await;
        if final_conn.close_reason().is_none() {
            let (code, reason) = viewer_close(voluntary);
            sh.trace.record(|| tracing::debug!(target: "shutdown", code, voluntary, "Closing QUIC connection"));
            final_conn.close(code.into(), reason);
        }
        sh.trace.record(|| tracing::debug!(target: "shutdown", borrowed = final_ep.borrowed, "Releasing active endpoint lease"));
        final_ep.close_owned().await;
    });
    sh.trace.record(|| tracing::info!(target: "shutdown", borrowed = final_ep.borrowed, "Rendering and playback stopped, connection cleanup complete"));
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
                // The lobby reads one @status line; preserve that boundary.
                format!("{why}: {}", detail.replace(['\r', '\n', '\t'], " "))
            } else {
                why
            }
        }
        ConnectionError::TimedOut => silent_text().to_string(),
        e => format!("{}{e}", tr("连接断开：", "Disconnected: ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_changes_use_one_control_stream_and_increasing_epochs() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ctrl = CtrlTx::new(tx, Instant::now());
        let keep = crate::proto::CAN_LOCK_KEYS;
        let mut epoch = 0;
        send_codec_change(&ctrl, keep | CAN_HEVC, &mut epoch).unwrap();
        send_codec_change(&ctrl, keep, &mut epoch).unwrap();
        assert!(matches!(rx.try_recv().unwrap().msg, Msg::SetCodec { hevc: true, yuv444: false, epoch: 1 }));
        assert!(matches!(rx.try_recv().unwrap().msg, Msg::SetCodec { hevc: false, yuv444: false, epoch: 2 }));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn initial_connect_keeps_an_early_pause_until_resume() {
        let paused = PauseStatus::default();
        let reader = paused.begin_reader();
        let mut lines = Vec::new();
        paused.set(reader, true, |line| {
            assert!(paused.load(Ordering::SeqCst));
            assert!(paused.reader.try_lock().is_err());
            lines.push(line);
        });
        paused.report_connected(|line| lines.push(line));
        paused.set(reader, false, |line| {
            assert!(!paused.load(Ordering::SeqCst));
            assert!(paused.reader.try_lock().is_err());
            lines.push(line);
        });
        assert_eq!(lines, ["paused", "resumed"]);
    }

    #[test]
    fn initial_connect_before_pause_reports_both_in_order() {
        let paused = PauseStatus::default();
        let reader = paused.begin_reader();
        let mut lines = Vec::new();
        paused.report_connected(|line| {
            assert!(paused.reader.try_lock().is_err());
            lines.push(line);
        });
        paused.set(reader, true, |line| lines.push(line));
        assert_eq!(lines, ["connected", "paused"]);
    }

    #[test]
    fn reconnect_only_reports_success_and_shows_banner_when_unpaused() {
        for on in [true, false] {
            let paused = PauseStatus::default();
            let old = paused.begin_reader();
            paused.set(old, true, |_| {});
            let reader = paused.begin_reader();
            let mut lines = Vec::new();
            if on {
                paused.set(reader, true, |line| lines.push(line));
            }
            // An aborted reader must not undo the new reader's pause or reset.
            paused.set(old, !on, |line| lines.push(line));
            let mut banner = false;
            paused.report_connected(|line| {
                lines.push(line);
                banner = true;
            });
            assert_eq!(lines, [if on { "paused" } else { "connected" }]);
            assert_eq!(banner, !on);
        }
    }

    fn app_close(code: u32) -> ConnectionError {
        ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose { error_code: code.into(), reason: Default::default() })
    }

    #[test]
    fn popout_privacy_transition_is_not_a_user_close_or_a_missing_display() {
        let reason = |code: u32, detail: &'static [u8]| {
            ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
                error_code: code.into(),
                reason: bytes::Bytes::from_static(detail),
            })
        };
        assert!(privacy_rebind(&reason(net::CLOSE_PRIVACY_REBIND, b"")));
        assert!(!privacy_rebind(&reason(crate::proto::CLOSE_DISPLAY_UNAVAILABLE, crate::host::POPOUT_REBIND)));
        assert!(!privacy_rebind(&reason(crate::proto::CLOSE_DISPLAY_UNAVAILABLE, b"detached display unavailable")));
        assert!(!privacy_rebind(&reason(net::CLOSE_DENIED, crate::host::POPOUT_REBIND)));
        let (mut bound, mut retry) = (4, (4, 0));
        let busy = reason(net::CLOSE_LAYOUT_BUSY, b"");
        for expected in [4, 4, 5] {
            assert!(park_refused_scope(&busy, 5, &mut bound, &mut retry));
            assert_eq!(bound, expected);
        }
        assert!(!park_refused_scope(&reason(net::CLOSE_DENIED, b""), 6, &mut bound, &mut retry));
    }

    #[test]
    fn local_close_preserves_startup_error_and_peer_close_reports_its_reason() {
        let detail = Some("driver\nnot ready");
        let display = crate::proto::CLOSE_DISPLAY_UNAVAILABLE;
        assert_eq!(refusal(ConnectionError::LocallyClosed, detail), None);
        assert_eq!(refusal(app_close(net::CLOSE_DENIED), detail).as_deref(), Some(close_text(net::CLOSE_DENIED)));
        assert_eq!(refusal(ConnectionError::TimedOut, detail).as_deref(), Some(silent_text()));
        assert_eq!(refusal(app_close(display), None).as_deref(), Some(close_text(display)));
        assert_eq!(refusal(app_close(display), detail), Some(format!("{}: driver not ready", close_text(display))));
    }

    #[test]
    fn private_capture_failures_are_distinct_and_terminal_even_during_rebind() {
        let display = crate::proto::CLOSE_CAPTURE_FAILED;
        assert_ne!(capture_unavailable_text(), capture_interrupted_text());
        for (reason, text) in [
            (crate::host::POPOUT_CAPTURE_UNAVAILABLE, capture_unavailable_text()),
            (crate::host::POPOUT_CAPTURE_INTERRUPTED, capture_interrupted_text()),
        ] {
            let err = ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose { error_code: display.into(), reason: reason.into() });
            assert_eq!(why_closed(&err).as_deref(), Some(text));
            assert_eq!(refusal(err.clone(), None).as_deref(), Some(text));
            assert_ne!(peer_close_text(net::CLOSE_DENIED.into(), reason), text);
            assert_eq!(rejoin_for(&err, true), None);
            assert!(!privacy_rebind(&err));
            assert!(!park_refused_scope(&err, 5, &mut 4, &mut (4, 0)));
            assert_eq!(reconnect_refusal_action(true, &err, None), ReconnectRefusal::CloseImmediately(text.into()));
        }
    }

    #[test]
    fn takeover_ends_startup_live_and_reconnect_even_when_silent() {
        let code = net::CLOSE_TAKEN_OVER;
        let err = app_close(code);
        assert_eq!(terminal_close_code(&err), Some(code));
        assert_eq!(rejoin_for(&err, false), None);
        assert_eq!(rejoin_for(&err, true), None);
        assert_eq!(why_closed(&err).as_deref(), Some(close_text(code)));
        assert_eq!(refusal(err, None).as_deref(), Some(close_text(code)));
    }

    #[test]
    fn issue11_capture_failure_ends_startup_live_and_reconnect() {
        let code = crate::proto::CLOSE_CAPTURE_FAILED;
        let err = ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
            error_code: code.into(),
            reason: bytes::Bytes::from_static(b"first frame unavailable"),
        });
        let text = format!("{}: first frame unavailable", close_text(code));
        assert_eq!(rejoin_for(&err, true), None);
        assert_eq!(terminal_close_code(&err), Some(code));
        assert_eq!(why_closed(&err).as_ref(), Some(&text));
        assert_eq!(refusal(err.clone(), None).as_ref(), Some(&text));
        assert_eq!(reconnect_refusal_action(true, &err, None), ReconnectRefusal::NotifyAndClose(text));
    }

    #[test]
    fn rejoins_on_loss_and_handoff_but_not_on_the_hosts_reasons() {
        assert_eq!(rejoin_for(&ConnectionError::TimedOut, false), Some(Rejoin::Lost));
        assert_eq!(rejoin_for(&ConnectionError::Reset, false), Some(Rejoin::Lost));
        // The watchdog closes a silent connection itself.
        assert_eq!(rejoin_for(&ConnectionError::LocallyClosed, true), Some(Rejoin::Lost));
        assert_eq!(rejoin_for(&ConnectionError::LocallyClosed, false), None);
        assert_eq!(rejoin_for(&app_close(net::CLOSE_HANDOFF), false), Some(Rejoin::Handoff));
        for code in [
            net::CLOSE_DENIED,
            net::CLOSE_NOT_MET,
            net::CLOSE_BUSY,
            net::CLOSE_LOCKED,
            net::CLOSE_DISCONNECTED,
            net::CLOSE_STOPPED,
            net::CLOSE_SHUTDOWN,
            net::CLOSE_NO_ANSWER,
            0,
        ] {
            assert_eq!(rejoin_for(&app_close(code), false), None, "code {code}");
        }
        for code in [net::CLOSE_DENIED, net::CLOSE_BUSY, net::CLOSE_LOCKED, net::CLOSE_NO_ANSWER] {
            assert_eq!(terminal_close_code(&app_close(code)), Some(code));
        }
        assert_eq!(terminal_close_code(&app_close(net::CLOSE_HANDOFF)), None);
    }

    #[test]
    fn rejoin_backoff_is_short_and_bounded() {
        let t = Instant::now();
        let mut budget = RejoinAttempts::new(CoreRejoin::Lost, t, t + REJOIN_FOR);
        assert_eq!(budget.next_delay(t), Some(Duration::ZERO));
        let ms: Vec<u128> = (1..=6).map(|_| budget.next_delay(t).unwrap().as_millis()).collect();
        assert_eq!(ms, [500, 1000, 2000, 2000, 2000, 2000]);
        assert_eq!(budget.next_delay(t), Some(Duration::from_secs(2)));
        assert_eq!(budget.next_delay(t + REJOIN_FOR), None);
        assert!(REJOIN_FOR >= Duration::from_secs(30) && REJOIN_FOR <= Duration::from_secs(60));
    }

    #[test]
    fn reconnect_refusal_preserves_privacy_error_and_detached_fast_exit() {
        let display = crate::proto::CLOSE_DISPLAY_UNAVAILABLE;
        assert_eq!(
            reconnect_refusal_action(false, &app_close(display), Some("driver\nnot ready")),
            ReconnectRefusal::NotifyAndClose(format!("{}: driver not ready", close_text(display)))
        );
        assert_eq!(reconnect_refusal_action(true, &app_close(display), None), ReconnectRefusal::CloseImmediately(close_text(display).to_owned()));
        assert_eq!(
            reconnect_refusal_action(true, &app_close(net::CLOSE_DENIED), None),
            ReconnectRefusal::NotifyAndClose(close_text(net::CLOSE_DENIED).to_owned())
        );
    }
}
