use crate::viewer_node::{
    CtrlTx, Duration, Instant, Msg, Ordering, Result, SendStream, StampedMsg, ViewerTrace, local, mpsc, watch, window,
};

#[cfg(target_os = "macos")]
use crate::{audio::wasapi::PlaybackSignal, viewer_node::Arc};
use rc_viewer::control::{MousePacer, encode_stamped_batch};
use tokio::sync::oneshot;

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

// 每次绑定同时移交控制写流、锁定键能力和本轮专用消息，防止不同连接的资源交叉使用。
pub(in crate::viewer_node) type WriterBinding = (SendStream, watch::Receiver<u8>, mpsc::UnboundedReceiver<Msg>);

// 输入队列初始化的结果。任务所有权交给服务，消息入口交给会话和窗口。
pub(in crate::viewer_node) struct SessionControls {
    // 控制转发及写任务，跨重连复用。
    pub(in crate::viewer_node) tasks: tokio::task::JoinSet<()>,
    // 键鼠等带时间戳消息的入口。
    pub(in crate::viewer_node) control: CtrlTx,
    // 工具栏、音频等普通配置的入口。
    pub(in crate::viewer_node) plain_tx: mpsc::UnboundedSender<Msg>,
    // 用来切换写流的独立通道。
    pub(in crate::viewer_node) writer_tx: WriterTx,
    #[cfg(target_os = "macos")]
    // macOS 播放器的配置变更唤醒信号。
    pub(in crate::viewer_node) playback: Arc<PlaybackSignal>,
}

// 写任务先确认补发成功，再等待管理器复核授权。任一方退出都会关闭对应通道。
// 调用方只持有一次性放行凭据。丢弃凭据表示候选已失效。
pub(in crate::viewer_node) type BindingCommit = oneshot::Sender<()>;
pub(in crate::viewer_node) type BindingResult = Result<BindingCommit, BindError>;
type BindingReply = oneshot::Sender<BindingResult>;
pub(in crate::viewer_node) type WriterTx = mpsc::UnboundedSender<WriterCommand>;

pub(in crate::viewer_node) enum WriterCommand {
    Bind { binding: WriterBinding, reply: BindingReply },
    Unbind,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::viewer_node) enum BindError {
    WriterStopped,
    WriteFailed,
    Timeout,
}

pub(in crate::viewer_node) async fn wait_for_binding(ready: oneshot::Receiver<BindingResult>, limit: Duration) -> BindingResult {
    match tokio::time::timeout(limit, ready).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(BindError::WriterStopped),
        Err(_) => Err(BindError::Timeout),
    }
}

// 写任务在补发设置期间也监听取消。超时后即使网络恢复，也不能继续装入已撤销的流。
async fn prepare_binding(mut reply: BindingReply, write: impl std::future::Future<Output = bool>) -> Option<BindingReply> {
    let sent = tokio::select! {
        biased;
        _ = reply.closed() => return None,
        sent = write => sent,
    };
    if !sent {
        let _ = reply.send(Err(BindError::WriteFailed));
        return None;
    }
    Some(reply)
}

// 写端已就绪，等待发起方确认授权仍有效。关闭窗口或丢弃候选都会解除等待。
async fn confirm_binding(reply: BindingReply) -> bool {
    let (commit, committed) = oneshot::channel();
    reply.send(Ok(commit)).is_ok() && committed.await.is_ok()
}

// 转发任务和写任务只启动一次。窗口输入自带时间戳，配置消息由转发任务包装后进入同一队列。
// 消费 input 的唯一接收端，在 rt 上启动配置转发和控制写入；返回发送端及任务组供会话接管。
pub(in crate::viewer_node) fn start_session_controls(rt: &tokio::runtime::Runtime, input: ViewerInput, trace: ViewerTrace) -> Result<SessionControls> {
    // 同一个发送端也保存在窗口状态中，不能在这里重建队列或重置输入时钟。
    let ViewerInput { control: ctrl_tx, receiver: ctrl_rx, epoch: input_epoch } = input;
    let plain_ctrl = ctrl_tx.clone();
    #[cfg(target_os = "macos")]
    let playback = Arc::new(PlaybackSignal::new()?);
    #[cfg(target_os = "macos")]
    let config_wake = playback.clone();
    // 画质和音频配置通过 plain_tx 发送普通消息，再由转发任务汇入窗口输入共用的控制队列。
    let (plain_tx, mut plain_rx) = mpsc::unbounded_channel::<Msg>();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn_on(crate::session_log::task(async move {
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
    }), rt.handle());
    // 解绑只暂停发送，断线期间共享队列仍可接收设置变更。
    let (writer_tx, writer_rx) = mpsc::unbounded_channel();
    tasks.spawn_on(crate::session_log::task(run_control_writer(writer_rx, ctrl_rx, input_epoch, trace)), rt.handle());
    Ok(SessionControls {
        tasks,
        control: ctrl_tx,
        plain_tx,
        writer_tx,
        #[cfg(target_os = "macos")]
        playback,
    })
}

// 高频鼠标移动按约 125 Hz 合并。空闲后的第一次移动立即发出，点击、按键和滚轮前先发待处理的位置。
// writer_rx 切换网络写流，ctrl_rx 接收窗口消息；input_epoch 用于计算积压时间，trace 记录配置写入结果。
// 整个窗口只运行一个写循环，解绑后继续等待下一条流，避免两个任务同时消费输入。
async fn run_control_writer(
    mut writer_rx: mpsc::UnboundedReceiver<WriterCommand>,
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
    // 多个分支同时就绪时按顺序处理，先切换连接，再处理能力和连接专属消息，最后处理窗口输入。
    // carried 暂存断线时保留的设置，batch 和 wire 分别复用消息批次与编码缓冲区。
    loop {
        tokio::select! {
            biased;
            w = writer_rx.recv() => match w {
                Some(WriterCommand::Bind { binding: (mut stream, mut lock_keys, mut conn_ctrl_rx), reply }) => {
                    set_lock_keys_supported(0);
                    pacer = MousePacer::default();
                    current = None;
                    active_lock_keys = None;
                    let write = write_pending_controls_on_bind(
                        &mut stream, &mut ctrl_rx, &mut conn_ctrl_rx, &mut carried, &mut batch, &mut wire, &trace,
                    );
                    let Some(reply) = prepare_binding(reply, write).await else { continue };
                    // 先装入写流，但在管理器确认前不读取共享输入，也不发布锁定键能力。
                    current = Some((stream, Some(conn_ctrl_rx)));
                    trace.record(|| tracing::debug!(target: "control", "Control writer bound"));
                    if !confirm_binding(reply).await {
                        current = None;
                        continue;
                    }
                    carried.clear();
                    set_lock_keys_supported(*lock_keys.borrow_and_update());
                    active_lock_keys = Some(lock_keys);
                    continue;
                }
                // 暂时解绑时保留写任务，清空与旧线路绑定的能力和输入节流状态。
                Some(WriterCommand::Unbind) => {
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
            // 只在写流可用时消费共享输入；断线期间的积压由下一轮绑定逻辑筛选。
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
        // 节流后可能整批都无需立即发送，跳过空写入。
        if batch.is_empty() {
            continue;
        }
        let (stream, _) = current.as_mut().expect("batch requires an active stream");
        wire.clear();
        let controls = logged_controls(&trace, batch.iter());
        encode_stamped_batch(&mut wire, batch.drain(..));
        let sent = stream.write_all(&wire).await.is_ok();
        report_controls(&trace, controls, sent);
        // 写入失败只解除当前绑定，继续等待管理器交付下一条控制流。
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
// 从待写批次筛出可记录的显示、音频和画质请求，不复制键鼠、剪贴板或解锁内容。
fn logged_controls<'a>(trace: &ViewerTrace, batch: impl Iterator<Item = &'a StampedMsg>) -> Vec<Msg> {
    if !trace.enabled(tracing::Level::INFO) { return Vec::new(); }
    batch.filter_map(|item| match &item.msg {
        m @ (Msg::Quality(_) | Msg::SetDesktopResolution { .. } | Msg::SelectMonitor { .. } | Msg::Audio(_)) => Some(m.clone()),
        _ => None,
    }).collect()
}

// 逐条记录配置写入结果；sent 表示写流操作成功与否，不能据此断言远端已应用。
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
// 绑定时合并断线期间保留的设置与当前连接专属消息，复用 batch 和 wire；写入失败返回 false 并放弃本轮绑定。
async fn write_pending_controls_on_bind(
    stream: &mut SendStream,
    ctrl_rx: &mut mpsc::UnboundedReceiver<StampedMsg>,
    conn_ctrl_rx: &mut mpsc::UnboundedReceiver<Msg>,
    carried: &mut Vec<StampedMsg>,
    batch: &mut Vec<StampedMsg>,
    wire: &mut Vec<u8>,
    trace: &ViewerTrace,
) -> bool {
    // 即使没有待补发消息，已关闭的流也不能确认绑定。
    if stream.set_priority(100).is_err() {
        return false;
    }
    // Windows 还要同步重置指针状态，避免清空队列时产生跨连接的拖动。
    #[cfg(windows)]
    window::reset_pointer_and_drain(|| drain_stale_inputs_for_reconnect(ctrl_rx, batch));
    #[cfg(not(windows))]
    drain_stale_inputs_for_reconnect(ctrl_rx, batch);
    carried.append(batch);
    // 新连接可能在绑定前已请求关键帧。这些消息必须保留，排列在先前积累的设置之后。
    while let Ok(message) = conn_ctrl_rx.try_recv() {
        batch.push(StampedMsg::plain(message));
    }
    if carried.is_empty() && batch.is_empty() {
        return true;
    }
    wire.clear();
    let controls = logged_controls(trace, carried.iter().chain(batch.iter()));
    encode_stamped_batch(wire, carried.iter().map(|item| StampedMsg::plain(item.msg.clone())).chain(batch.drain(..)));
    let sent = stream.write_all(wire).await.is_ok();
    report_controls(trace, controls, sent);
    sent
}

// 只取当前已经到达的输入，避免等待下一条消息拖慢这一批。相对和绝对移动分别检查有效期。
// 从首条消息开始排空当前可读输入，按 input_epoch 和 pacer 合并节流，把待编码的消息留在 batch。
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

/// 发布当前写流对应的锁定键掩码，并同步平台窗口是否启用该功能。
fn set_lock_keys_supported(supported: u8) {
    local().lock_keys_supported.store(supported, Ordering::Release);
    window::enable_lock_keys(supported != 0);
}

// 原地压缩可合并的输入。滚轮仅合并同向且数值可安全相加的事件。
fn coalesce_ctrl(batch: &mut Vec<StampedMsg>) {
    use rc_viewer::control::{InputCoalescer, WheelPolicy};
    InputCoalescer(WheelPolicy::SameDirectionChecked).compact(batch);
}

// 换流时只延续可重复应用的配置。旧输入、解锁、剪贴板通知、屏幕操作等不得跨连接重放。
// 本轮绑定前生成的分辨率和 DPI 设置也会经过这里，关键帧请求走连接专属队列。
// 排空 ctrl_rx 并重建 kept，只保留白名单内可在新连接重复应用的设置。
fn drain_stale_inputs_for_reconnect(
    ctrl_rx: &mut mpsc::UnboundedReceiver<StampedMsg>,
    kept: &mut Vec<StampedMsg>,
) {
    kept.clear();
    while let Ok(item) = ctrl_rx.try_recv() {
        if matches!(item.msg,
            Msg::Quality(_) | Msg::Audio(_) | Msg::Throttle { .. } | Msg::SetCodec { .. }
            | Msg::SetDesktopResolution { .. } | Msg::SetMonitorDpi { .. } | Msg::SetLockOnDisconnect { .. }
        ) {
            kept.push(item);
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;

    #[tokio::test]
    async fn failed_write_never_grants_commit() {
        let (reply, ready) = oneshot::channel();
        assert!(prepare_binding(reply, std::future::ready(false)).await.is_none());
        assert_eq!(wait_for_binding(ready, Duration::from_secs(1)).await.unwrap_err(), BindError::WriteFailed);
    }

    #[tokio::test]
    async fn writer_exit_is_distinct_from_timeout() {
        let (reply, ready) = oneshot::channel();
        drop(reply);
        assert_eq!(wait_for_binding(ready, Duration::from_secs(1)).await.unwrap_err(), BindError::WriterStopped);
    }

    #[tokio::test]
    async fn timeout_cancels_blocked_write() {
        let (reply, ready) = oneshot::channel();
        let writer = prepare_binding(reply, std::future::pending());
        let (result, prepared) = tokio::join!(wait_for_binding(ready, Duration::ZERO), writer);
        assert_eq!(result.unwrap_err(), BindError::Timeout);
        assert!(prepared.is_none());
    }

    #[tokio::test]
    async fn only_explicit_commit_releases_input() {
        for accept in [false, true] {
            let (reply, ready) = oneshot::channel();
            let writer = tokio::spawn(confirm_binding(reply));
            let commit = wait_for_binding(ready, Duration::from_secs(1)).await.unwrap();
            assert!(!writer.is_finished());
            if accept {
                commit.send(()).unwrap();
            } else {
                drop(commit);
            }
            assert_eq!(writer.await.unwrap(), accept);
        }
    }
}
