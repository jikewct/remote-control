use super::{ActiveConnection, PendingConnection, PictureReceiver, PresentationState, Shared};
use crate::viewer_node::control::{
    BindError, BindingResult, ControlReader, WriterBinding, WriterCommand, WriterTx, spawn_ctrl_read, wait_for_binding,
};
use crate::viewer_node::network::{self, Route, is_blocking_hint};
use crate::viewer_node::{
    Arc, Connection, Duration, FrameQueue, Instant, Msg, Mutex, Ordering, RecvStream, Result, RxCounters, SendStream, is_en,
    mpsc, tr, video_rx, watch, window as platform_window,
};
use tokio::sync::oneshot;

// 会话跨连接保留的资源。帧队列和统计由窗口、接收任务、渲染线程共享，线路变化不重新创建。
#[derive(Clone)]
// 复制句柄只共享数据和发送能力，不复制窗口、接收队列或线程所有权。
pub(in crate::viewer_node) struct SessionHandle {
    // 发布当前连接，供只读观察者查看路径和延迟。
    pub(super) publish: watch::Sender<Connection>,
    // 同一窗口的上下文、运行状态和控制接口。
    pub(in crate::viewer_node) shared: Arc<Shared>,
    // 接收任务放入视频数据，渲染线程消费，退出时显式关闭。
    pub(in crate::viewer_node) frames: Arc<FrameQueue>,
    // 视频接收计数，统计任务按周期读取。
    pub(in crate::viewer_node) counters: Arc<Mutex<RxCounters>>,
    // 向普通控制队列投递配置和剪贴板通知。
    pub(super) plain_tx: mpsc::UnboundedSender<Msg>,
    // 向长期运行的写任务提交本轮控制流。
    pub(super) writer_tx: WriterTx,
    // 主窗口用于接收音频，分屏没有此发送端。
    pub(super) audio_tx: Option<mpsc::Sender<bytes::Bytes>>,
}

impl SessionHandle {
    // 每轮都创建独立的读流、剪贴板暂存区和视频事件队列，防止旧连接的数据进入新连接。
    // 使用 rt 和 route 启动 conn 的接收任务；recv 立即交给读任务，send 暂存到待绑定对象。
    // clipboard 决定是否建立暂存区。分别返回候选读端和一次性移交给写任务的资源。
    pub(in crate::viewer_node) fn start_connection_readers(
        &self,
        rt: &tokio::runtime::Handle,
        route: &Route,
        conn: &Connection,
        send: SendStream,
        recv: RecvStream,
        clipboard: Option<&crate::clipsync::ViewerClipboard>,
    ) -> (PendingConnection, WriterBinding) {
        let sh = &self.shared;
        // 清除上一轮的阻塞提示。只有本轮控制流报告的状态能决定本轮是否已就绪。
        sh.presentation.hint.store(crate::proto::HINT_NONE, Ordering::SeqCst);
        platform_window::set_no_display(false);
        sh.presentation.waiting.store(false, Ordering::SeqCst);
        platform_window::set_privacy_screen(false, String::new(), true, false);
        platform_window::set_remote_lock_state(false, false);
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
        let reader = ControlReader {
            controls: sh.controls.clone(), presentation: sh.presentation.clone(), connection: sh.connection.clone(),
            metrics: sh.metrics.clone(), trace: sh.context.trace.clone(), node_request: sh.context.node_request.clone(),
            desktop_resolution: sh.context.desktop_resolution, frames: self.frames.clone(),
        };
        let (lock_keys, dpi) = spawn_ctrl_read(&mut tasks, rt, reader, recv, clip.clone(), info_tx, route.public_pause_route(conn));
        if let Some((lan_ep, lan_conn)) = route.lan_upgrade_route(conn) {
            tasks.spawn_on(crate::session_log::task(network::watch_lan_upgrade(lan_ep, lan_conn, sh.context.node_request.clone(), sh.context.trace.clone())), rt);
        }
        // 关键帧请求只属于当前连接。写任务解绑时会一起丢弃这个接收端。
        let (video_ctrl_tx, video_ctrl_rx) = mpsc::unbounded_channel();
        // 暂存写流和接收任务，等主机允许显示后再把写流装入长期运行的控制写任务。
        let pending = PendingConnection {
            conn: conn.clone(),
            tasks,
            info_rx,
            clip,
            dpi,
            first_video: Default::default(),
            video_ctrl_tx,
            video_events: Some(video_events),
        };
        (pending, (send, lock_keys, video_ctrl_rx))
    }

    // video_rx::run 会重置帧队列代次，因此必须在允许接收新画面时才调用。
    // 在 rt 上为 pending 启动视频接收，复用会话帧队列和音频通道；私有分屏须先确认授权。
    pub(in crate::viewer_node) fn start_video_receiver(&self, rt: &tokio::runtime::Handle, pending: &mut PendingConnection) {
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

    // 首拨和握手期间的服务交接共用此流程。写流失败仍交给外层判定交接或主机拒绝。
    pub(super) async fn prepare_initial_connection(
        &self,
        pending: &mut PendingConnection,
        binding: WriterBinding,
    ) -> Result<(u32, u32, String), String> {
        let picture = wait_for_initial_picture(&self.shared.presentation, &pending.conn, &mut pending.info_rx).await?;
        let commit = self.bind_control_writer(binding).await.map_err(|error| {
            self.shared.context.trace.record(|| tracing::warn!(target: "handshake", ?error, "Control writer binding failed"));
            tr("绑定控制通道失败", "Failed to bind control stream").to_string()
        })?;
        if pending.conn.close_reason().is_some() {
            return Err(tr("连接已关闭", "Connection closed").to_string());
        }
        commit.send(()).map_err(|_| tr("控制写任务已退出", "Control writer stopped").to_string())?;
        Ok(picture)
    }

    // 退役旧连接时让写任务放下旧流。写任务已退出时无需再等待解绑。
    pub(in crate::viewer_node) fn unbind_control_writer(&self) {
        let _ = self.writer_tx.send(WriterCommand::Unbind);
    }

    // 只等待本轮写流的确认。超时或关窗丢弃接收端，写任务随即撤销未提交的绑定。
    pub(in crate::viewer_node) async fn bind_control_writer(&self, binding: WriterBinding) -> BindingResult {
        let (reply, ready) = oneshot::channel();
        self.writer_tx.send(WriterCommand::Bind { binding, reply }).map_err(|_| BindError::WriterStopped)?;
        wait_for_binding(ready, Duration::from_secs(5)).await
    }

    // 首次握手和重连均在写流确认后接管本轮剪贴板，控制发送端仍由会话持有。
    pub(in crate::viewer_node) fn bind_clipboard(
        &self,
        clipboard: Option<&crate::clipsync::ViewerClipboard>,
        pending: &mut PendingConnection,
    ) {
        if let (Some(clipboard), Some(clip)) = (clipboard, pending.clip.take()) {
            clipboard.bind(&pending.conn, self.plain_tx.clone(), clip);
        }
    }

    // 绑定新写流后再同步 DPI 和断开锁屏策略，避免把设置写到上一条连接。
    // 消费已确认写流的候选并发布快照和显示偏好，返回只保留连接级生命周期资源的 ActiveConnection。
    pub(in crate::viewer_node) fn publish_connection(&self, pending: PendingConnection) -> ActiveConnection {
        let sh = &self.shared;
        self.publish.send_replace(pending.conn.clone());
        pending.dpi.lock().unwrap().connected(&sh.controls.ctrl, sh.presentation.hint.load(Ordering::Acquire));
        if platform_window::privacy_allowed() && !platform_window::detached() {
            let _ = sh.controls.ctrl.send(Msg::SetLockOnDisconnect { on: crate::quality::lock_on_disconnect() });
        }
        platform_window::game_mouse::connected(true);
        pending.into_active()
    }
}

// 等待的是画面参数，首帧到达由看门狗单独跟踪。暂停或阻塞时允许先用占位尺寸显示窗口。
// 并行观察展示状态、连接和 info_rx；返回真实流参数或占位参数，超时和读端关闭时返回说明。
async fn wait_for_initial_picture(presentation: &PresentationState, conn: &Connection, info_rx: &mut PictureReceiver) -> Result<(u32, u32, String), String> {
    // 普通等待和主机用户确认共用起点。周期性唤醒以重新检查暂停、确认和关闭状态。
    let asked = Instant::now();
    loop {
        // 暂停或阻塞期间先允许创建窗口，空编码器标记仍需等待真正的流信息。
        if presentation.paused.load(Ordering::SeqCst) || is_blocking_hint(presentation.hint.load(Ordering::SeqCst)) {
            break Ok((1280, 720, String::new()));
        }
        // 主机等待用户批准时放宽限时，仍从同一个 asked 起点计算，状态变化不会重新计时。
        let limit = if presentation.waiting.load(Ordering::SeqCst) { 55 } else { 18 };
        if conn.close_reason().is_some() || asked.elapsed() > Duration::from_secs(limit) {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let msg = if is_en() {
                format!("No video from remote PC within {limit}s")
            } else {
                format!("对方 {limit} 秒内没有发来画面")
            };
            break Err(msg);
        }
        tokio::select! {
            r = info_rx.recv() => {
                match r {
                    // 先等底层关闭原因传播，外层还有机会区分主机交接、拒绝和普通读流结束。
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
