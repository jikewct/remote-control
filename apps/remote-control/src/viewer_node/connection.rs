use super::*;

// 后台任务独占线路和事件接收端。窗口线程只通过 Shared 查询当前连接，不直接替换线路。
// 每个窗口只有一个连接管理器。串行处理线路变更，避免切线、断线恢复同时替换当前连接。
pub(super) struct ConnectionManager {
    // 当前阶段，只有 Connected 持有可用的活动连接。
    pub(super) connection: ConnectionState,
    // 编码切换序号，区别于网络重拨次数。
    pub(super) codec_epoch: u32,
    // 跨代复用的队列、状态与写流发布入口。
    pub(super) session: SessionHandle,
    // 读取窗口关闭标志，避免关窗后继续重试。
    pub(super) state: Arc<WindowState>,
    // 可替换的本地端点和当前线路策略。
    pub(super) route: Route,
    // 独占能力变化及用户切线请求的接收端。
    pub(super) events: SessionEvents,
    // 已处理的父窗口授权版本，旧授权不得重复使用。
    pub(super) bound_scope: u64,
    // 仅受父窗口管理的分屏允许按授权重新加入。
    pub(super) paired_child: bool,
    // 每条线路激活时重新绑定，分屏和只读窗口通常没有此服务。
    pub(super) clipboard: Option<crate::clipsync::ViewerClipboard>,
    // 重连时通知播放器清除旧音频，不为每次重连创建播放器。
    pub(super) audio_reset: Option<Arc<PlaybackSignal>>,
}

#[path = "connection/reconnect.rs"]
mod reconnect;

// 连接级状态与窗口级生命周期分开，短暂失去传输时窗口仍可存在。
pub(super) enum ConnectionState {
    // 已激活的传输与本轮接收任务。
    Connected(ActiveConnection),
    // 旧连接已被取走，候选尚未通过握手检查。
    Reconnecting,
    // 结束管理循环，端点将交回会话层。
    Closing,
}

// 事件等待只识别原因，具体的释放、恢复及通知由对应处理函数执行。
enum ConnectionEvent {
    // QUIC 关闭原因，后续据此区分拒绝、服务交接和意外断线。
    Disconnected(ConnectionError),
    // 用户要求改变线路，true 表示仅中转。
    SwitchRoute(bool),
    // 解码器可继续支持的协议位掩码。
    Capabilities(u8),
    // 主机仍有活动，但在允许的等待期内没有收到完整帧。
    FirstFrameTimeout,
    // 会话要求停止或处理结束后没有可监听的连接。
    Shutdown,
}

/// 窗口只发停止请求。线路归管理任务独占，停止完成后交回最后一个端点。
// 该句柄不提供直接换流能力，停止时只能消费一次。
pub(super) struct ConnectionHandle {
    // 一次性停止请求，管理器在事件等待和重拨阶段均监听。
    shutdown: tokio::sync::oneshot::Sender<()>,
    // 等待后台任务结束并取回它最后使用的端点。
    task: tokio::task::JoinHandle<Endpoint>,
}

impl ConnectionHandle {
    // 消费唯一控制句柄，先请求停止，再等待端点交还；任务异常通过 Result 传回会话。
    pub(super) async fn stop(self) -> Result<Endpoint> {
        let _ = self.shutdown.send(());
        Ok(self.task.await?)
    }
}

impl ConnectionManager {
    // 把管理器整体移入 rt，只向窗口侧返回停止和等待所需的句柄。
    pub(super) fn start(self, rt: &tokio::runtime::Handle) -> ConnectionHandle {
        let (shutdown, stop) = tokio::sync::oneshot::channel();
        let task = rt.spawn(crate::session_log::task(self.run(stop)));
        ConnectionHandle { shutdown, task }
    }

    // 管理主线。stop 可以打断当前等待或重拨，循环结束后返回最终端点供会话发送关闭通知。
    async fn run(mut self, mut stop: tokio::sync::oneshot::Receiver<()>) -> Endpoint {
        loop {
            // 每次只处理一个事件，处理完成后重新读取活动连接，避免继续监听被替换的旧连接。
            let event = self.wait_for_event(&mut stop).await;
            match event {
                ConnectionEvent::Disconnected(reason) => self.on_disconnected(reason, &mut stop).await,
                ConnectionEvent::SwitchRoute(relay_only) => self.on_switch_route(relay_only, &mut stop).await,
                ConnectionEvent::Capabilities(caps) => self.on_capabilities(caps),
                // 首帧超时会关闭窗口，提示结束后无需再把本地关闭解释成断线。
                ConnectionEvent::FirstFrameTimeout => {
                    self.on_first_frame_timeout(&mut stop).await;
                    break;
                }
                ConnectionEvent::Shutdown => break,
            }
        }
        self.after_connection().await
    }

    // 从当前活动连接和事件通道选出一个待处理事件；恢复未成功时直接结束循环。
    async fn wait_for_event(&mut self, stop: &mut tokio::sync::oneshot::Receiver<()>) -> ConnectionEvent {
        let ConnectionState::Connected(active) = &mut self.connection else {
            return ConnectionEvent::Shutdown;
        };
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                // 多个事件同时就绪时优先退出，其次处理断线，避免为失效线路发送配置。
                biased;
                _ = &mut *stop => return ConnectionEvent::Shutdown,
                reason = active.conn.closed() => return ConnectionEvent::Disconnected(reason),
                _ = tick.tick() => {
                    if active.first_frame_timed_out(&self.session.shared) {
                        return ConnectionEvent::FirstFrameTimeout;
                    }
                }
                Ok(()) = self.events.hello_caps.changed() => {
                    // 读取并标记为已观察，一次处理可以合并连续发生的多次能力收紧。
                    return ConnectionEvent::Capabilities(*self.events.hello_caps.borrow_and_update());
                }
                Some(want) = self.events.line_rx.recv() => {
                    // 线路没有实际变化时继续等待，不为重复点击拆掉可用连接。
                    if want != self.route.relay_only { return ConnectionEvent::SwitchRoute(want); }
                }
            }
        }
    }

    // 超时提示由管理器持有，关闭连接时不会被本轮接收任务的清理打断。
    // 标记后台停止、关闭当前传输并展示错误；窗口若已先退出，stop 会取消剩余提示等待。
    async fn on_first_frame_timeout(&self, stop: &mut tokio::sync::oneshot::Receiver<()>) {
        self.session.shared.lifecycle.request_stop();
        let why = tr("已连接，但等待首个完整视频帧超时", "Connected, but timed out waiting for the first complete video frame");
        if let ConnectionState::Connected(active) = &self.connection {
            active.conn.close(0u32.into(), b"no first video frame");
        }
        closed_status(why.to_owned());
        crate::toolbar::closed(why);
        tokio::select! {
            _ = stop => (),
            _ = tokio::time::sleep(CLOSED_NOTICE) => window::close(),
        }
    }

    // 将最新能力通过现有控制流发送；写任务不可用时停止会话，避免等待不会到达的编码切换。
    fn on_capabilities(&mut self, caps: u8) {
        if let Err(e) = send_codec_change(&self.session.shared.controls.ctrl, caps, &mut self.codec_epoch) {
            log!("codec fallback: {e}");
            self.session.shared.lifecycle.request_stop();
            window::close();
        }
    }

    // 先等待旧接收任务退出，再根据 reason 和关闭意图决定是否重拨；停止信号可以打断提示等待。
    async fn on_disconnected(&mut self, reason: ConnectionError, stop: &mut tokio::sync::oneshot::Receiver<()>) {
        self.retire_connection(false).await;
        let decision = tokio::select! {
            biased;
            _ = &mut *stop => return,
            result = self.classify_disconnect(&reason) => result,
        };
        let Some((why, message)) = decision else { return };
        self.begin_reconnect(message);
        if why == Rejoin::Privacy {
            // 旧帧生产者已完全退出，撤销授权后不能再呈现旧画面。
            let _ = self.session.frames.take_wait(Duration::ZERO);
        }
        self.restore_connection(Some(why), stop).await;
    }

    // 用户切线时主动关闭旧传输，尝试新策略或恢复原策略；成功建立端点后仍需重新握手。
    async fn on_switch_route(&mut self, relay_only: bool, stop: &mut tokio::sync::oneshot::Receiver<()>) {
        self.session.shared.context.trace.record(|| tracing::info!(target: "reconnect", relay_only, "User requested route change"));
        self.begin_reconnect(tr("正在切换线路…", "Switching route…"));
        self.retire_connection(true).await;
        let switched = tokio::select! {
            biased;
            _ = &mut *stop => return,
            result = self.switch_route_or_restore_previous(relay_only) => result,
        };
        if switched {
            self.restore_connection(None, stop).await;
        }
    }

    // why 为空代表手动切线，有值代表自动恢复；只有返回完整活动连接才重新进入 Connected。
    async fn restore_connection(&mut self, why: Option<Rejoin>, stop: &mut tokio::sync::oneshot::Receiver<()>) {
        tokio::select! {
            biased;
            _ = stop => (),
            next = self.reconnect(why) => {
                if let Some(active) = next { self.connection = ConnectionState::Connected(active); }
            }
        }
    }

    // 取走活动连接并等待本轮任务退出。switching 表示原连接可能仍然活着，需要主动发送关闭原因。
    async fn retire_connection(&mut self, switching: bool) {
        let old = std::mem::replace(&mut self.connection, ConnectionState::Reconnecting);
        if let ConnectionState::Connected(mut active) = old {
            active.tasks.shutdown().await;
            // 等读任务退出后再解绑外部服务，防止旧流在新连接上重新发布状态。
            if switching {
                active.conn.close(0u32.into(), b"route");
            }
        }
        let _ = self.session.writer_tx.send(None);
        if let Some(clipboard) = &self.clipboard {
            clipboard.disconnect();
        }
        window::game_mouse::connected(false);
        window::set_remote_lock_state(false, false);
    }

    // 保留最后的写流供会话释放按键，回收接收任务后移交实际端点，不在此销毁整个会话。
    async fn after_connection(mut self) -> Endpoint {
        // 正常关窗保留写流，主线程发送 ReleaseAll 后再关闭最后一条线路。
        if let ConnectionState::Connected(active) = &mut self.connection {
            active.tasks.shutdown().await;
        }
        self.connection = ConnectionState::Closing;
        self.route.ep
    }
}

impl ActiveConnection {
    // 根据共享活动时间和本轮视频标志判断首帧是否超时；主机静默另走可重连的断线分支。
    fn first_frame_timed_out(&mut self, sh: &Shared) -> bool {
        if sh.lifecycle.is_stopping() {
            return false;
        }
        let quiet = sh.connection.quiet_for();
        if quiet >= HOST_SILENT {
            sh.context.trace.record(|| tracing::warn!(target: "performance", quiet_ms = quiet.as_millis(), "Host silent"));
            log!("nothing from the host for {:.1} s: closing", quiet.as_secs_f64());
            // 先标记静默再本地关流，让后续关闭分类能区分网络丢失与用户退出。
            sh.connection.silent.store(true, Ordering::SeqCst);
            self.conn.close(0u32.into(), b"host silent");
            return false;
        }
        let now = tokio::time::Instant::now();
        // 首帧计时从准入后开始。等待隐私授权或主机暂停期间不能把缺少帧误报成视频故障。
        let paused = sh.presentation.paused.load(Ordering::SeqCst) || local().picture_epoch.load(Ordering::Acquire) & 1 != 0;
        if self.first_video.deadline(paused, sh.presentation.hint.load(Ordering::SeqCst), now).is_some_and(|due| now >= due) {
            sh.context.trace.record(|| tracing::warn!(target: "performance", "First video frame timed out"));
            return true;
        }
        false
    }
}

/// 正常情况下主机每隔约 200 毫秒响应一次心跳。家庭无线网络可能短暂停顿约一秒，
/// 因此留出连续多次停顿的余量，六秒仍无活动才判定静默。
/// 传输层的空闲期限（net::IDLE_TIMEOUT）更长。主机异常退出后，
/// 底层仍可能在近期有响应的路径上继续发包并重置空闲计时，
/// 同时 iroh 也会尝试其他路径，所以这里单独检查应用层活动。
const HOST_SILENT: Duration = Duration::from_secs(6);
