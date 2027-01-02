//! 首次桌面握手可跨越主机服务交接，成功后将资源移交给 ViewerSession。

use super::*;
use super::network::{PrivateCaptureFailure, is_handoff_close, private_capture_failure, refusal};
use super::manager::ViewerSession;
use super::session::{ActiveConnection, PictureInfo, InitialPicture, SessionResources};
use rc_viewer::{control::terminal_close_code, session::REJOIN_FOR};

/// 握手阶段独占候选线路。服务交接可以替换连接，不重新创建输入队列和播放器。
// 可以重复交换 Hello 的阶段。服务交接只更换网络资源，不重新创建窗口和播放器。
pub(in crate::viewer_node) struct HandshakingSession<'a> {
    // 控制通道、播放器和线路事件在多次 Hello 之间保持不变。
    pub(super) resources: SessionResources<'a>,
    // 当前端点的所有者，可能因刷新候选而更换。
    pub(super) route: Route,
    // 下一次打开控制流时使用的连接。
    pub(super) conn: Connection,
    // 首次使用后置空，后续握手按当前许可重新构造消息。
    pub(super) first_hello: Option<Msg>,
    // 收到有效画面参数后才接入渲染。
    pub(super) presentation: ViewerPresentation,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    pub(super) endpoint: InitialEndpointGuard,
}

impl<'a> HandshakingSession<'a> {
    // 消费握手阶段对象，交换 Hello 后创建可运行会话；失败时关闭实际使用的端点并停止启动服务。
    pub(in crate::viewer_node) fn handshake(mut self) -> Result<ViewerSession> {
        // 从首次发送 Hello 计时，包含等待批准和可能发生的多次服务交接。
        let started = Instant::now();
        let (active, picture) = self.exchange_hello().inspect_err(|e| {
            self.resources.shared().context.trace.failure("desktop_handshake", e);
            self.resources.stop_before_window(self.endpoint.runtime(), &self.route.ep);
        })?;
        self.resources.shared().context.trace.record(|| tracing::info!(target: "handshake",
            width = picture.width, height = picture.height, placeholder = picture.encoder.is_empty(),
            elapsed_ms = started.elapsed().as_millis(), "Desktop handshake complete"));
        self.after_handshake(active, picture)
    }

    // 首轮取走预制消息，交接时根据最新连接、显示配置和能力重新构造，避免复用过期参数。
    fn prepare_hello(&mut self) -> Result<Msg> {
        let context = &self.resources.shared().context;
        #[cfg(windows)]
        window::set_inject_loop_guard(crate::keys::connection_inject_tag(&context.device_id, &self.conn)?);
        if context.primary {
            window::reset_vdisplay_memory();
            window::reset_session_monitor_dpi();
        }
        // 取走后字段变为空，因此服务交接再次进入时一定会按当前状态重建 Hello。
        if let Some(hello) = self.first_hello.take() {
            return Ok(hello);
        }
        let caps = self.resources.hello_caps();
        let context = &self.resources.shared().context;
        let id = &context.device_id;
        let choice = crate::quality::choice();
        let restore = if context.primary { crate::quality::restore_vdisplays(id, context.view_only) } else { Vec::new() };
        Ok(desktop_hello(
            caps,
            self.route.link.proof(),
            choice.quality(context.initial_screen),
            hello_vdisplay(id, context.view_only, true),
            restore,
        ))
    }

    // 首次握手只在服务交接时重拨。窗口关闭由 while_open 传回，主机拒绝则优先展示其具体原因。
    // 循环处理首次握手及可能的服务交接。返回配套的活动连接与画面描述，不把半完成候选交给窗口。
    fn exchange_hello(&mut self) -> Result<(ActiveConnection, PictureInfo)> {
        let mut handoff_deadline: Option<Instant> = None;
        loop {
            let hello = self.prepare_hello()?;
            let rt = self.endpoint.runtime();
            let conn = &self.conn;
            let primary = self.resources.shared().context.primary;
            // 在打开控制流期间也响应父进程退出；连接建立不代表已获桌面访问权。
            let opened = rt.block_on(while_open(&self.resources.stop, Some(conn), send_hello(conn, hello, primary)))?;
            let result = match opened {
                Ok(streams) => self.resources.receive_initial_picture(rt, &self.route, conn, streams)?,
                Err(message) => {
                    // 控制流先于 QUIC 关闭原因到达时，短暂等待主机的交接或拒绝通知。
                    rt.block_on(async {
                        if conn.close_reason().is_none() {
                            let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
                        }
                    });
                    InitialPicture::Failed { message, privacy_error: None }
                }
            };
            let (open_error, privacy_error) = match result {
                InitialPicture::Ready(active, picture) => return Ok((active, picture)),
                InitialPicture::Failed { message, privacy_error } => (message, privacy_error),
            };
            let sh = self.resources.shared();
            // 交接与普通拒绝必须分开处理；前者允许复用窗口和本次会话已启动的服务。
            if is_handoff_close(conn) {
                sh.context.trace.record(|| tracing::warn!(target: "handshake", "Host handoff in progress, reconnecting"));
                // 多次服务交接共用同一截止时间，不能每次重发 Hello 都重新计时。
                let deadline = *handoff_deadline.get_or_insert_with(|| Instant::now() + REJOIN_FOR);
                self.conn = rt.block_on(while_open(
                    &self.resources.stop, Some(conn), redial_during_initial_handoff(&mut self.route, sh, deadline),
                ))??;
                continue;
            }
            // 私有屏幕不可用时额外通知父进程，让它处理分离窗口的失败状态。
            let closed = conn.close_reason();
            if let Some(code) = closed.as_ref().and_then(terminal_close_code) {
                sh.context.trace.record(|| tracing::warn!(target: "handshake", code, "Host closed connection during handshake"));
            }
            if sh.context.private_display && closed.as_ref().and_then(private_capture_failure) == Some(PrivateCaptureFailure::Unavailable) {
                println!("@popout-capture-failed {}", std::process::id());
            }
            bail!("{}", closed.and_then(|r| refusal(r, privacy_error.as_deref())).unwrap_or(open_error));
        }
    }

    // 消费握手资源，用 active 接管当前传输、用 picture 接入窗口。失败时就地清理，成功时返回尚未启动后台任务的会话。
    fn after_handshake(self, active: ActiveConnection, picture: PictureInfo) -> Result<ViewerSession> {
        ViewerSession::attach_window(self.resources, self.endpoint, self.route, self.presentation, active, picture)
    }
}

// 主机切换后台服务时，先让出启动时间，再刷新线路。单次拨号失败仍可在截止时间内重试。
// 在既有 deadline 之内刷新 route 并尝试交接，使用 sh 检查退出及记录诊断；返回接替旧连接的新连接。
async fn redial_during_initial_handoff(route: &mut Route, sh: &Shared, deadline: Instant) -> Result<Connection> {
    let mut attempt = 0;
    log!("host is handing off during initial connect; retrying...");
    loop {
        let now = Instant::now();
        if now >= deadline { break; }
        tokio::time::sleep(Duration::from_secs(1).min(deadline - now)).await;
        if Instant::now() >= deadline { break; }
        attempt += 1;
        sh.context.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Retrying initial host handoff"));
        if let Err(e) = route.refresh_from_node(&sh.context.trace, "handoff").await {
            sh.context.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Handoff route refresh failed"));
            log!("refresh route: {e:#}");
            continue;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { break; }
        match route.dial(remaining.min(Duration::from_secs(5)), &sh.context.trace, "handoff", attempt).await {
            net::DialResult::Connected(c) => return Ok(c),
            net::DialResult::Failed(e) => log!("initial handoff reconnect dial failed: {e:#}"),
            net::DialResult::TimedOut => log!("initial handoff reconnect dial timed out"),
        }
    }
    bail!("{}", close_text(net::CLOSE_HANDOFF))
}
