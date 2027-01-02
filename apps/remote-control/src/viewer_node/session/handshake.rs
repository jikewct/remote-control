use super::*;

// 成功时交还双向控制流的写端、读端和 Hello 写完的时刻；失败返回本地化说明。
pub(super) type HelloStreams = Result<(SendStream, RecvStream, Instant), String>;

// 在 conn 上开流并发送 hello，primary 决定是否紧接着发送音频偏好；此处不等待主机批准。
pub(super) async fn send_hello(conn: &Connection, hello: Msg, primary: bool) -> HelloStreams {
    // Hello 和后续输入共用这一条双向流。先取得读写两端，握手成功后分别交给读任务和写任务。
    let (mut send, recv) =
        conn.open_bi().await.map_err(|e| format!("{}: {e:#}", tr("打开控制通道失败", "Failed to open control channel")))?;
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

impl<'a> HandshakingSession<'a> {
    // 消费握手阶段对象，交换 Hello 后创建可运行会话；失败时关闭实际使用的端点并停止启动服务。
    pub(in super::super) fn handshake(mut self) -> Result<ViewerSession> {
        // 从首次发送 Hello 计时，包含等待批准和可能发生的多次服务交接。
        let started = Instant::now();
        let (active, picture) = self.exchange_hello().inspect_err(|e| {
            self.handle.shared.context.trace.failure("desktop_handshake", e);
            self.services.stop_before_window(self.endpoint.runtime(), &self.route.ep, &self.handle.shared.context.trace);
        })?;
        self.handle.shared.context.trace.record(|| tracing::info!(target: "handshake",
            width = picture.width, height = picture.height, placeholder = picture.encoder.is_empty(),
            elapsed_ms = started.elapsed().as_millis(), "Desktop handshake complete"));
        self.after_handshake(active, picture)
    }

    // 首次消费首拨阶段准备的 Hello，服务交接后再从当前配置生成新消息。
    // 首轮取走预制消息，交接时根据最新连接、显示配置和能力重新构造，避免复用过期参数。
    fn prepare_hello(&mut self) -> Result<Msg> {
        let context = &self.handle.shared.context;
        let id = &context.device_id;
        #[cfg(windows)]
        window::set_inject_loop_guard(crate::keys::connection_inject_tag(id, &self.conn)?);
        if context.primary {
            window::reset_vdisplay_memory();
            window::reset_session_monitor_dpi();
        }
        // 取走后字段变为空，因此服务交接再次进入时一定会按当前状态重建 Hello。
        if let Some(hello) = self.first_hello.take() {
            return Ok(hello);
        }
        let choice = crate::quality::choice();
        let restore = if context.primary { crate::quality::restore_vdisplays(id, context.view_only) } else { Vec::new() };
        Ok(desktop_hello(
            *self.events.hello_caps.borrow_and_update(),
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
            let sh = &self.handle.shared;
            let mut privacy_error = None;
            // 在打开控制流期间也响应父进程退出；连接建立不代表已获桌面访问权。
            let opened = rt.block_on(while_open(&self.stop, Some(conn), send_hello(conn, hello, sh.context.primary)))?;
            let open_error = match opened {
                Ok((send, recv, sent)) => {
                    // 记录首次写入成功的时间，服务交接时不覆盖它。
                    let _ = sh.metrics.startup.hello.set(sent);
                    if sh.context.primary {
                        self.services.start_primary_services(rt, sh.context.view_only)?;
                    }
                    // 先启动控制和媒体接收，再等待画面参数，避免阻塞负责产生这些参数的任务。
                    let (mut pending, binding) = self.handle.start_connection_readers(
                        rt.handle(), &self.route, conn, send, recv, self.services.clipboard.as_ref(),
                    );
                    sh.context.trace.record(|| tracing::debug!(target: "stream", "Control stream opened and readers started"));
                    self.handle.start_video_receiver(rt.handle(), &mut pending);
                    sh.context.trace.record(
                        || tracing::debug!(target: "handshake", timeout_ms = 18000, approval_timeout_ms = 55000, "Waiting for host response"),
                    );
                    let picture = rt.block_on(while_open(
                        &self.stop, Some(conn), self.handle.prepare_initial_connection(&mut pending, binding),
                    ))?;
                    match picture {
                        Ok((width, height, encoder)) => {
                            // 收到参数或允许占位显示后，才向主机转发本地输入和剪贴板。
                            if let (Some(clipboard), Some(clip)) = (&self.services.clipboard, pending.clip.take()) {
                                clipboard.bind(conn, self.handle.plain_tx.clone(), clip);
                            }
                            sh.connection.note_activity();
                            let active = self.handle.publish_connection(pending);
                            return Ok((active, PictureInfo { width, height, encoder }));
                        }
                        Err(message) => {
                            // 停止本轮任务，保留主机报告的隐私错误供拒绝提示使用。
                            if let Some(clipboard) = &self.services.clipboard {
                                clipboard.disconnect();
                            }
                            rt.block_on(pending.tasks.shutdown());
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
            // 交接与普通拒绝必须分开处理；前者允许复用窗口和本次会话已启动的服务。
            if is_handoff_close(conn) {
                sh.context.trace.record(|| tracing::warn!(target: "handshake", "Host handoff in progress, reconnecting"));
                // 多次服务交接共用同一截止时间，不能每次重发 Hello 都重新计时。
                let deadline = *handoff_deadline.get_or_insert_with(|| Instant::now() + REJOIN_FOR);
                self.conn = rt.block_on(while_open(
                    &self.stop, Some(conn), redial_during_initial_handoff(&mut self.route, sh, deadline),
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
}

impl SessionHandle {
    // 首拨和握手期间的服务交接共用此流程。写流失败仍交给外层判定交接或主机拒绝。
    async fn prepare_initial_connection(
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
