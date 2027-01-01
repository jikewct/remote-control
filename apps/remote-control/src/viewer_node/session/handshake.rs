use super::*;

pub(super) type HelloStreams = Result<(SendStream, RecvStream, Instant), String>;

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

// 首次握手只在服务交接时重拨。窗口关闭由 while_open 传回，主机拒绝则优先展示其具体原因。
#[allow(clippy::too_many_arguments)]
pub(super) fn handshake(
    rt: &tokio::runtime::Runtime,
    a: &ViewerOptions,
    session: &ViewerSession,
    services: &mut SessionServices,
    route: &mut Route,
    mut conn: Connection,
    first_hello: Msg,
    hello_caps: &mut watch::Receiver<u8>,
    stop: &watch::Receiver<bool>,
) -> Result<(ActiveConnection, PictureInfo)> {
    let sh = &session.shared;
    let primary = session.primary;
    let id = &session.device_id;
    let init_screen = session.initial_screen;
    // 用 take 消费一次首拨消息。后续循环一定属于服务交接，需要重新打开控制流。
    let mut first_hello = Some(first_hello);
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
        // 首次使用并行准备的显示配置，服务交接后按当前配置重新协商。
        let hello = match first_hello.take() {
            Some(hello) => hello,
            None => {
                let choice = crate::quality::choice();
                let restore = if primary { crate::quality::restore_vdisplays(id, a.view_only) } else { Vec::new() };
                desktop_hello(
                    *hello_caps.borrow_and_update(),
                    route.link.proof(),
                    choice.quality(init_screen),
                    hello_vdisplay(id, a.view_only, true),
                    restore,
                )
            }
        };
        let opened = rt.block_on(while_open(stop, Some(&conn), send_hello(&conn, hello, primary)))?;
        let open_error = match opened {
            Ok((send, recv, sent)) => {
                // 记录首次写入成功的时间，服务交接时不覆盖它。
                let _ = sh.startup.hello.set(sent);
                if primary {
                    services.start_primary_services(rt, session.view_only)?;
                }
                // 先启动控制和媒体接收，再等待画面参数，避免阻塞负责产生这些参数的任务。
                let mut pending = session.start_connection_readers(rt.handle(), route, &conn, send, recv, services.clipboard.as_ref());
                sh.trace.record(|| tracing::debug!(target: "stream", "Control stream opened and readers started"));
                let video = session.start_video_receiver(rt.handle(), &mut pending);
                sh.trace.record(
                    || tracing::debug!(target: "handshake", timeout_ms = 18000, approval_timeout_ms = 55000, "Waiting for host response"),
                );
                let picture = rt.block_on(while_open(stop, Some(&conn), wait_for_initial_picture(sh, &conn, &mut pending.info_rx)))?;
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
            let deadline = *handoff_deadline.get_or_insert_with(|| Instant::now() + REJOIN_FOR);
            conn = rt.block_on(while_open(stop, Some(&conn), redial_during_initial_handoff(route, sh, deadline)))??;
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
        if now >= deadline { break; }
        tokio::time::sleep(Duration::from_secs(1).min(deadline - now)).await;
        if Instant::now() >= deadline { break; }
        attempt += 1;
        sh.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Retrying initial host handoff"));
        if let Err(e) = route.refresh_from_node(&sh.trace, "handoff").await {
            sh.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Handoff route refresh failed"));
            log!("refresh route: {e:#}");
            continue;
        }
        *sh.active_ep.lock().unwrap() = route.ep.clone();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { break; }
        match route.dial(remaining.min(Duration::from_secs(5)), &sh.trace, "handoff", attempt).await {
            net::DialResult::Connected(c) => return Ok(c),
            net::DialResult::Failed(e) => log!("initial handoff reconnect dial failed: {e:#}"),
            net::DialResult::TimedOut => log!("initial handoff reconnect dial timed out"),
        }
    }
    bail!("{}", close_text(net::CLOSE_HANDOFF))
}
