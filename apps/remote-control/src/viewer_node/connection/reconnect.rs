use super::*;

// 区分可重试的传输错误、主机明确拒绝和本地退出，避免把这些情况都显示为超时。
enum ReconnectFailure {
    Retry,
    Refused(ConnectionError),
    Stop,
    Exhausted,
}

// 重连握手期间还没有交给 ActiveConnection。监督任务被关窗取消时，由此处关闭候选连接。
struct ReconnectCandidate<'a> {
    conn: &'a Connection,
    shared: &'a Shared,
    window: &'a WindowState,
}

impl Drop for ReconnectCandidate<'_> {
    fn drop(&mut self) {
        if self.window.closed.load(Ordering::Acquire) && self.conn.close_reason().is_none() {
            let (code, reason) = viewer_close(self.shared.lifecycle.leaving_voluntarily(&self.window.closed));
            self.conn.close(code.into(), reason);
        }
    }
}

impl ConnectionManager {
    // 主动退出不再重拨。只有受父窗口管理的分离窗口可以进入等待新授权的状态。
    pub(super) async fn classify_disconnect(&self, reason: &ConnectionError) -> Option<(Rejoin, &'static str)> {
        let sh = &self.session.shared;
        let wstate = &self.state;
        let silent = sh.connection.silent.load(Ordering::SeqCst);
        let leaving = sh.lifecycle.is_stopping() || wstate.closed.load(Ordering::Relaxed);
        let why = if leaving {
            None
        } else if self.paired_child && privacy_rebind(reason) {
            Some(Rejoin::Privacy)
        } else {
            rejoin_for(reason, silent)
        };
        if !leaving {
            // 只记录本地分类和协议关闭码，不写入对端提供的自由文本。
            sh.context.trace.record(|| tracing::warn!(target: "reconnect", silent, code = ?terminal_close_code(reason),
                reason = ?why, "Connection interrupted"));
        }
        let Some(why_rejoin) = why else {
            if window::detached()
                && (terminal_close_code(reason) == Some(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) || private_capture_failure(reason).is_some())
            {
                log!("detached display closed/unavailable; closing window immediately");
                sh.lifecycle.request_stop();
                closed_status(why_closed(reason).unwrap_or_else(|| close_text(crate::proto::CLOSE_DISPLAY_UNAVAILABLE).into()));
                window::close();
                return None;
            }
            let why = why_closed(reason).or_else(|| silent.then(|| silent_text().into()));
            let Some(why) = why else { return None };
            let since = sh.metrics.last_picture.lock().unwrap().map_or(f64::NAN, |t| t.elapsed().as_secs_f64());
            log!("connection closed: {reason} ({why}); last picture {since:.2} s before");
            sh.lifecycle.request_stop();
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
    pub(super) fn begin_reconnect(&self, text: &str) {
        let sh = &self.session.shared;
        local().popouts.store(false, Ordering::Release);
        local().private_switch.store(false, Ordering::Release);
        local().hub.clear();
        clear_private_popout();
        sh.connection.reconnecting.store(true, Ordering::SeqCst);
        sh.presentation.paused.begin_reconnect(status);
        crate::toolbar::update(crate::toolbar::Tone::Fair, text.into(), vec![], true);
    }

    // 用户请求的线路无法创建端点时，重新打开原线路。两次都失败才关闭窗口。
    pub(super) async fn switch_route_or_restore_previous(&mut self, want: bool) -> bool {
        let route = &mut self.route;
        let sh = &self.session.shared;
        if let Err(e) = route.switch(want).await {
            sh.context.trace.record(|| tracing::warn!(target: "route", relay_only = want, "Route switch failed, restoring previous route"));
            log!("route: {e:#}; back to the one before");
            let back = !want;
            if let Err(e) = route.switch(back).await {
                sh.context.trace.failure("restore_route", &e);
                log!("route: {e:#}");
                sh.lifecycle.request_stop();
                closed_status(tr("连接已断开", "Disconnected").to_string());
                crate::toolbar::closed(tr("连接已断开", "Disconnected"));
                tokio::time::sleep(CLOSED_NOTICE).await;
                window::close();
                return false;
            }
            crate::quality::line_used(back, true);
        }

        true
    }

    fn closing(&self) -> bool {
        self.session.shared.lifecycle.is_stopping() || self.state.closed.load(Ordering::Relaxed)
    }

    // 一次重连过程共用截止时间和授权重试计数。切线立即尝试，丢线与服务交接采用各自的退避策略。
    pub(super) async fn reconnect(&mut self, rejoin: Option<Rejoin>) -> Option<ActiveConnection> {
        let rescope = rejoin == Some(Rejoin::Privacy);
        let started = Instant::now();
        // 截止时间控制是否发起下一轮尝试。已开始的拨号、握手各有自己的等待限制。
        self.session.shared.context.trace.record(|| tracing::debug!(target: "reconnect", rescope,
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
            if !rescope && Instant::now() >= deadline {
                break;
            }
            if rescope && !self.scope_current(attempt_scope) {
                continue;
            }

            // 一轮尝试包括刷新线路、拨号、重发 Hello 和确认画面。只有明确拒绝才进入拒绝处理。
            attempt_number += 1;
            self.session.shared.context.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, delay_ms = wait.as_millis(), "Starting reconnect attempt"));
            match self.try_reconnect(rescope, attempt_scope, rejoin.is_some(), attempt_number).await {
                Ok(active) => {
                    let (path, _, rtt) = net::selected_path(&active.conn);
                    self.session.shared.context.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, rtt_ms = %format_rtt_wire(path, rtt), "Connection restored"));
                    self.session.shared.context.trace.reconnected(started.elapsed(), path_kind_code(path));
                    return Some(active);
                }
                Err(ReconnectFailure::Retry) => {
                    self.session.shared.context.trace.record(|| tracing::debug!(target: "reconnect", attempt_number, "Reconnect attempt incomplete, scheduling retry"));
                    continue;
                }
                Err(ReconnectFailure::Stop) => return None,
                Err(ReconnectFailure::Exhausted) => break,
                Err(ReconnectFailure::Refused(reason)) => {
                    // 布局尚未稳定时允许有限次重试；旧授权无效时等待父窗口发布下一版。
                    if rescope && park_refused_scope(&reason, attempt_scope, &mut self.bound_scope, &mut layout_retries) {
                        continue;
                    }
                    self.session.shared.context.trace.record(|| tracing::error!(target: "reconnect", code = ?terminal_close_code(&reason), "Host rejected reconnection"));
                    self.close_after_refusal(reason).await;
                    return None;
                }
            }
        }
        let sh = &self.session.shared;
        if !self.closing() {
            sh.context.trace.record(|| tracing::error!(target: "reconnect", attempt_number, elapsed_ms = started.elapsed().as_millis(), "Reconnection timed out"));
            log!("reconnect timed out after {} s", REJOIN_FOR.as_secs());
            sh.lifecycle.request_stop();
            closed_status(tr("Reconnection timed out", "Reconnect timed out").to_string());
            crate::toolbar::closed(tr("重连超时，连接已断开", "Reconnect timed out; disconnected"));
            tokio::time::sleep(CLOSED_NOTICE).await;
            window::close();
        }
        None
    }

    // 成功切线后同时更新退出清理所用的端点和工具栏记录的线路。
    async fn fallback_to_auto_if_needed(&mut self, started: Instant) -> bool {
        let route = &mut self.route;
        let sh = &self.session.shared;
        if route.relay_only && !route.link.testing_relay() && started.elapsed() >= RELAY_TRY {
            log!("no connection through the relay in {} s: 自动 instead", RELAY_TRY.as_secs());
            crate::toolbar::update(crate::toolbar::Tone::Fair, tr("中转连不上，改回自动…", "Relay unreachable, back to Auto…").into(), vec![], true);
            sh.context.trace.record(|| tracing::debug!(target: "reconnect", elapsed_ms = started.elapsed().as_millis(), "Retrying with automatic route selection"));
            if let Err(e) = route.switch(false).await {
                sh.context.trace.failure("switch_to_auto", &e);
                log!("route: {e:#}");
                return false;
            }

            crate::quality::line_used(false, true);
        }
        true
    }

    // 刷新可能更换端点。在耗时操作后重复检查窗口是否关闭，避免退出后仍发布新连接。
    async fn try_reconnect(&mut self, rescope: bool, attempt_scope: u64, automatic: bool, attempt: u32) -> Result<ActiveConnection, ReconnectFailure> {
        let sh = &self.session.shared;
        let wstate = &self.state;
        if let Err(e) = self.route.refresh_from_node(&sh.context.trace, "reconnect").await {
            sh.context.trace.record(|| tracing::debug!(target: "reconnect", attempt, "Route refresh failed"));
            log!("refresh route: {e:#}");
            return Err(ReconnectFailure::Retry);
        }
        // 刷新可能替换端点，拨号之前就同步给退出路径，即使本轮没有连通也能释放正确资源。

        if sh.lifecycle.is_stopping() || wstate.closed.load(Ordering::Relaxed) {
            return Err(ReconnectFailure::Stop);
        }

        let new_conn = match self.route.dial(Duration::from_secs(5), &sh.context.trace, "reconnect", attempt).await {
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
        if sh.lifecycle.is_stopping() || wstate.closed.load(Ordering::Acquire) {
            let (code, reason) = viewer_close(sh.lifecycle.leaving_voluntarily(&wstate.closed));
            new_conn.close(code.into(), reason);
            return Err(ReconnectFailure::Stop);
        }
        // 新连接使用新的防回环标记。无法设置时停止本轮恢复，不能在缺少保护的情况下转发输入。
        #[cfg(windows)]
        match crate::keys::connection_inject_tag(&self.session.shared.context.device_id, &new_conn) {
            Ok(tag) => window::set_inject_loop_guard(tag),
            Err(e) => {
                log!("reconnect: {e:#}");
                new_conn.close(0u32.into(), b"input loop guard unavailable");
                return Err(ReconnectFailure::Exhausted);
            }
        }
        if rescope && !self.scope_current(attempt_scope) {
            new_conn.close(0u32.into(), b"scope changed");
            return Err(ReconnectFailure::Retry);
        }
        let _candidate = ReconnectCandidate { conn: &new_conn, shared: sh, window: wstate };
        let (send, recv) = self.send_reconnect_hello(&new_conn).await?;
        let runtime = tokio::runtime::Handle::current();
        let mut pending = self.session.start_connection_readers(&runtime, &self.route, &new_conn, send, recv, self.clipboard.as_ref());
        // 普通重连并行接收视频；隐私重绑定必须先确认指定屏幕和授权版本。
        if !rescope {
            self.session.start_video_receiver(&runtime, &mut pending);
        }
        let ready = self.wait_for_reconnect_picture(&mut pending, rescope.then_some(attempt_scope)).await?;
        // 等待画面参数期间主窗口可能再次更改授权。提交新连接前重新核对版本，
        // 若已过期就撤销本轮任务，不能把旧授权对应的画面交给渲染线程。
        let scope_current = !rescope || self.scope_current(attempt_scope);
        if ready && scope_current && !self.closing() && new_conn.close_reason().is_none() {
            if let (Some(clipboard), Some(clip)) = (&self.clipboard, pending.clip.take()) {
                clipboard.bind(&new_conn, self.session.plain_tx.clone(), clip);
            }
            if rescope {
                self.bound_scope = attempt_scope;
                popout_picture_wait(false);
                self.session.frames.wake();
                self.session.start_video_receiver(&runtime, &mut pending);
            }
            return Ok(self.resume_session(pending, automatic));
        }

        // 候选连接未通过检查，等待视频任务退出后才能尝试下一条连接。
        if let Some(clipboard) = &self.clipboard {
            clipboard.disconnect();
        }
        pending.tasks.shutdown().await;
        let _ = self.session.writer_tx.send(None);
        Err(reconnect_failure_or_retry(&new_conn).await)
    }

    // 写入失败时先查询主机拒绝原因，避免把拒绝误判为临时断网。
    async fn send_reconnect_hello(&self, new_conn: &Connection) -> Result<(SendStream, RecvStream), ReconnectFailure> {
        // 重连期间用户可能修改画质。窗口尺寸暂时未知时使用启动时的屏幕参数。
        let context = &self.session.shared.context;
        let primary = context.primary;
        let dev_id = &context.device_id;
        let view_only = context.view_only;
        let choice = crate::quality::choice();
        let screen = match crate::quality::screen() {
            s if s.size == (0, 0) => context.initial_screen,
            s => s,
        };
        if primary {
            window::reset_vdisplay_memory();
            window::reset_session_monitor_dpi();
        }
        let quality = choice.quality(screen);
        let restore = if primary { crate::quality::restore_vdisplays(dev_id, view_only) } else { Vec::new() };
        let hello = desktop_hello(*self.events.hello_caps.borrow(), self.route.link.proof(), quality, hello_vdisplay(dev_id, view_only, true), restore);
        // 打开流、写 Hello 和音频偏好共用时限，与首次握手使用同一协议实现。
        match tokio::time::timeout(Duration::from_secs(5), send_hello(new_conn, hello, primary)).await {
            Ok(Ok((send, recv, _))) => Ok((send, recv)),
            Ok(Err(_)) | Err(_) => Err(reconnect_failure_or_retry(new_conn).await),
        }
    }

    fn scope_current(&self, revision: u64) -> bool {
        let display = window::pinned_display().unwrap_or_default();
        crate::popout_link::next(self.bound_scope, &display).is_some_and(|(current, _)| current == revision)
    }

    // 等待画面参数时每隔至多 100 毫秒检查一次窗口状态。用户退出时直接撤销候选任务。
    async fn wait_for_reconnect_picture(
        &self,
        pending: &mut PendingConnection,
        scope: Option<u64>,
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
                pending.tasks.shutdown().await;
                let (code, reason) = viewer_close(sh.lifecycle.leaving_voluntarily(&self.state.closed));
                new_conn.close(code.into(), reason);
                return Err(ReconnectFailure::Stop);
            }
            // 暂停和阻塞提示只允许普通重连提前就绪，隐私窗口必须收到画面参数。
            if scope.is_some_and(|revision| !self.scope_current(revision)) {
                new_conn.close(0u32.into(), b"scope changed");
                return Ok(false);
            }
            if scope.is_none() && (sh.presentation.paused.load(Ordering::SeqCst) || is_blocking_hint(sh.presentation.hint.load(Ordering::SeqCst))) {
                return Ok(true);
            }
            // 主机等待用户确认时放宽到 55 秒，两个期限均从同一时刻计算。
            let active_deadline = if sh.presentation.waiting.load(Ordering::SeqCst) { waiting_deadline } else { info_deadline };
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
    fn resume_session(&self, pending: PendingConnection, automatic: bool) -> ActiveConnection {
        let sh = &self.session.shared;
        let (k, addr, rtt) = net::selected_path(&pending.conn);
        log!("reconnected via {} {addr} (rtt {rtt:.0} ms)", net::path_label(k));
        if let Some(signal) = &self.audio_reset {
            signal.request_reset();
        }
        // 复用激活流程重新绑定写流。随后才清除断线标记，让心跳和界面恢复正常。
        let active = self.session.activate_connection(pending);
        sh.connection.resume();
        sh.presentation.paused.report_connected(|line| {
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
                sh.lifecycle.request_stop();
                closed_status(why.clone());
                window::close();
            }
            ReconnectRefusal::NotifyAndClose(why) => {
                log!("reconnect refused ({reason}): {why}");
                sh.lifecycle.request_stop();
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
