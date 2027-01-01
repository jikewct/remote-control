use super::*;

// 后台任务独占线路和事件接收端。窗口线程只通过 Shared 查询当前连接，不直接替换线路。
pub(super) struct ConnectionManager {
    pub(super) connection: ConnectionState,
    pub(super) codec_epoch: u32,
    pub(super) session: SessionHandle,
    pub(super) state: Arc<WindowState>,
    pub(super) route: Route,
    pub(super) events: SessionEvents,
    pub(super) bound_scope: u64,
    pub(super) paired_child: bool,
    pub(super) clipboard: Option<crate::clipsync::ViewerClipboard>,
    pub(super) audio_reset: Option<Arc<PlaybackSignal>>,
}

#[path = "connection/reconnect.rs"]
mod reconnect;

pub(super) enum ConnectionState {
    Connected(ActiveConnection),
    Reconnecting,
    Closing,
}

enum ConnectionEvent {
    Disconnected(ConnectionError),
    SwitchRoute(bool),
    Capabilities(u8),
    FirstFrameTimeout,
    Shutdown,
}

/// 窗口只发停止请求。线路归管理任务独占，停止完成后交回最后一个端点。
pub(super) struct ConnectionHandle {
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Endpoint>,
}

impl ConnectionHandle {
    pub(super) async fn stop(self) -> Result<Endpoint> {
        let _ = self.shutdown.send(());
        Ok(self.task.await?)
    }
}

impl ConnectionManager {
    pub(super) fn start(self, rt: &tokio::runtime::Handle) -> ConnectionHandle {
        let (shutdown, stop) = tokio::sync::oneshot::channel();
        let task = rt.spawn(crate::session_log::task(self.run(stop)));
        ConnectionHandle { shutdown, task }
    }

    async fn run(mut self, mut stop: tokio::sync::oneshot::Receiver<()>) -> Endpoint {
        loop {
            let event = self.wait_for_event(&mut stop).await;
            match event {
                ConnectionEvent::Disconnected(reason) => self.on_disconnected(reason, &mut stop).await,
                ConnectionEvent::SwitchRoute(relay_only) => self.on_switch_route(relay_only, &mut stop).await,
                ConnectionEvent::Capabilities(caps) => self.on_capabilities(caps),
                ConnectionEvent::FirstFrameTimeout => {
                    self.on_first_frame_timeout(&mut stop).await;
                    break;
                }
                ConnectionEvent::Shutdown => break,
            }
        }
        self.after_connection().await
    }

    async fn wait_for_event(&mut self, stop: &mut tokio::sync::oneshot::Receiver<()>) -> ConnectionEvent {
        let ConnectionState::Connected(active) = &mut self.connection else {
            return ConnectionEvent::Shutdown;
        };
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                biased;
                _ = &mut *stop => return ConnectionEvent::Shutdown,
                reason = active.conn.closed() => return ConnectionEvent::Disconnected(reason),
                _ = tick.tick() => {
                    if active.first_frame_timed_out(&self.session.shared) {
                        return ConnectionEvent::FirstFrameTimeout;
                    }
                }
                Ok(()) = self.events.hello_caps.changed() => {
                    return ConnectionEvent::Capabilities(*self.events.hello_caps.borrow_and_update());
                }
                Some(want) = self.events.line_rx.recv() => {
                    if want != self.route.relay_only { return ConnectionEvent::SwitchRoute(want); }
                }
            }
        }
    }

    // 超时提示由管理器持有，关闭连接时不会被本轮接收任务的清理打断。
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

    fn on_capabilities(&mut self, caps: u8) {
        if let Err(e) = send_codec_change(&self.session.shared.controls.ctrl, caps, &mut self.codec_epoch) {
            log!("codec fallback: {e}");
            self.session.shared.lifecycle.request_stop();
            window::close();
        }
    }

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

    async fn restore_connection(&mut self, why: Option<Rejoin>, stop: &mut tokio::sync::oneshot::Receiver<()>) {
        tokio::select! {
            biased;
            _ = stop => (),
            next = self.reconnect(why) => {
                if let Some(active) = next { self.connection = ConnectionState::Connected(active); }
            }
        }
    }

    async fn retire_connection(&mut self, switching: bool) {
        let old = std::mem::replace(&mut self.connection, ConnectionState::Reconnecting);
        if let ConnectionState::Connected(mut active) = old {
            active.tasks.shutdown().await;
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
    fn first_frame_timed_out(&mut self, sh: &Shared) -> bool {
        if sh.lifecycle.is_stopping() {
            return false;
        }
        let quiet = sh.connection.quiet_for();
        if quiet >= HOST_SILENT {
            sh.context.trace.record(|| tracing::warn!(target: "performance", quiet_ms = quiet.as_millis(), "Host silent"));
            log!("nothing from the host for {:.1} s: closing", quiet.as_secs_f64());
            sh.connection.silent.store(true, Ordering::SeqCst);
            self.conn.close(0u32.into(), b"host silent");
            return false;
        }
        let now = tokio::time::Instant::now();
        // This watchdog starts only after admission; Waiting can precede a late Info.
        let paused = sh.presentation.paused.load(Ordering::SeqCst) || local().picture_epoch.load(Ordering::Acquire) & 1 != 0;
        if self.first_video.deadline(paused, sh.presentation.hint.load(Ordering::SeqCst), now).is_some_and(|due| now >= due) {
            sh.context.trace.record(|| tracing::warn!(target: "performance", "First video frame timed out"));
            return true;
        }
        false
    }
}

/// The host answers the pings every 200 ms; this long without a word, it is
/// gone. Home WiFi stalls for up to about 1 s (phase 0, P1-1), so 6 s is
/// several stalls back to back. QUIC's idle timeout is longer
/// (`net::IDLE_TIMEOUT`) and comes later still for a killed host: noq restarts
/// the idle timer when a packet goes out on a path that heard something since
/// its last send, and iroh keeps trying paths.
const HOST_SILENT: Duration = Duration::from_secs(6);
