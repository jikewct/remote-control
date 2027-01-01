use super::connection::ConnectionHandle;
use super::*;
use tokio::task::JoinSet;

/// 启动参数只消费一次，进入窗口循环后只保留任务句柄。
pub(in super::super) struct SessionStart {
    pub(super) manager: ConnectionManager,
    pub(super) stop: watch::Receiver<bool>,
    pub(super) encoder: String,
    pub(super) stats: StatsOptions,
    pub(super) script: Option<PathBuf>,
}

pub(super) struct SessionTasks {
    connection: ConnectionHandle,
    window: JoinSet<()>,
}

impl SessionStart {
    pub(super) fn start(self, rt: &tokio::runtime::Runtime, handle: &SessionHandle, state: &Arc<WindowState>) -> SessionTasks {
        let rt = rt.handle();
        let mut window = JoinSet::new();
        window.spawn_on(crate::session_log::task(heartbeat(handle.shared.clone())), rt);
        window.spawn_on(crate::session_log::task(report_stats(handle.clone(), state.clone(), self.encoder, self.stats)), rt);
        let connection = self.manager.start(rt);
        window.spawn_on(crate::session_log::task(watch_parent(self.stop)), rt);
        if let Some(path) = self.script {
            let (shared, frames) = (handle.shared.clone(), handle.frames.clone());
            window.spawn_on(crate::session_log::task(async move { script_loop(&shared, &frames, &path).await }), rt);
        }
        SessionTasks { connection, window }
    }
}

impl SessionTasks {
    pub(super) async fn stop(mut self) -> Result<Endpoint> {
        // 首先阻止重拨，再停止可能产生新控制消息的窗口任务。写任务由服务层最后回收。
        let endpoint = self.connection.stop().await;
        self.window.shutdown().await;
        endpoint
    }
}

async fn watch_parent(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
    window::close();
}

async fn heartbeat(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    while !sh.lifecycle.is_stopping() {
        tick.tick().await;
        if !sh.connection.reconnecting.load(Ordering::Relaxed) {
            let _ = sh.controls.ctrl.send(Msg::Ping { t_us: now_us() });
        }
    }
}

async fn report_stats(handle: SessionHandle, state: Arc<WindowState>, encoder: String, options: StatsOptions) {
    if let Err(e) = stats_loop(handle.shared, state, handle.counters, encoder, options).await {
        log!("stats: {e:#}");
    }
}
