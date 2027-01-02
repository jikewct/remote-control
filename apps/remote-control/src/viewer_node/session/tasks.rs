use super::{SessionHandle, Shared};
use crate::viewer_node::control::script_loop;
use crate::viewer_node::metrics::{StatsOptions, stats_loop};
use crate::viewer_node::network::{ConnectionHandle, ConnectionManager};
use crate::viewer_node::{Arc, Duration, Endpoint, Msg, Ordering, PathBuf, Result, WindowState, log, now_us, watch, window as platform_window};
use tokio::task::JoinSet;

/// 启动参数只消费一次，进入窗口循环后只保留任务句柄。
// 这些数据只参与任务创建。启动后会话以 SessionTasks 替换本对象，不再保留第二套启动入口。
pub(in crate::viewer_node) struct SessionStart {
    // 唯一拥有活动线路的任务主体，启动后仅保留控制句柄。
    pub(super) manager: ConnectionManager,
    // 父进程存活状态的接收端。
    pub(super) stop: watch::Receiver<bool>,
    // 首轮握手的编码器名称，供统计初始化。
    pub(super) encoder: String,
    // 统计文件与自动退出时限。
    pub(super) stats: StatsOptions,
    // 指定时才启动脚本监听任务。
    pub(super) script: Option<PathBuf>,
}

// 统一保存需要在关窗后等待的后台任务。控制写任务寿命更长，单独由服务管理。
pub(super) struct SessionTasks {
    // 用于停止重拨并收回当前端点。
    connection: ConnectionHandle,
    // 与窗口同寿命的心跳、统计、父进程和脚本任务。
    window: JoinSet<()>,
}

impl SessionStart {
    // 消费启动参数，在 rt 上注册后台任务；handle 和 state 只复制后台任务需要的共享句柄。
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
    // 消费任务组，即使连接管理任务异常也要等待窗口任务退出；成功返回最后的端点。
    pub(super) async fn stop(mut self) -> Result<Endpoint> {
        // 首先阻止重拨，再停止可能产生新控制消息的窗口任务。写任务由服务层最后回收。
        let endpoint = self.connection.stop().await;
        self.window.shutdown().await;
        endpoint
    }
}

// 等待父进程停止请求或发送端消失，然后请求平台关窗。
async fn watch_parent(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
    platform_window::close();
}

// 定时发送携带本地时间的 Ping，线路恢复期间暂停发送，窗口停止时退出。
async fn heartbeat(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    while !sh.lifecycle.is_stopping() {
        tick.tick().await;
        if !sh.connection.reconnecting.load(Ordering::Relaxed) {
            let _ = sh.controls.ctrl.send(Msg::Ping { t_us: now_us() });
        }
    }
}

// 将编码器和输出配置交给统计循环；统计失败只记诊断，不关闭正常的控制连接。
async fn report_stats(handle: SessionHandle, state: Arc<WindowState>, encoder: String, options: StatsOptions) {
    if let Err(e) = stats_loop(handle.shared, state, handle.counters, encoder, options).await {
        log!("stats: {e:#}");
    }
}
