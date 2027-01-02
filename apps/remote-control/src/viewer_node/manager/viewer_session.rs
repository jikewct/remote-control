use super::{ConnectionManager, SessionStart, SessionTasks, WindowBindings};
use crate::viewer_node::metrics::StatsOptions;
use crate::viewer_node::network::{Route, viewer_close};
use crate::viewer_node::session::{ActiveConnection, PictureInfo, SessionHandle, SessionResources, SessionServices, SessionWindow};
use crate::viewer_node::startup::ViewerPresentation;
use crate::viewer_node::{Duration, InitialEndpointGuard, Msg, Result, close_endpoint, local, window as platform_window};

/// 每个窗口只有一个会话所有者。后台任务只拿 SessionHandle，无法接管窗口或释放服务。
// T 表达后台任务是否已启动。启动参数只能消费一次，运行阶段使用任务句柄执行退出清理。
pub(in crate::viewer_node) struct ViewerSession<T = SessionStart> {
    // 供后台任务克隆的访问入口。
    handle: SessionHandle,
    // 持有原生窗口状态和渲染线程回收权。
    window: SessionWindow,
    // 跨网络重连保留的控制、音频及剪贴板服务。
    services: SessionServices,
    // 运行前是 SessionStart，运行后是 SessionTasks。
    tasks: T,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    endpoint: InitialEndpointGuard,
}

impl ViewerSession {
    // 只有通过握手的活动连接才能进入窗口会话，失败时原地清理渲染和后台服务。
    pub(in crate::viewer_node) fn attach_window(
        resources: SessionResources<'_>,
        endpoint: InitialEndpointGuard,
        route: Route,
        presentation: ViewerPresentation,
        mut active: ActiveConnection,
        picture: PictureInfo,
    ) -> Result<ViewerSession> {
        let SessionResources { options, stop, handle, mut services, events, bound_scope } = resources;
        let trace = &handle.shared.context.trace;
        trace.record(|| tracing::debug!(target: "window", width = picture.width, height = picture.height, platform = std::env::consts::OS, "Preparing presentation"));
        let window = match SessionWindow::attach(&handle, &picture, presentation) {
            Ok(window) => window,
            Err(error) => {
                trace.failure("window_render", &error);
                // 渲染未就绪，窗口循环不会接管清理责任。先停本轮接收，再关跨连接服务。
                endpoint.runtime().block_on(active.tasks.shutdown());
                services.stop_before_window(endpoint.runtime(), &route.ep, trace);
                return Err(error);
            }
        };
        trace.record(|| tracing::info!(target: "session", "Renderer attached, monitoring connection"));

        // 窗口就绪后才交出线路及两个事件接收端。播放器的停止权留在会话内。
        let bindings = WindowBindings {
            state: window.state.clone(),
            bound_scope,
            paired_child: options.popout_pipe && !handle.shared.context.primary,
            clipboard: services.clipboard.clone(),
            audio_reset: services.playback_signal(),
        };
        let manager = ConnectionManager::new(active, route, events, handle.clone(), bindings);
        let tasks = SessionStart {
            manager, stop, encoder: picture.encoder, stats: StatsOptions::new(options), script: options.script.clone(),
        };
        Ok(ViewerSession { endpoint, handle, window, services, tasks })
    }

    // 会话主线。消费准备好的窗口和服务，等待原生窗口循环结束，向启动层返回清理结果。
    pub(in crate::viewer_node) fn run(self) -> Result<()> {
        // 将启动参数换成可等待退出的任务集合。
        let session = self.start_background_tasks();
        // 此时连接管理器在后台处理事件，当前线程只负责窗口生命周期。
        session.window.wait_until_closed();
        // 消费整个会话，避免同一组线程和端点被回收两次。
        session.after_session()
    }

    // 保持窗口、服务和运行时的所有权不变，只把任务字段转换为运行中的句柄。
    fn start_background_tasks(self) -> ViewerSession<SessionTasks> {
        let Self { handle, window, services, tasks, endpoint } = self;
        let tasks = tasks.start(endpoint.runtime(), &handle, &window.state);
        ViewerSession { handle, window, services, tasks, endpoint }
    }
}

impl ViewerSession<SessionTasks> {
    // 消费正在运行的会话。先阻止连接替换，再回收窗口和服务，最后返回连接管理任务的退出结果。
    fn after_session(self) -> Result<()> {
        let Self { endpoint, handle: session, window, mut services, tasks } = self;
        let rt = endpoint.runtime();
        let sh = &session.shared;
        // 停止连接管理器后，最终端点不会再被切线替换。这里先保存结果，即使任务异常也继续清理。
        let last_endpoint = rt.block_on(tasks.stop());
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Window tasks stopped"));
        // 先区分用户主动关闭和后台触发的退出，再设置 quit 阻止继续重连。关闭帧队列并通知
        // 播放器停止后再等待线程退出，同时趁控制流仍可用请求主机释放按键。
        if let Some(c) = &services.clipboard {
            c.disconnect();
        }
        // 先读清楚退出原因，再置 quit。若次序反过来，主动关闭也会被判为后台退出。
        let voluntary = sh.lifecycle.begin_shutdown(&window.state.closed);
        sh.context.trace.record(|| tracing::info!(target: "shutdown", voluntary, "Window closed, stopping session services"));
        if let Some(gp) = sh.controls.gamepad.lock().unwrap().take() {
            drop(gp);
        }
        // 关闭队列唤醒正在等待新帧的渲染线程，再等待它退出，避免双方相互等待。
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", audio = services.player.is_some(), clipboard = services.clipboard.is_some(), "Closing frame queue"));
        session.frames.close();
        // 释放停止守卫后，阻塞等待音频的线程才能被唤醒，随后才可以等待播放任务。
        drop(services.audio_stop);
        // 尽力通知主机释放按键，发送入队不保证对端已经处理。
        let _ = sh.controls.ctrl.send(Msg::ReleaseAll);
        let joined = window.render.join().is_ok();
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", joined, "Render thread stopped"));
        if let Some(player) = services.player {
            let _ = rt.block_on(player);
            sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Audio player stopped"));
        }
        // 先停止父子窗口联动，再对仍存活的分屏发出关闭请求并限制等待时间。
        local().hub.close();
        platform_window::close_all_detached(Duration::from_millis(1500));
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Detached window close wait finished"));
        // 管理器已经停止发布连接，取出的快照与待关闭端点都属于该窗口最后的清理阶段。
        let final_conn = sh.connection.current();

        rt.block_on(async {
            // 留出短暂的发送时间；若对端已经关闭，保留先到的关闭原因。
            tokio::time::sleep(Duration::from_millis(100)).await;
            if final_conn.close_reason().is_none() {
                let (code, reason) = viewer_close(voluntary);
                sh.context.trace.record(|| tracing::debug!(target: "shutdown", code, voluntary, "Closing QUIC connection"));
                final_conn.close(code.into(), reason);
            }
            sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Releasing active endpoint"));
            if let Ok(final_ep) = &last_endpoint {
                close_endpoint(final_ep).await;
            }
        });
        // 等待控制消息发送和网络关闭之后才回收写任务，避免提前取消 ReleaseAll。
        rt.block_on(services.control_tasks.shutdown());
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Control tasks stopped"));
        sh.context.trace.record(|| tracing::info!(target: "shutdown", "Rendering and playback stopped, connection cleanup complete"));
        // 所有本地资源收尾后再向上层返回管理任务的异常；成功路径只交回空值。
        last_endpoint.map(drop)
    }
}
