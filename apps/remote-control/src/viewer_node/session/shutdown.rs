use super::*;

impl ViewerSession<SessionTasks> {
    // 消费正在运行的会话。先阻止连接替换，再回收窗口和服务，最后返回连接管理任务的退出结果。
    pub(super) fn after_session(self) -> Result<()> {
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
        window::close_all_detached(Duration::from_millis(1500));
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
                connect::close_endpoint(final_ep).await;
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
