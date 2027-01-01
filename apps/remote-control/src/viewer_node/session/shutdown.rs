use super::*;

pub(super) fn after_session(rt: &tokio::runtime::Runtime, session: &ViewerSession, window: SessionWindow, services: SessionServices) {
    let sh = &session.shared;
    // 先区分用户主动关闭和后台触发的退出，再设置 quit 阻止继续重连。关闭帧队列并通知
    // 播放器停止后再等待线程退出，同时趁控制流仍可用请求主机释放按键。
    if let Some(c) = &services.clipboard {
        c.disconnect();
    }
    // 先读清楚退出原因，再置 quit。若次序反过来，主动关闭也会被判为后台退出。
    let voluntary = window.state.closed.load(Ordering::Acquire) && !sh.quit.load(Ordering::Acquire);
    sh.trace.record(|| tracing::info!(target: "shutdown", voluntary, "Window closed, stopping session services"));
    sh.user_exit.store(voluntary, Ordering::Release);
    sh.quit.store(true, Ordering::Release);
    if let Some(gp) = sh.gamepad.lock().unwrap().take() {
        drop(gp);
    }
    // 关闭队列唤醒正在等待新帧的渲染线程，再等待它退出，避免双方相互等待。
    sh.trace.record(|| tracing::debug!(target: "shutdown", audio = services.player.is_some(), clipboard = services.clipboard.is_some(), "Closing frame queue"));
    session.frames.close();
    drop(services.audio_stop);
    // 尽力通知主机释放按键，发送入队不保证对端已经处理。
    let _ = sh.ctrl.send(Msg::ReleaseAll);
    let joined = window.render.join().is_ok();
    sh.trace.record(|| tracing::debug!(target: "shutdown", joined, "Render thread stopped"));
    if let Some(player) = services.player {
        let _ = rt.block_on(player);
        sh.trace.record(|| tracing::debug!(target: "shutdown", "Audio player stopped"));
    }
    // 关闭分离窗口后从 Shared 取出最后一次使用的连接和端点。给待发送的控制消息留出时间，
    // 再按退出原因关闭连接，并释放本会话拥有的端点。
    // 先停止父子窗口联动，再对仍存活的分屏发出关闭请求并限制等待时间。
    local().hub.close();
    window::close_all_detached(Duration::from_millis(1500));
    // 在进入异步等待前复制句柄并释放锁，不能跨 await 持有共享状态的互斥锁。
    sh.trace.record(|| tracing::debug!(target: "shutdown", "Detached window close wait finished"));
    let final_conn = sh.active_conn.lock().unwrap().clone();
    let final_ep = sh.active_ep.lock().unwrap().clone();
    rt.block_on(async {
        // 留出短暂的发送时间；若对端已经关闭，保留先到的关闭原因。
        tokio::time::sleep(Duration::from_millis(100)).await;
        if final_conn.close_reason().is_none() {
            let (code, reason) = viewer_close(voluntary);
            sh.trace.record(|| tracing::debug!(target: "shutdown", code, voluntary, "Closing QUIC connection"));
            final_conn.close(code.into(), reason);
        }
        sh.trace.record(|| tracing::debug!(target: "shutdown", "Releasing active endpoint"));
        connect::close_endpoint(&final_ep).await;
    });
    sh.trace.record(|| tracing::info!(target: "shutdown", "Rendering and playback stopped, connection cleanup complete"));
}
