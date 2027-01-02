use crate::viewer_node::{Connection, Duration, Result, bail, network, watch};
#[cfg(windows)]
use crate::window;
use std::sync::atomic::{AtomicBool, Ordering};

/// 后台失败可以先于关窗到达。关窗时先判断退出原因，再发布最终停止信号。
#[derive(Default)]
// 退出原因和停止信号分别保存，以便清理期间的重连任务仍能选对关闭码。
pub(in crate::viewer_node) struct SessionLifecycle {
    // 全窗口的停止请求，独立于某一条网络连接的关闭。
    pub(in crate::viewer_node) quit: AtomicBool,
    // 清理开始前保存的主动退出判断，供稍后关闭候选连接时复用。
    user_exit: AtomicBool,
}

impl SessionLifecycle {
    // 读取停止请求，供网络及后台循环在下一次工作前退出。
    pub(in crate::viewer_node) fn is_stopping(&self) -> bool {
        self.quit.load(Ordering::Acquire)
    }

    // 发布停止意图，不在发送请求的线程上等待任务结束。
    pub(in crate::viewer_node) fn request_stop(&self) {
        self.quit.store(true, Ordering::Release);
    }

    // closed 是原生窗口关闭标志。若后台先停止则不能把后续关窗误报为用户操作。
    pub(in crate::viewer_node) fn leaving_voluntarily(&self, closed: &AtomicBool) -> bool {
        closed.load(Ordering::Acquire) && (!self.is_stopping() || self.user_exit.load(Ordering::Acquire))
    }

    // 先保存关闭来源，再广播停止；返回值用于选择最终的 QUIC 关闭码。
    pub(in crate::viewer_node) fn begin_shutdown(&self, closed: &AtomicBool) -> bool {
        let voluntary = self.leaving_voluntarily(closed);
        self.user_exit.store(voluntary, Ordering::Release);
        self.request_stop();
        voluntary
    }
}

#[derive(Debug)]
// 主动取消用独立错误类型向上传递，最外层据此区分正常关闭和连接失败。
pub(in crate::viewer_node) struct ViewerClosed;

impl std::fmt::Display for ViewerClosed {
    // 将取消原因写入格式化器，返回写入结果。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("viewer closed")
    }
}

impl std::error::Error for ViewerClosed {}

// 托管进程在建窗前也能取消拨号和握手。Windows 还需要监听当前占位窗口。
// 在停止信号与操作 f 之间等待。正常时保留 f 的原始输出，取消时按需关闭 conn 并返回 ViewerClosed。
pub(in crate::viewer_node) async fn while_open<F: std::future::Future>(stop: &watch::Receiver<bool>, conn: Option<&Connection>, f: F) -> Result<F::Output> {
    let mut stop = stop.clone();
    let cancelled = async {
        #[cfg(windows)]
        if let Some(view) = window::bound_handle() {
            tokio::select! {
                _ = view.cancelled() => return !view.failed(),
                _ = stop.wait_for(|v| *v) => return true,
            }
        }
        let _ = stop.wait_for(|v| *v).await;
        true
    };
    // 两边同时就绪时优先处理取消，防止父进程退出后仍然进入下一阶段。
    tokio::select! {
        biased;
        voluntary = cancelled => {
            if let Some(conn) = conn {
                let (code, why) = network::viewer_close(voluntary);
                conn.close(code.into(), why);
            }
            bail!(ViewerClosed)
        }
        value = f => Ok(value),
    }
}

/// 关闭原因在窗口内的展示时长，结束后再请求销毁窗口。
pub(in crate::viewer_node) const CLOSED_NOTICE: Duration = Duration::from_secs(2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    // 验证清理本身设置停止标记后，原先的主动关闭仍能被识别。
    fn window_close_remains_voluntary_during_cleanup() {
        let lifecycle = SessionLifecycle::default();
        let closed = AtomicBool::new(true);
        assert!(lifecycle.begin_shutdown(&closed));
        assert!(lifecycle.is_stopping());
        assert!(lifecycle.leaving_voluntarily(&closed));
    }

    #[test]
    // 验证后台失败先于窗口销毁时不会发送用户退出码。
    fn background_stop_before_window_close_is_not_user_exit() {
        let lifecycle = SessionLifecycle::default();
        let closed = AtomicBool::new(false);
        lifecycle.request_stop();
        closed.store(true, Ordering::Release);
        assert!(!lifecycle.begin_shutdown(&closed));
        assert!(!lifecycle.leaving_voluntarily(&closed));
    }
}
