use std::sync::atomic::{AtomicBool, Ordering};

/// 后台失败可以先于关窗到达。关窗时先判断退出原因，再发布最终停止信号。
#[derive(Default)]
// 退出原因和停止信号分别保存，以便清理期间的重连任务仍能选对关闭码。
pub(super) struct SessionLifecycle {
    // 全窗口的停止请求，独立于某一条网络连接的关闭。
    pub(super) quit: AtomicBool,
    // 清理开始前保存的主动退出判断，供稍后关闭候选连接时复用。
    user_exit: AtomicBool,
}

impl SessionLifecycle {
    // 读取停止请求，供网络及后台循环在下一次工作前退出。
    pub(super) fn is_stopping(&self) -> bool {
        self.quit.load(Ordering::Acquire)
    }

    // 发布停止意图，不在发送请求的线程上等待任务结束。
    pub(super) fn request_stop(&self) {
        self.quit.store(true, Ordering::Release);
    }

    // closed 是原生窗口关闭标志。若后台先停止则不能把后续关窗误报为用户操作。
    pub(super) fn leaving_voluntarily(&self, closed: &AtomicBool) -> bool {
        closed.load(Ordering::Acquire) && (!self.is_stopping() || self.user_exit.load(Ordering::Acquire))
    }

    // 先保存关闭来源，再广播停止；返回值用于选择最终的 QUIC 关闭码。
    pub(super) fn begin_shutdown(&self, closed: &AtomicBool) -> bool {
        let voluntary = self.leaving_voluntarily(closed);
        self.user_exit.store(voluntary, Ordering::Release);
        self.request_stop();
        voluntary
    }
}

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
