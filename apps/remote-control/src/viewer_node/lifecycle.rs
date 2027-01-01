use std::sync::atomic::{AtomicBool, Ordering};

/// 后台失败可以先于关窗到达。关窗时先判断退出原因，再发布最终停止信号。
#[derive(Default)]
pub(super) struct SessionLifecycle {
    pub(super) quit: AtomicBool,
    user_exit: AtomicBool,
}

impl SessionLifecycle {
    pub(super) fn is_stopping(&self) -> bool {
        self.quit.load(Ordering::Acquire)
    }

    pub(super) fn request_stop(&self) {
        self.quit.store(true, Ordering::Release);
    }

    pub(super) fn leaving_voluntarily(&self, closed: &AtomicBool) -> bool {
        closed.load(Ordering::Acquire) && (!self.is_stopping() || self.user_exit.load(Ordering::Acquire))
    }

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
    fn window_close_remains_voluntary_during_cleanup() {
        let lifecycle = SessionLifecycle::default();
        let closed = AtomicBool::new(true);
        assert!(lifecycle.begin_shutdown(&closed));
        assert!(lifecycle.is_stopping());
        assert!(lifecycle.leaving_voluntarily(&closed));
    }

    #[test]
    fn background_stop_before_window_close_is_not_user_exit() {
        let lifecycle = SessionLifecycle::default();
        let closed = AtomicBool::new(false);
        lifecycle.request_stop();
        closed.store(true, Ordering::Release);
        assert!(!lifecycle.begin_shutdown(&closed));
        assert!(!lifecycle.leaving_voluntarily(&closed));
    }
}
