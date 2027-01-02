use crate::viewer_node::{Connection, Result, ViewerClosed, bail, network, watch};
#[cfg(windows)]
use crate::window;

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
