//! 单次查看的执行环境。首拨端点守卫持有运行时，确保退出时仍能等待端点关闭。

#[cfg(windows)]
use crate::window;
use anyhow::Result;
use iroh::Endpoint;
use std::time::Duration;

// 先回收拨号和会话资源，再关闭窗口、恢复线程绑定，最后限时关闭 Runtime。
// 同步入口持有的执行环境。后台任务只借用运行时或复制 Handle，不能决定关闭时机。
pub(super) struct ViewerRuntime {
    #[cfg(windows)]
    // Windows 窗口的绑定守卫，在移除运行时前先释放。
    window: Option<BoundWindow>,
    // 用 Option 允许析构时取走所有权，调用消费运行时的限时关闭接口。
    runtime: Option<tokio::runtime::Runtime>,
}

impl ViewerRuntime {
    // 创建两条工作线程的异步运行时，失败时不启动首拨。窗口消息循环另有自己的执行线程。
    pub(super) fn start() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        Ok(Self {
            #[cfg(windows)]
            window: None,
            runtime: Some(runtime),
        })
    }

    // 返回运行时借用；只允许在析构开始前调用。
    pub(super) fn get(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("runtime is only taken during drop")
    }

    #[cfg(windows)]
    // 建窗后立即绑定当前线程。后续即使 GPU 探测或握手失败，也先释放窗口再关闭运行时。
    pub(super) fn bind_window(&mut self, viewer: &window::ViewerWindowHandle) {
        self.window = Some(BoundWindow { viewer: viewer.clone(), _binding: viewer.bind() });
    }
}

impl Drop for ViewerRuntime {
    // 先释放 Windows 绑定并请求关窗，再给异步运行时有限的退出时间。
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.window.take());
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(windows)]
// 将窗口操作句柄与当前线程的绑定范围放在一起，覆盖建窗后所有提前退出路径。
struct BoundWindow {
    // 向原生窗口发送关闭请求。
    viewer: window::ViewerWindowHandle,
    // 析构时恢复此前绑定；它不会把调用调度到 UI 线程。
    _binding: window::WindowContextGuard,
}

#[cfg(windows)]
impl Drop for BoundWindow {
    // 请求关闭后由字段析构恢复绑定，此处不阻塞等待消息循环。
    fn drop(&mut self) {
        self.viewer.close();
    }
}

// 首拨任务交还端点后，由同步调用方兜底清理。服务交接后的新端点由会话负责。
pub(super) struct InitialEndpointGuard {
    // 保留首次端点的清理权；切线后活动端点可能已是另一个实例。
    endpoint: Endpoint,
    // 保持执行环境存活，供阻塞等待异步关闭时使用。
    runtime: ViewerRuntime,
}

impl InitialEndpointGuard {
    // 保留首拨端点的句柄，线路切换只替换 Route 中的活动端点。
    pub(super) fn new(runtime: ViewerRuntime, endpoint: &Endpoint) -> Self {
        Self { endpoint: endpoint.clone(), runtime }
    }

    // 向握手和会话借出同一个运行时，不另建线程池。
    pub(super) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.get()
    }
}

impl Drop for InitialEndpointGuard {
    // 兜底关闭尚未释放的首拨端点，切线或正常退出已关闭时跳过。
    fn drop(&mut self) {
        if !self.endpoint.is_closed() {
            self.runtime().block_on(close_endpoint(&self.endpoint));
        }
    }
}

// 尝试关闭指定端点，最多等待两秒；超时也允许上层继续清理其他资源。
pub(super) async fn close_endpoint(endpoint: &Endpoint) {
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::{RelayMode, presets};

    #[test]
    // 验证握手前提前返回仍会关闭本地端点，测试使用回环地址。
    fn dropping_initial_endpoint_before_session_closes_it() -> Result<()> {
        let runtime = ViewerRuntime::start()?;
        let endpoint = runtime.get().block_on(async {
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")?
                .bind()
                .await
                .map_err(anyhow::Error::from)
        })?;
        // 保留另一份句柄，确认提前返回时主动关闭了端点，而非等待最后一个句柄析构。
        let guard = InitialEndpointGuard::new(runtime, &endpoint);
        assert!(!endpoint.is_closed());
        drop(guard);
        assert!(endpoint.is_closed());
        Ok(())
    }
}
