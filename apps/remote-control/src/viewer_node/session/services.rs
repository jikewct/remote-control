use super::PlaybackSignal;
use crate::viewer_node::{Arc, Endpoint, Result, ViewerTrace, close_endpoint, log, mpsc};

// 即便窗口初始化失败提前返回，也要通知阻塞中的播放线程退出。
// 播放停止守卫，覆盖握手后尚未进入窗口循环就失败的路径。
pub(in crate::viewer_node) struct StopPlayback(Arc<PlaybackSignal>);
impl Drop for StopPlayback {
    // 析构只发停止请求，真正等待播放器退出由持有 JoinHandle 的一方执行。
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

// 服务按窗口而非按连接创建。断线后保留服务实例，最后一个会话所有者负责回收。
pub(in crate::viewer_node) struct SessionServices {
    // 控制流跨重连保留，直到释放按键、关闭活动连接后才停止写入。
    pub(in crate::viewer_node) control_tasks: tokio::task::JoinSet<()>,
    #[cfg(windows)]
    // 保持 WLAN 设置有效，随服务销毁自动释放。
    pub(super) _wlan_lifetime: std::sync::mpsc::Sender<()>,
    // 启动播放器时取走，避免服务交接重复创建播放器。
    pub(super) audio_rx: Option<mpsc::Receiver<bytes::Bytes>>,
    // 释放时唤醒可能正在阻塞等待数据的播放线程。
    pub(in crate::viewer_node) audio_stop: Option<StopPlayback>,
    // 阻塞播放任务的回收句柄。
    pub(in crate::viewer_node) player: Option<tokio::task::JoinHandle<()>>,
    // 仅有权限的主窗口创建；重连时解绑旧通道并绑定新通道。
    pub(in crate::viewer_node) clipboard: Option<crate::clipsync::ViewerClipboard>,
    #[cfg(target_os = "macos")]
    // macOS 上与配置转发任务共享的唤醒对象。
    pub(super) playback: Arc<PlaybackSignal>,
}

// Hello 写入后才启动本地服务，避免播放器和剪贴板初始化延迟握手。只有主窗口接管这些服务。

impl SessionServices {
    // 连接管理器只借用重置能力，播放器停止守卫留给会话退出路径。
    pub(in crate::viewer_node) fn playback_signal(&self) -> Option<Arc<PlaybackSignal>> {
        self.audio_stop.as_ref().map(|stop| stop.0.clone())
    }

    // 握手失败和渲染初始化失败都不会进入窗口循环。服务交接可能已更换端点，必须关闭当前线路。
    // 使用 rt 等待已启动的服务退出，关闭当前 endpoint，并在 trace 记录完成；不依赖窗口循环。
    pub(in crate::viewer_node) fn stop_before_window(&mut self, rt: &tokio::runtime::Runtime, endpoint: &Endpoint, trace: &ViewerTrace) {
        if let Some(clipboard) = self.clipboard.take() {
            clipboard.disconnect();
        }
        drop(self.audio_stop.take());
        if let Some(player) = self.player.take() {
            let _ = rt.block_on(player);
        }
        rt.block_on(self.control_tasks.shutdown());
        rt.block_on(close_endpoint(endpoint));
        trace.record(|| tracing::debug!(target: "shutdown", "Startup services stopped"));
    }

    // 主窗口首次完成 Hello 写入后启动媒体服务；只读时跳过剪贴板，重复进入不再取第二次接收端。
    pub(super) fn start_primary_services(&mut self, rt: &tokio::runtime::Runtime, view_only: bool) -> Result<()> {
        // 取走唯一的接收端。服务交接后再次进入这里时，沿用原播放器和剪贴板。
        let Some(rx) = self.audio_rx.take() else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        let signal = self.playback.clone();
        #[cfg(not(target_os = "macos"))]
        let signal = Arc::new(PlaybackSignal::new()?);
        self.audio_stop = Some(StopPlayback(signal.clone()));
        self.player = Some(rt.spawn_blocking(crate::session_log::worker(move || crate::audio::wasapi::Player::run_with_reset(rx, signal))));
        // 只读窗口可以听声音，但不监听或写入本机剪贴板。
        if view_only {
            return Ok(());
        }
        // 剪贴板不可用不影响画面和输入。
        self.clipboard = crate::clipsync::ViewerClipboard::start(rt.handle().clone()).map_err(|e| log!("clipboard sharing off: {e:#}")).ok();
        Ok(())
    }
}
