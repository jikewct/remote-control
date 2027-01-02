//! 各平台共用的画面呈现回调、解码降级和关键帧请求。原生窗口及渲染线程由会话管理。

use super::{CAN_HEVC, CAN_HEVC444, Duration, Instant, Msg, Once, watch};

use super::{Arc, CLOSED_NOTICE, SessionMetrics, ViewerTrace, closed_status, log, tr};
use super::common::{PresentationState, SessionLifecycle};
use super::control::ControlState;
use super::network::ConnectionStatus;

#[cfg(windows)]
mod decode;
mod display;

#[cfg(windows)]
pub(super) use decode::PreparedRenderer;
#[cfg(windows)]
pub(crate) use decode::{ViewerGpuCache, warm_gpu_cache};
#[cfg(target_os = "macos")]
pub(crate) use display::with_present_epoch;
pub(crate) use display::{ViewLocal, can_detach_display, detach_display, local, pending_popouts, popout_picture_wait, private_target};
pub(super) use display::{
    DetachSpec, clear_private_popout, publish_popout_scope,
};
#[cfg(any(windows, target_os = "macos"))]
pub(super) use display::with_current_picture;


#[cfg(windows)]
// 返回 Windows 可声明的 HEVC 能力位；没有基础 HEVC 能力时也不能单独声明 4:4:4。
pub(super) fn normalize_hevc_caps(raw: u8) -> u8 {
    if raw & CAN_HEVC == 0 { 0 } else { raw & (CAN_HEVC | CAN_HEVC444) }
}

// 清除两种 HEVC 能力，保留其他协议位；仅在值发生变化时唤醒连接管理器。
pub(super) fn require_h264(caps: &watch::Sender<u8>) {
    caps.send_if_modified(|bits| {
        let before = *bits;
        *bits &= !(CAN_HEVC | CAN_HEVC444);
        *bits != before
    });
}

/// 延迟重绘可能是第一次真正显示画面，即使不再收包也应触发回调。跳帧时保留后续机会。
pub(super) fn note_first_present(shown: bool, first: &Once, on_first: impl FnOnce()) {
    if shown {
        first.call_once(on_first);
    }
}

// 尝试通知当前视频接收任务；尚未绑定或通道关闭时返回 false。
pub(super) fn send_rx_event(sh: &RenderState, ev: rc_viewer::video_rx::RxEvent) -> bool {
    sh.controls.rx_events.lock().unwrap().as_ref().is_some_and(|tx| tx.send(ev).is_ok())
}

// 用上次请求时间限制关键帧请求频率，更新记录后优先让接收器重启视频代次。
pub(super) fn maybe_request_key(sh: &RenderState, last_key_req: &mut Option<Instant>, now: Instant) {
    if last_key_req.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(300)) {
        *last_key_req = Some(now);
        if !send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(None)) {
            // 接收器尚未就绪时直接走控制流，避免一直等不到可独立解码的画面。
            let _ = sh.controls.ctrl.send(Msg::NeedKey { epoch: 0 });
        }
    }
}

/// 跨平台渲染线程的输入。线路切换后仍从同一个观察端取得最新连接。
pub(in crate::viewer_node) struct RenderState {
    pub controls: Arc<ControlState>,
    pub metrics: Arc<SessionMetrics>,
    pub connection: Arc<ConnectionStatus>,
    pub presentation: Arc<PresentationState>,
    pub lifecycle: Arc<SessionLifecycle>,
    pub trace: ViewerTrace,
}

impl RenderState {
    // 渲染端确认首次显示后调用；idr 可选，用来细分关键帧到显示之间的开销。
    pub(in crate::viewer_node) fn on_first_frame(&self, idr: Option<Instant>) {
        // 由各平台确认画面首次呈现后调用。先记录时间，再取锁读取当前连接，减少计时偏差。
        let shown_at = Instant::now();
        let conn = self.connection.current();
        self.metrics.record_first_frame(&self.trace, &conn, shown_at, idr);
    }
}

// 把渲染错误转成关闭状态，先标记后台停止再延时关窗，避免误判为用户主动退出。
pub(super) fn render_error(sh: &RenderState, e: anyhow::Error) {
    let why = format!("{}: {e:#}", tr("本机无法显示远程画面", "This PC cannot display the remote picture"));
    log!("render: {e:#}");
    sh.lifecycle.request_stop();
    closed_status(why.clone());
    crate::toolbar::closed(&why);
    std::thread::sleep(CLOSED_NOTICE);
    crate::window::close();
}
