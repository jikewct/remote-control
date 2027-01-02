//! 各平台共用的画面呈现回调、解码降级和关键帧请求。原生窗口及渲染线程由会话管理。

use super::{CAN_HEVC, CAN_HEVC444, Duration, Instant, Msg, Once, Shared, watch};

#[cfg(windows)]
mod decode;
mod display;
mod pause;

#[cfg(windows)]
pub(super) use decode::PreparedRenderer;
#[cfg(windows)]
pub(crate) use decode::{ViewerGpuCache, warm_gpu_cache};
#[cfg(target_os = "macos")]
pub(crate) use display::with_present_epoch;
pub(crate) use display::{ViewLocal, can_detach_display, detach_display, local, pending_popouts, popout_picture_wait, private_target};
pub(super) use display::{
    DetachSpec, capture_interrupted_text, capture_unavailable_text, clear_private_popout, publish_popout_scope,
};
#[cfg(any(windows, target_os = "macos"))]
pub(super) use display::with_current_picture;
pub(super) use pause::{PauseStatus, hint_text};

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
pub(super) fn send_rx_event(sh: &Shared, ev: rc_viewer::video_rx::RxEvent) -> bool {
    sh.controls.rx_events.lock().unwrap().as_ref().is_some_and(|tx| tx.send(ev).is_ok())
}

// 用上次请求时间限制关键帧请求频率，更新记录后优先让接收器重启视频代次。
pub(super) fn maybe_request_key(sh: &Shared, last_key_req: &mut Option<Instant>, now: Instant) {
    if last_key_req.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(300)) {
        *last_key_req = Some(now);
        if !send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(None)) {
            // 接收器尚未就绪时直接走控制流，避免一直等不到可独立解码的画面。
            let _ = sh.controls.ctrl.send(Msg::NeedKey { epoch: 0 });
        }
    }
}
