//! 跨阶段共用的配置、状态协议、日志和停止标记。这里不持有会话资源或后台任务。

mod event;
mod lifecycle;
mod options;
mod presentation;
mod trace;

pub(super) use event::{FirstFrameMetrics, closed_status, failed_status, first_frame_status, format_rtt_wire, path_kind_code, route_status, status};
pub(crate) use event::{ViewEvent, emit_event};
pub(super) use lifecycle::{CLOSED_NOTICE, SessionLifecycle, ViewerClosed};
pub use options::ViewerOptions;
pub(super) use presentation::{PresentationState, hint_text};
pub(super) use trace::ViewerLog;
pub(crate) use trace::{ViewerTrace, copy_session_log_path, has_session_log, open_session_log, session_trace, source_at};
