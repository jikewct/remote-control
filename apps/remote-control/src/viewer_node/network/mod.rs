//! 首拨与重连共用拨号和线路策略。会话启动后由 ConnectionManager 独占当前线路。

use super::{
    Connection, ConnectionError, Duration, Endpoint, EndpointId, Instant, NodeRequest, RelayUrl, Result, SecretKey, SocketAddr, ViewerOptions,
    ViewerTrace, anyhow, close_endpoint, close_text, log, net, tr,
};
use rc_viewer::control::terminal_close_code;
use rc_viewer::session::{CloseAction, Rejoin as CoreRejoin, classify_close};

mod close_reason;
mod dial_plan;
mod link;
mod probes;
mod route;
mod status;

pub(super) use close_reason::{
    PrivateCaptureFailure, ReconnectRefusal, Rejoin, check_terminal_refusal, is_blocking_hint, is_handoff_close, park_refused_scope, privacy_rebind,
    private_capture_failure, reconnect_refusal_action, refusal, rejoin_for, silent_text, viewer_close, why_closed,
};
pub use dial_plan::DialPlan;
use link::local_node_reply;
pub(super) use link::{Link, dial_link, log_selected_route};
pub(super) use probes::{watch_lan_upgrade, watch_public_pause};
pub(super) use route::{RELAY_TRY, Route};
pub(super) use status::ConnectionStatus;
