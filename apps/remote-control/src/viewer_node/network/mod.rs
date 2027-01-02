//! 首拨与重连共用拨号和线路策略。会话启动后由 ConnectionManager 独占当前线路。

use super::*;
use rc_viewer::control::terminal_close_code;
use rc_viewer::session::{CloseAction, REJOIN_FOR, Rejoin as CoreRejoin, RejoinAttempts, classify_close};

mod close_reason;
mod connection;
mod connection_manager;
mod dial_plan;
mod link;
mod probes;
mod route;

use close_reason::*;
pub(super) use close_reason::{
    PrivateCaptureFailure, is_blocking_hint, is_handoff_close, privacy_rebind, private_capture_failure, refusal, rejoin_for, viewer_close,
};
use connection::ConnectionState;
pub(super) use connection::{ActiveConnection, PendingConnection, PictureInfo, PictureReceiver};
pub(super) use connection_manager::{ConnectionHandle, ConnectionManager, SessionEvents, WindowBindings};
pub use dial_plan::DialPlan;
use link::local_node_reply;
pub(super) use link::{Link, dial_link, log_selected_route};
pub(super) use probes::{watch_lan_upgrade, watch_public_pause};
pub(super) use route::{RELAY_TRY, Route};
