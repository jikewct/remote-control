//! 首次启动按准备、拨号、握手的顺序移交资源。会话接管后不再进入这里。

use super::network::{Link, RELAY_TRY, Route, dial_link};
use super::*;

mod connect;
mod dial_task;
mod handshake;
mod presentation;

pub(super) use connect::{PreparedViewer, StartupContext};
use dial_task::{DialAttempt, InitialDialTask};
use handshake::HandshakingSession;
use presentation::{InitialDisplaySettings, PreparedDisplay};
use super::control::ViewerInput;
pub(super) use presentation::ViewerPresentation;
