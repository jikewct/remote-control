//! 窗口会话拥有长驻服务和任务。通过 SessionHandle 向网络管理器提供每轮连接所需的操作。

#[cfg(not(target_os = "macos"))]
pub(super) use crate::audio::PlayerSignal as PlaybackSignal;
#[cfg(target_os = "macos")]
pub(super) use crate::audio::wasapi::PlaybackSignal;

mod handle;
mod lifecycle;
mod services;
mod shared;
mod tasks;
mod viewer_session;
mod window;

pub(super) use handle::SessionHandle;
use lifecycle::SessionLifecycle;
pub(super) use lifecycle::{CLOSED_NOTICE, ViewerClosed, while_open};
use services::SessionServices;
use shared::{ConnectionStatus, ControlState, PresentationState, SessionContext};
pub(super) use shared::Shared;
use tasks::{SessionStart, SessionTasks};
pub(super) use viewer_session::{InitialPicture, SessionResources, ViewerSession};
use self::window::SessionWindow;
#[cfg(windows)]
pub(super) use self::window::render_error;
