//! 保存跨重连复用的服务和每轮连接的接收资源。通过 SessionHandle 向调度层提供操作。

#[cfg(not(target_os = "macos"))]
pub(super) use crate::audio::PlayerSignal as PlaybackSignal;
#[cfg(target_os = "macos")]
pub(super) use crate::audio::wasapi::PlaybackSignal;

mod connection;
mod handle;
mod lifecycle;
mod resources;
mod services;
mod shared;
mod window;

pub(super) use self::window::SessionWindow;
use super::common::PresentationState;
use connection::PictureReceiver;
pub(super) use connection::{ActiveConnection, PendingConnection, PictureInfo};
pub(super) use handle::SessionHandle;
pub(super) use lifecycle::while_open;
pub(super) use resources::{InitialPicture, SessionEvents, SessionResources};
pub(super) use services::SessionServices;
pub(super) use shared::Shared;
use shared::SessionContext;
