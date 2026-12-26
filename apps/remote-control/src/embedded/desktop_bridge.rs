//! Host integration for desktop-side windows. No account or Runtime implementation dependency.
use anyhow::{Context, Result};
pub use iroh::EndpointId;
use std::{
    path::Path,
    process::Command,
    sync::{Arc, OnceLock},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionPhase {
    Connecting,
    Waiting,
    Connected,
    Paused,
    Closed,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEvent {
    pub target: EndpointId,
    pub phase: SessionPhase,
}

/// Called on the desktop side. Methods must not block on a GUI event loop.
/// The rc session owner configures stdio, spawns, observes and reaps viewer children.
/// Implementations only choose the executable and argument mapping.
pub trait DesktopHost: Send + Sync {
    /// Notification only; must return promptly and must not re-enter the GUI loop.
    fn session_event(&self, _event: SessionEvent) {}
    fn viewer_command(&self, arguments: &[String]) -> Result<Command>;
    fn open_terminal(&self, key: &Path, target: EndpointId) -> Result<()>;
}
static HOST: OnceLock<Arc<dyn DesktopHost>> = OnceLock::new();

/// Install once before opening a lobby or viewer. Never installed in a background service.
pub fn install(host: Arc<dyn DesktopHost>) -> Result<()> {
    HOST.set(host)
        .map_err(|_| anyhow::anyhow!("desktop host bridge already installed"))
}
pub(crate) fn host() -> Result<&'static dyn DesktopHost> {
    HOST.get()
        .map(Arc::as_ref)
        .context("desktop host bridge is not installed")
}

pub fn viewer_command(arguments: &[String]) -> Result<Command> {
    host()?.viewer_command(arguments)
}

pub fn open_terminal(key: &Path, target: EndpointId) -> Result<()> {
    host()?.open_terminal(key, target)
}

/// Notifications occur outside session-table locks. Existing rc authorization and
/// resource ownership remain authoritative; callbacks cannot grant access.
pub(crate) fn report(target: EndpointId, phase: SessionPhase) {
    if let Ok(host) = host() {
        host.session_event(SessionEvent { target, phase });
    }
}

pub(crate) fn report_view(target: EndpointId, event: &crate::view::ViewEvent) {
    use crate::view::ViewEvent;
    let phase = match event {
        ViewEvent::Connecting => SessionPhase::Connecting,
        ViewEvent::Waiting => SessionPhase::Waiting,
        ViewEvent::Connected => SessionPhase::Connected,
        ViewEvent::Paused => SessionPhase::Paused,
        // Terminal notification is emitted once, after cleanup, by the session owner.
        ViewEvent::Closed(_) | ViewEvent::Route(..) => return,
    };
    report(target, phase);
}

/// Owns a child for the duration of a lobby session, including error returns
/// while delivering the proof or reading status. It never owns a popout window.
#[cfg(not(windows))]
pub(crate) struct ViewerChild(std::process::Child);
#[cfg(not(windows))]
impl ViewerChild {
    pub(crate) fn new(child: std::process::Child) -> Self {
        Self(child)
    }
}
#[cfg(not(windows))]
impl std::ops::Deref for ViewerChild {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
#[cfg(not(windows))]
impl std::ops::DerefMut for ViewerChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
#[cfg(not(windows))]
impl Drop for ViewerChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
