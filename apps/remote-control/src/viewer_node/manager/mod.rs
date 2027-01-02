//! 会话调度层。窗口线程负责启动和回收，连接管理任务独占切线与重连。

mod connection_manager;
mod tasks;
mod viewer_session;

use connection_manager::{ConnectionHandle, ConnectionManager, WindowBindings};
use tasks::{SessionStart, SessionTasks};
pub(super) use viewer_session::ViewerSession;
