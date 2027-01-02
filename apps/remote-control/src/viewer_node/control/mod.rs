//! 控制消息流。写任务跨连接运行，读任务随每轮 QUIC 连接创建和回收。

mod reader;
mod script;
mod sender;
mod writer;

pub(super) use reader::{DpiRestore, spawn_ctrl_read};
pub(super) use script::script_loop;
pub use sender::CtrlTx;
pub(super) use writer::{
    BindError, BindingCommit, BindingResult, SessionControls, WriterBinding, WriterCommand, WriterTx,
    start_session_controls, wait_for_binding,
};
