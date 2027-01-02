//! 控制消息流。写任务跨连接运行，读任务随每轮 QUIC 连接创建和回收。

use crate::viewer_node::{Arc, AtomicBool, Mutex, mpsc, watch};

mod reader;
mod script;
mod sender;
mod writer;

pub(super) use reader::{ControlReader, DpiRestore, spawn_ctrl_read};
pub(super) use script::{ScriptState, script_loop};
pub use sender::CtrlTx;
pub(super) use writer::{
    BindError, BindingCommit, BindingResult, SessionControls, ViewerInput, WriterBinding, WriterCommand, WriterTx,
    start_session_controls, wait_for_binding,
};

/// 会话级输入和能力协商通道。切换连接时只替换视频接收事件的发送端。
// 长期控制发送端与单轮接收器的通知入口具有不同生命周期。
pub(in crate::viewer_node) struct ControlState {
    // 跨重连复用的窗口控制发送端。
    pub ctrl: CtrlTx,
    // 解码器通过此通道缩减能力，管理器接收变化并通知主机。
    pub caps: watch::Sender<u8>,
    // 可选手柄实例，退出时取出并释放。
    pub gamepad: Mutex<Option<crate::gamepad::GamepadViewer>>,
    // 手柄服务与控制任务共享的可用标志。
    pub gamepad_ready: Arc<AtomicBool>,
    // 当前接收器的事件入口，连接替换时一并更新。
    pub rx_events: Mutex<Option<mpsc::UnboundedSender<rc_viewer::video_rx::RxEvent>>>,
}

impl ControlState {
    // 保存 ctrl 与初始 caps，手柄及视频接收器由后续阶段按需安装。
    pub(in crate::viewer_node) fn new(ctrl: CtrlTx, caps: watch::Sender<u8>) -> Self {
        Self { ctrl, caps, gamepad: Mutex::default(), gamepad_ready: Arc::default(), rx_events: Mutex::default() }
    }
}
