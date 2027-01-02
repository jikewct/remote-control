//! 每次拨号独占一组接收任务。候选通过授权和写流确认后才能成为活动连接。

use super::*;
use crate::viewer_node::control::DpiRestore;

// 主机返回的流参数，允许暂停或阻塞时用占位尺寸初始化窗口。
pub(in crate::viewer_node) struct PictureInfo {
    // 流宽度，单位为像素。
    pub(in crate::viewer_node) width: u32,
    // 流高度，单位为像素。
    pub(in crate::viewer_node) height: u32,
    // 主机编码器名称；空字符串表示还未得到真实参数。
    pub(in crate::viewer_node) encoder: String,
}

// 控制读任务向握手逻辑交付宽、高及编码器，通道关闭也会结束等待。
pub(in crate::viewer_node) type PictureReceiver = mpsc::UnboundedReceiver<(u32, u32, String)>;

// 候选连接先接收主机状态，确认可用后才接管共享写流。隐私窗口还需等授权确认后才能启动视频。
pub(in crate::viewer_node) struct PendingConnection {
    // 候选传输，失败时不能作为当前连接继续使用。
    pub(in crate::viewer_node) conn: Connection,
    // 仅属于本候选的任务，放弃候选时一并回收。
    pub(in crate::viewer_node) tasks: tokio::task::JoinSet<()>,
    // 等待本轮控制流报告画面参数。
    pub(in crate::viewer_node) info_rx: PictureReceiver,
    // 剪贴板绑定前暂存本轮通知和数据。
    pub(in crate::viewer_node) clip: Option<Arc<crate::clipsync::PendingClip>>,
    // 暂存先于激活到达的显示信息，激活后应用设置。
    pub(in crate::viewer_node) dpi: Arc<Mutex<DpiRestore>>,
    // 视频接收端与首帧超时检查共享的标志。
    pub(in crate::viewer_node) first_video: rc_viewer::session::FirstVideo,
    // 接收器发送关键帧等连接专属请求的通道。
    pub(in crate::viewer_node) video_ctrl_tx: mpsc::UnboundedSender<Msg>,
    // 启动视频任务时消费一次，之后的事件由该任务处理。
    pub(in crate::viewer_node) video_events: Option<mpsc::UnboundedReceiver<rc_viewer::video_rx::RxEvent>>,
}

impl PendingConnection {
    // 连接发布后只保留当前连接的接收任务和首帧标记，候选期的临时通道随本对象释放。
    pub(in crate::viewer_node) fn into_active(self) -> ActiveConnection {
        ActiveConnection { conn: self.conn, tasks: self.tasks, first_video: self.first_video }
    }
}

// 每条 QUIC 连接各自拥有读任务和首帧标记。旧连接的首帧不能让新连接的看门狗误判。
// 已通过握手并绑定写流的连接。退休时只回收这一代的接收任务。
pub(in crate::viewer_node) struct ActiveConnection {
    // 判断当前连接是否已收到完整视频帧，独立于窗口首次呈现统计。
    pub(super) first_video: rc_viewer::session::FirstVideo,
    // 用于监听关闭事件和读取路径的 QUIC 连接。
    pub(super) conn: Connection,
    // 本轮控制、媒体和探路任务集合，重拨前取消并等待。
    pub(in crate::viewer_node) tasks: tokio::task::JoinSet<()>,
}

impl ActiveConnection {
    // 根据共享活动时间和本轮视频标志判断首帧是否超时；主机静默另走可重连的断线分支。
    pub(super) fn first_frame_timed_out(&mut self, sh: &Shared) -> bool {
        if sh.lifecycle.is_stopping() {
            return false;
        }
        let quiet = sh.connection.quiet_for();
        if quiet >= HOST_SILENT {
            sh.context.trace.record(|| tracing::warn!(target: "performance", quiet_ms = quiet.as_millis(), "Host silent"));
            log!("nothing from the host for {:.1} s: closing", quiet.as_secs_f64());
            // 先标记静默再本地关流，让后续关闭分类能区分网络丢失与用户退出。
            sh.connection.silent.store(true, Ordering::SeqCst);
            self.conn.close(0u32.into(), b"host silent");
            return false;
        }
        let now = tokio::time::Instant::now();
        // 首帧计时从准入后开始。等待隐私授权或主机暂停期间不能把缺少帧误报成视频故障。
        let paused = sh.presentation.paused.load(Ordering::SeqCst) || local().picture_epoch.load(Ordering::Acquire) & 1 != 0;
        if self.first_video.deadline(paused, sh.presentation.hint.load(Ordering::SeqCst), now).is_some_and(|due| now >= due) {
            sh.context.trace.record(|| tracing::warn!(target: "performance", "First video frame timed out"));
            return true;
        }
        false
    }
}

/// 正常情况下主机每隔约 200 毫秒响应一次心跳。家庭无线网络可能短暂停顿约一秒，
/// 因此留出连续多次停顿的余量，六秒仍无活动才判定静默。
/// 传输层的空闲期限（net::IDLE_TIMEOUT）更长。主机异常退出后，
/// 底层仍可能在近期有响应的路径上继续发包并重置空闲计时，
/// 同时 iroh 也会尝试其他路径，所以这里单独检查应用层活动。
const HOST_SILENT: Duration = Duration::from_secs(6);

// 连接级状态与窗口级生命周期分开，短暂失去传输时窗口仍可存在。
pub(super) enum ConnectionState {
    // 已激活的传输与本轮接收任务。
    Connected(ActiveConnection),
    // 旧连接已被取走，候选尚未通过握手检查。
    Reconnecting,
    // 结束管理循环，端点将交回会话层。
    Closing,
}
