//! 同一窗口跨连接保留的状态。每次切线只更新当前连接和本轮接收通道。

use super::SessionLifecycle;
use crate::viewer_node::{
    Arc, AtomicBool, AtomicU8, Connection, CtrlTx, Duration, Instant, Mutex, NodeRequest, Ordering, PathBuf,
    SessionMetrics, ViewerOptions, ViewerTrace, mpsc, video::PauseStatus, watch,
};

/// 每个窗口只分配一个 Arc<Shared>。各组按职责借用，跨重连保留。
// 同一窗口的跨线程共享数据。连接管理器独占线路替换权，其他任务只获得必要的快照与通道。
pub(in crate::viewer_node) struct Shared {
    // 重连不变的设备身份和权限。
    pub context: SessionContext,
    // 供接收、渲染和统计任务交换的采样数据。
    pub metrics: SessionMetrics,
    // 等待批准、暂停、远端提示和截图请求。
    pub presentation: PresentationState,
    // 面向窗口的控制入口和能力更新通道。
    pub controls: ControlState,
    // 整个会话的停止意图，不能与单条连接结束混淆。
    pub lifecycle: SessionLifecycle,
    // 观察当前连接及最近的主机活动。
    pub connection: ConnectionStatus,
}

impl Shared {
    // 渲染端确认首次显示后调用；idr 可选，用来细分关键帧到显示之间的开销。
    pub(in crate::viewer_node) fn on_first_frame(&self, idr: Option<Instant>) {
        // 由各平台确认画面首次呈现后调用。先记录时间，再取锁读取当前连接，减少计时偏差。
        let shown_at = Instant::now();
        let conn = self.connection.current();
        self.metrics.record_first_frame(&self.context.trace, &conn, shown_at, idr);
    }
}

/// 跨重连不变的会话信息。临时私钥和路由候选仍由 Link 独占。
// 复制到共享会话的数据不再依赖入口参数的借用期限。
pub(in crate::viewer_node) struct SessionContext {
    // 重连查询、地址上报和线路探测使用的本机请求接口。
    pub node_request: NodeRequest,
    // 随会话存活的日志句柄，切换线路不更换日志文件。
    pub trace: ViewerTrace,
    // 目标端点的字符串形式，用作设备偏好的索引。
    pub device_id: String,
    // 是否为主窗口，决定音频和显示器恢复等服务的归属。
    pub primary: bool,
    // 初始只读权限，不能因重连而提升。
    pub view_only: bool,
    // 分屏是否通过私有授权访问。
    pub private_display: bool,
    // 远端桌面宽高，单位为像素；无请求或无权限时为空。
    pub desktop_resolution: Option<(u16, u16)>,
    // 窗口未返回有效尺寸时用于计算画质的初始屏幕信息。
    pub initial_screen: crate::quality::Screen,
}

impl SessionContext {
    // 从启动参数提取后台任务所需的自有数据，保留请求回调和日志，不再借用 ViewerOptions。
    pub(in crate::viewer_node) fn new(options: &ViewerOptions, node_request: NodeRequest, trace: ViewerTrace) -> Self {
        let primary = options.display.is_none();
        // 只允许可控制的主窗口请求调整桌面尺寸，分屏与只读窗口不能改变远端分辨率。
        let desktop_resolution = if primary && !options.view_only {
            options.desktop_resolution.as_deref().and_then(|size| {
                let (width, height) = size.split_once('x')?;
                Some((width.parse().ok()?, height.parse().ok()?))
            })
        } else {
            None
        };
        Self {
            node_request,
            trace,
            device_id: options.endpoint_id.to_string(),
            primary,
            view_only: options.view_only,
            private_display: options.private_display,
            desktop_resolution,
            initial_screen: crate::quality::screen(),
        }
    }
}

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

/// 主机批准、暂停、画面提示及脚本截图均属于当前窗口。
#[derive(Default)]
// 画面相关的异步通知。控制读任务写入，窗口、渲染与统计任务按需读取。
pub(in crate::viewer_node) struct PresentationState {
    // 下一次保存画面时使用的本机路径，由渲染端消费。
    pub shot: Mutex<Option<PathBuf>>,
    // 远端是否正在等待用户确认，影响握手等待上限。
    pub waiting: AtomicBool,
    // 带读任务代次校验的暂停状态。
    pub paused: PauseStatus,
    // 主机当前提示码，用来判断是否可以等待真实视频。
    pub hint: AtomicU8,
    // 最近一次安全注意序列失败的时刻，提示可自动过期。
    pub no_sas: Mutex<Option<Instant>>,
}

/// 线路由连接管理器独占。统计与首帧只读取已确认的连接快照。
// 观察已发布的传输和心跳，不持有可更换的网络端点。
pub(in crate::viewer_node) struct ConnectionStatus {
    // 只读观察端，读取者不能借此替换管理器的活动连接。
    current: watch::Receiver<Connection>,
    // 恢复期间抑制正常心跳及部分统计。
    pub reconnecting: AtomicBool,
    // 最近一次收到主机活动的本地时间。
    last_heard: Mutex<Instant>,
    // 本地因静默主动关流时置位，用于决定能否重拨。
    pub silent: AtomicBool,
}

impl ConnectionStatus {
    // 用首个连接的观察端创建状态，从当前时刻开始计算主机静默时间。
    pub(in crate::viewer_node) fn new(current: watch::Receiver<Connection>) -> Self {
        Self {
            current,
            reconnecting: AtomicBool::new(false),
            last_heard: Mutex::new(Instant::now()),
            silent: AtomicBool::new(false),
        }
    }
    // 复制最近一次发布的连接句柄，返回前释放 watch 借用，不阻塞后续发布。
    pub(in crate::viewer_node) fn current(&self) -> Connection {
        self.current.borrow().clone()
    }

    // 收到主机消息时刷新本地活动时间，发出 Ping 本身不代表对端存活。
    pub(in crate::viewer_node) fn note_activity(&self) {
        *self.last_heard.lock().unwrap() = Instant::now();
    }

    // 返回距上次活动的单调时长，供连接管理器与静默上限比较。
    pub(in crate::viewer_node) fn quiet_for(&self) -> Duration {
        self.last_heard.lock().unwrap().elapsed()
    }

    // 先重置活动时间和静默原因，再解除重连标志，避免刚接入就触发超时。
    pub(in crate::viewer_node) fn resume(&self) {
        self.note_activity();
        self.silent.store(false, Ordering::SeqCst);
        self.reconnecting.store(false, Ordering::SeqCst);
    }
}
