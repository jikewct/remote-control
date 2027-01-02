//! 同一窗口跨连接保留的状态。每次切线只更新当前连接和本轮接收通道。

use crate::viewer_node::{Arc, NodeRequest, SessionMetrics, ViewerOptions, ViewerTrace};
use crate::viewer_node::common::{PresentationState, SessionLifecycle};
use crate::viewer_node::control::ControlState;
use crate::viewer_node::network::ConnectionStatus;

/// 每个窗口只分配一个 Arc<Shared>。按任务分别共享需要的状态组，跨重连保留。
// 同一窗口的跨线程共享数据。连接管理器独占线路替换权，其他任务只获得必要的快照与通道。
pub(in crate::viewer_node) struct Shared {
    // 重连不变的设备身份和权限。
    pub context: SessionContext,
    // 供接收、渲染和统计任务交换的采样数据。
    pub metrics: Arc<SessionMetrics>,
    // 等待批准、暂停、远端提示和截图请求。
    pub presentation: Arc<PresentationState>,
    // 面向窗口的控制入口和能力更新通道。
    pub controls: Arc<ControlState>,
    // 整个会话的停止意图，不能与单条连接结束混淆。
    pub lifecycle: Arc<SessionLifecycle>,
    // 观察当前连接及最近的主机活动。
    pub connection: Arc<ConnectionStatus>,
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
