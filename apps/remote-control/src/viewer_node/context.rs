use super::*;

/// 首拨任务和主线程共用的启动环境。借用已校验的参数，窗口回调不进入后台会话。
// 生命周期参数只约束借用的启动选项，身份和网络资源由后续阶段接管。
pub(super) struct ViewerContext<'a> {
    // 借用入口参数，避免在首拨和窗口准备之间复制整份配置。
    pub options: &'a ViewerOptions,
    // 仅启动阶段需要的桌面回调及退出监听端。
    pub desktop: ViewerDesktop,
    // 不同线程记录到同一份会话日志。
    pub trace: ViewerTrace,
    // 启动计时基准，用于区分总耗时与纯网络耗时。
    pub started_at: Instant,
}

/// 跨重连不变的会话信息。临时私钥和路由候选仍由 Link 独占。
// 复制到共享会话的数据不再依赖入口参数的借用期限。
pub(super) struct SessionContext {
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
    pub(super) fn new(options: &ViewerOptions, node_request: NodeRequest, trace: ViewerTrace) -> Self {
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
