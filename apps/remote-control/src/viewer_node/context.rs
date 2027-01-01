use super::*;

/// 首拨任务和主线程共用的启动环境。借用已校验的参数，窗口回调不进入后台会话。
pub(super) struct ViewerContext<'a> {
    pub options: &'a ViewerOptions,
    pub desktop: ViewerDesktop,
    pub trace: ViewerTrace,
    pub started_at: Instant,
}

/// 跨重连不变的会话信息。临时私钥和路由候选仍由 Link 独占。
pub(super) struct SessionContext {
    pub node_request: NodeRequest,
    pub trace: ViewerTrace,
    pub device_id: String,
    pub primary: bool,
    pub view_only: bool,
    pub private_display: bool,
    pub desktop_resolution: Option<(u16, u16)>,
    pub initial_screen: crate::quality::Screen,
}

impl SessionContext {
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
