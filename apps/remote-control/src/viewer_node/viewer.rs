use super::*;

// 根据分屏参数生成子进程命令；这里只构造命令，启动和回收由分屏模块负责。
pub(super) type ViewerCommand = fn(&[String]) -> Result<std::process::Command>;

/// 由调用方选择桌面程序及终端入口。Viewer 只负责会话和子进程生命周期。
// 由入口注入平台操作，Viewer 不需要知道当前进程来自 CLI 还是 Desktop。
pub struct ViewerDesktop {
    // 父进程发出的停止信号，首拨、握手和窗口运行阶段共用。
    pub stop: watch::Receiver<bool>,
    // 由 Runtime 选择分屏子进程使用的可执行文件。
    pub viewer_command: ViewerCommand,
    // 根据身份文件和目标端点打开终端，错误交由调用方展示。
    pub open_terminal: fn(&Path, EndpointId) -> Result<()>,
}

// 单次查看请求的入口。创建时仅持有启动配置，运行后才逐步取得端点、窗口和会话。
pub struct Viewer {
    // 经 Runtime 解析的目标、权限、显示与诊断参数。
    options: ViewerOptions,
    // 本机 Host 的请求入口，重拨仍通过同一个来源刷新地址。
    node_request: NodeRequest,
}

impl Viewer {
    /// 先核对 Runtime 身份，再绑定后续首拨和候选刷新使用的唯一请求入口。
    // options.key 必须与本机 identity_key 一致；成功后保存 node_request，不在此处建立网络连接。
    pub fn before_run(options: ViewerOptions, identity_key: &Path, node_request: NodeRequest) -> Result<Self> {
        ensure!(options.key == identity_key, "viewer key does not match the local node identity");
        Ok(Self { options, node_request })
    }

    /// 每次从原始启动限制和最新 Host 回复生成计划，不累积过期候选。
    // 用目标端点查询本机 Host。返回本轮可用的地址与中转策略，IPC 或解析错误原样上抛。
    pub fn request_dial_plan(&self) -> Result<DialPlan> {
        let reply = (self.node_request)(&format!("dial\t{}", self.options.endpoint_id))?;
        DialPlan::from_reply(&reply, &self.options)
    }

    /// 日志覆盖首次 Host 请求和退出清理。每个进程只拥有一个窗口运行时。
    // 消费 Viewer 和桌面回调；主动取消返回成功，其他错误既通知 SDK 也返回给调用方。
    pub fn run_with_log(self, desktop: ViewerDesktop) -> Result<()> {
        let log = common::ViewerLog::start(&self.options);
        let result = self.run(log.trace.clone(), desktop);
        // 先按原始结果结束日志，再把主动关闭转换成调用方理解的正常退出。
        log.finish(&result);
        if result.as_ref().is_err_and(|error| error.is::<ViewerClosed>()) {
            closed_status("viewer closed".to_owned());
            return Ok(());
        }
        if let Err(error) = &result {
            common::failed_status(&format!("{error:#}"));
        }
        result
    }

    // 启动主线。trace 贯穿各阶段，desktop 提供停止信号和平台入口，返回最终会话结果。
    fn run(&self, trace: ViewerTrace, desktop: ViewerDesktop) -> Result<()> {
        // 准备设备证明及候选地址。此时没有可发送 Hello 的连接。
        let prepared = self.before_connect(trace, desktop)?;
        // 后台打开端点并拨号，调用线程同时准备输入、窗口和解码能力。
        let connecting = prepared.start_connect()?;
        // 汇合网络与展示准备结果；只有这里成功后才能进入桌面握手。
        let connected = connecting.wait_for_connect()?;
        // 为当前窗口建立跨重连复用的控制通道和服务。
        let handshaking = connected.before_handshake()?;
        // 完成 Hello 交换并接入渲染，失败时不进入窗口循环。
        let session = handshaking.handshake()?;
        // 当前线程等待窗口结束，清理完成后将结果交回日志层。
        session.run()
    }

    // 返回持有启动上下文和 Link 的准备对象。各阶段失败时记录阶段名，便于区分路由与身份问题。
    fn before_connect(&self, trace: ViewerTrace, desktop: ViewerDesktop) -> Result<startup::PreparedViewer<'_>> {
        let plan = self.request_dial_plan().inspect_err(|e| trace.failure("dial_plan", e))?;
        let primary = self.initialize_viewer().inspect_err(|e| trace.failure("settings", e))?;
        let context = startup::StartupContext { options: &self.options, desktop, trace, started_at: Instant::now() };
        self.read_private_display_grant().inspect_err(|e| context.trace.failure("credentials", e))?;
        let link = network::Link::initialize_session_identity(&self.options, plan, primary, self.node_request.clone())
            .inspect_err(|e| context.trace.failure("credentials", e))?;
        Ok(startup::PreparedViewer { context, link })
    }

    // 私有分屏授权随窗口保存，网络模块只负责设备身份和线路。
    fn read_private_display_grant(&self) -> Result<()> {
        // 父管道的第一行是私有屏幕授权。普通托管窗口不能占用 stdin。
        if self.options.private_display {
            let grant = std::io::stdin().lines().next().transpose()?.ok_or_else(|| anyhow!("missing private display grant"))?;
            ensure!(grant.parse::<EndpointId>().is_ok(), "invalid private display grant");
            *local().child_grant.lock().unwrap() = Some(grant);
        }
        Ok(())
    }

    // 按身份文件加载只读偏好并初始化平台环境。返回首选中转组，未启用首选时返回空列表。
    fn initialize_viewer(&self) -> Result<Vec<RelayUrl>> {
        crate::setup_process();
        let options = &self.options;
        let key = &options.key;
        let prefs = crate::store::Settings::load_read_only(&crate::store::settings_path(key))?;
        crate::i18n::set_pref(prefs.language);
        crate::theme::set_axes(prefs.theme_axes);
        crate::theme::set_pref(prefs.theme);
        #[cfg(target_os = "macos")]
        crate::macviewer::init_keys(key);
        #[cfg(target_os = "linux")]
        crate::window::init_hotkeys(key);
        #[cfg(not(windows))]
        crate::quality::start_at(key.with_file_name("quality.txt"), &options.endpoint_id.to_string(), options.fps, options.mbps, !cfg!(target_os = "macos") || prefs.cmd_as_ctrl);

        // 首选模式只取第一组，不能把其他组误当成用户指定的测试线路。
        Ok(if prefs.primary { prefs.relays.into_iter().next().unwrap_or_default() } else { Vec::new() })
    }
}
