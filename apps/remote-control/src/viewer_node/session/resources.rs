use super::{
    ActiveConnection, PictureInfo, PresentationState, SessionContext, SessionHandle, SessionServices,
    Shared, while_open,
};
use crate::viewer_node::common::SessionLifecycle;
use crate::viewer_node::control::{ControlState, SessionControls, ViewerInput, start_session_controls};
use crate::viewer_node::network::{ConnectionStatus, Route};
use crate::viewer_node::startup::StartupContext;
use crate::viewer_node::{
    Arc, Connection, Endpoint, InitialDial, Instant, RecvStream, Result, SendStream,
    SessionMetrics, ViewerOptions, mpsc, watch, window as platform_window,
};

// 首次握手读取能力快照，之后由连接管理器独占两个接收端，避免其他任务消费切线请求。
pub(in crate::viewer_node) struct SessionEvents {
    // 当前可声明的解码能力；渲染降级时通知管理器。
    pub(in crate::viewer_node) hello_caps: watch::Receiver<u8>,
    // 用户线路选择，布尔值表示是否强制中转。
    pub(in crate::viewer_node) line_rx: mpsc::UnboundedReceiver<bool>,
}

// 首次握手前启动并跨服务交接保留的会话资源。只有接入窗口后才交给 ViewerSession。
pub(in crate::viewer_node) struct SessionResources<'a> {
    // 仅窗口接入前借用启动参数，后台任务只保留自己的配置。
    pub(in crate::viewer_node) options: &'a ViewerOptions,
    // 整个启动流程和窗口共用同一个父进程停止信号。
    pub(in crate::viewer_node) stop: watch::Receiver<bool>,
    // 服务交接时只重建接收任务，保留发送队列和本地服务。
    pub(in crate::viewer_node) handle: SessionHandle,
    pub(in crate::viewer_node) services: SessionServices,
    // 握手成功后把接收端和分屏授权版本一起交给连接管理器。
    pub(in crate::viewer_node) events: SessionEvents,
    pub(in crate::viewer_node) bound_scope: u64,
}

// 初始画面失败时仍需由握手层判断服务交接或拒绝。主动取消直接沿 Result 返回。
pub(in crate::viewer_node) enum InitialPicture {
    Ready(ActiveConnection, PictureInfo),
    Failed { message: String, privacy_error: Option<String> },
}

impl<'a> SessionResources<'a> {
    // 启动控制写任务并建立共享状态，连接和端点仍由首次握手流程独占。
    pub(in crate::viewer_node) fn start(
        rt: &tokio::runtime::Runtime,
        context: StartupContext<'a>,
        input: ViewerInput,
        initial_dial: InitialDial,
        caps: u8,
        route: &Route,
        conn: &Connection,
    ) -> Result<Self> {
        let StartupContext { options, trace, desktop, .. } = context;
        #[cfg(windows)]
        let wlan_lifetime = keep_wlan_low_latency_until_exit()?;
        // 保留提前建窗时已入队的事件及其时间基准，再接入音频、画质等配置。
        let SessionControls {
            tasks,
            control: ctrl_tx,
            plain_tx,
            writer_tx,
            #[cfg(target_os = "macos")]
            playback,
        } = start_session_controls(rt, input, trace.clone())?;
        // 渲染端可以更新解码能力。运行中的连接据此请求切换编码，下一次 Hello 也读取最新值。
        // 窗口通过只读快照获取连接统计，端点和线路由连接管理器独占。
        let (caps, hello_caps) = watch::channel(caps);
        // 线路选择单独交给连接管理器处理。画质和音频配置通过控制流发送，只有主窗口接管音频。
        crate::quality::line_used(route.relay_only, true);
        // 切线会重建端点，必须由监督任务串行执行；画质等普通配置仍沿控制流发送。
        let (line_tx, line_rx) = mpsc::unbounded_channel::<bool>();
        if !route.link.own().is_empty() {
            crate::quality::connect_line(line_tx);
        }
        let context = SessionContext::new(options, route.link.node_request.clone(), trace);
        let primary = context.primary;
        let (publish, current) = watch::channel(conn.clone());
        // 发送端仅在激活新连接时发布快照，统计和退出路径从接收端读取最后一次发布的连接。
        let sh = Arc::new(Shared {
            context,
            controls: Arc::new(ControlState::new(ctrl_tx, caps)),
            metrics: Arc::new(SessionMetrics::new(initial_dial)),
            presentation: Arc::new(PresentationState::default()),
            lifecycle: Arc::new(SessionLifecycle::default()),
            connection: Arc::new(ConnectionStatus::new(current)),
        });
        crate::quality::connect(plain_tx.clone());
        // 主窗口用有界队列接收音频，分离窗口不创建队列，也不订阅音频配置。
        let (audio_tx, audio_rx) = primary.then(|| {
            crate::audio::config::connect(plain_tx.clone());
            mpsc::channel(crate::uni_demux::AUDIO_PACKETS)
        }).unzip();
        let handle = SessionHandle {
            shared: sh,
            publish,
            frames: Arc::default(),
            counters: Arc::default(),
            plain_tx,
            writer_tx,
            audio_tx,
        };
        // 先保存音频接收端，主窗口首次成功写入 Hello 后再启动服务，避免交接期间重复启动。
        let services = SessionServices {
            control_tasks: tasks,
            #[cfg(windows)]
            _wlan_lifetime: wlan_lifetime,
            audio_rx,
            audio_stop: None,
            player: None,
            clipboard: None,
            #[cfg(target_os = "macos")]
            playback,
        };
        Ok(Self {
            options,
            stop: desktop.stop,
            handle,
            services,
            events: SessionEvents { hello_caps, line_rx },
            // 在第一次 Hello 前记录分屏授权，服务交接不能重置此版本。
            bound_scope: crate::popout_link::revision(),
        })
    }

    // 握手只能借用窗口级状态，不能取走控制任务和播放器。
    pub(in crate::viewer_node) fn shared(&self) -> &Shared {
        &self.handle.shared
    }

    // 交接重拨前读取最新能力，第一次握手仍使用已经准备好的 Hello。
    pub(in crate::viewer_node) fn hello_caps(&mut self) -> u8 {
        *self.events.hello_caps.borrow_and_update()
    }

    // 握手失败时还没有窗口循环，必须由启动层显式收回已启动的服务。
    pub(in crate::viewer_node) fn stop_before_window(&mut self, rt: &tokio::runtime::Runtime, endpoint: &Endpoint) {
        self.services.stop_before_window(rt, endpoint, &self.handle.shared.context.trace);
    }

    // 已发送 Hello，接管本轮流并等待画面参数。交接重试时复用服务，只重建连接级任务。
    pub(in crate::viewer_node) fn receive_initial_picture(
        &mut self,
        rt: &tokio::runtime::Runtime,
        route: &Route,
        conn: &Connection,
        streams: (SendStream, RecvStream, Instant),
    ) -> Result<InitialPicture> {
        let (send, recv, sent) = streams;
        let sh = &self.handle.shared;
        // 记录首次写入成功的时间，服务交接时不覆盖它。
        let _ = sh.metrics.startup.hello.set(sent);
        if sh.context.primary {
            self.services.start_primary_services(rt, sh.context.view_only)?;
        }
        // 先启动控制和媒体接收，再等待画面参数，避免阻塞负责产生这些参数的任务。
        let (mut pending, binding) = self.handle.start_connection_readers(
            rt.handle(), route, conn, send, recv, self.services.clipboard.as_ref(),
        );
        sh.context.trace.record(|| tracing::debug!(target: "stream", "Control stream opened and readers started"));
        self.handle.start_video_receiver(rt.handle(), &mut pending);
        sh.context.trace.record(
            || tracing::debug!(target: "handshake", timeout_ms = 18000, approval_timeout_ms = 55000, "Waiting for host response"),
        );
        let picture = rt.block_on(while_open(
            &self.stop, Some(conn), self.handle.prepare_initial_connection(&mut pending, binding),
        ))?;
        match picture {
            Ok((width, height, encoder)) => {
                // 收到参数或允许占位显示后，才向主机转发本地输入和剪贴板。
                self.handle.bind_clipboard(self.services.clipboard.as_ref(), &mut pending);
                sh.connection.note_activity();
                let active = self.handle.publish_connection(pending);
                Ok(InitialPicture::Ready(active, PictureInfo { width, height, encoder }))
            }
            Err(message) => {
                // 停止本轮任务，保留主机报告的隐私错误供拒绝提示使用。
                if let Some(clipboard) = &self.services.clipboard {
                    clipboard.disconnect();
                }
                rt.block_on(pending.tasks.shutdown());
                if conn.close_reason().is_none() {
                    conn.close(0u32.into(), b"timeout");
                }
                Ok(InitialPicture::Failed { message, privacy_error: platform_window::privacy_error() })
            }
        }
    }
}

// 只要会话还持有 keep，工作线程就会保持 WLAN 低延迟模式。函数返回时发送端释放，
// 接收端随即结束等待，在工作线程上恢复原模式。
#[cfg(windows)]
// Windows 工作线程持有 WLAN 低延迟模式；返回的发送端作为存活凭证，释放后通知线程恢复设置。
fn keep_wlan_low_latency_until_exit() -> Result<std::sync::mpsc::Sender<()>> {
    let (keep, done) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new().name("viewer-wlan".into()).spawn(crate::session_log::worker(move || {
        if let Some(_mode) = crate::wlan::LowLatency::enter() {
            // 在工作线程内等待发送端释放，避免恢复 WLAN 模式阻塞渲染线程。
            let _ = done.recv();
        }
    }))?;
    Ok(keep)
}
