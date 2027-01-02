use super::{
    ConnectionStatus, ControlState, PresentationState, SessionContext, SessionHandle, SessionLifecycle, SessionServices,
    SessionStart, SessionTasks, SessionWindow, Shared, while_open,
};
use crate::viewer_node::control::{SessionControls, start_session_controls};
use crate::viewer_node::metrics::StatsOptions;
use crate::viewer_node::network::{ActiveConnection, ConnectionManager, PictureInfo, Route, SessionEvents, WindowBindings, viewer_close};
use crate::viewer_node::startup::{StartupContext, ViewerInput, ViewerPresentation};
use crate::viewer_node::{
    Arc, Connection, Duration, Endpoint, InitialDial, InitialEndpointGuard, Instant, Msg, RecvStream, Result, SendStream,
    SessionMetrics, ViewerOptions, close_endpoint, local, mpsc, watch, window as platform_window,
};

/// 每个窗口只有一个会话所有者。后台任务只拿 SessionHandle，无法接管窗口或释放服务。
// T 表达后台任务是否已启动。启动参数只能消费一次，运行阶段使用任务句柄执行退出清理。
pub(in crate::viewer_node) struct ViewerSession<T = SessionStart> {
    // 供后台任务克隆的访问入口。
    pub(super) handle: SessionHandle,
    // 持有原生窗口状态和渲染线程回收权。
    pub(super) window: SessionWindow,
    // 跨网络重连保留的控制、音频及剪贴板服务。
    pub(super) services: SessionServices,
    // 运行前是 SessionStart，运行后是 SessionTasks。
    pub(super) tasks: T,
    // 字段按声明顺序析构，端点、窗口绑定及运行时必须最后释放。
    pub(super) endpoint: InitialEndpointGuard,
}

impl ViewerSession {
    // 会话主线。消费准备好的窗口和服务，等待原生窗口循环结束，向启动层返回清理结果。
    pub(in crate::viewer_node) fn run(self) -> Result<()> {
        // 将启动参数换成可等待退出的任务集合。
        let session = self.start_background_tasks();
        // 此时连接管理器在后台处理事件，当前线程只负责窗口生命周期。
        session.window.wait_until_closed();
        // 消费整个会话，避免同一组线程和端点被回收两次。
        session.after_session()
    }

    // 保持窗口、服务和运行时的所有权不变，只把任务字段转换为运行中的句柄。
    fn start_background_tasks(self) -> ViewerSession<SessionTasks> {
        let Self { handle, window, services, tasks, endpoint } = self;
        let tasks = tasks.start(endpoint.runtime(), &handle, &window.state);
        ViewerSession { handle, window, services, tasks, endpoint }
    }
}

impl ViewerSession<SessionTasks> {
    // 消费正在运行的会话。先阻止连接替换，再回收窗口和服务，最后返回连接管理任务的退出结果。
    pub(super) fn after_session(self) -> Result<()> {
        let Self { endpoint, handle: session, window, mut services, tasks } = self;
        let rt = endpoint.runtime();
        let sh = &session.shared;
        // 停止连接管理器后，最终端点不会再被切线替换。这里先保存结果，即使任务异常也继续清理。
        let last_endpoint = rt.block_on(tasks.stop());
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Window tasks stopped"));
        // 先区分用户主动关闭和后台触发的退出，再设置 quit 阻止继续重连。关闭帧队列并通知
        // 播放器停止后再等待线程退出，同时趁控制流仍可用请求主机释放按键。
        if let Some(c) = &services.clipboard {
            c.disconnect();
        }
        // 先读清楚退出原因，再置 quit。若次序反过来，主动关闭也会被判为后台退出。
        let voluntary = sh.lifecycle.begin_shutdown(&window.state.closed);
        sh.context.trace.record(|| tracing::info!(target: "shutdown", voluntary, "Window closed, stopping session services"));
        if let Some(gp) = sh.controls.gamepad.lock().unwrap().take() {
            drop(gp);
        }
        // 关闭队列唤醒正在等待新帧的渲染线程，再等待它退出，避免双方相互等待。
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", audio = services.player.is_some(), clipboard = services.clipboard.is_some(), "Closing frame queue"));
        session.frames.close();
        // 释放停止守卫后，阻塞等待音频的线程才能被唤醒，随后才可以等待播放任务。
        drop(services.audio_stop);
        // 尽力通知主机释放按键，发送入队不保证对端已经处理。
        let _ = sh.controls.ctrl.send(Msg::ReleaseAll);
        let joined = window.render.join().is_ok();
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", joined, "Render thread stopped"));
        if let Some(player) = services.player {
            let _ = rt.block_on(player);
            sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Audio player stopped"));
        }
        // 先停止父子窗口联动，再对仍存活的分屏发出关闭请求并限制等待时间。
        local().hub.close();
        platform_window::close_all_detached(Duration::from_millis(1500));
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Detached window close wait finished"));
        // 管理器已经停止发布连接，取出的快照与待关闭端点都属于该窗口最后的清理阶段。
        let final_conn = sh.connection.current();

        rt.block_on(async {
            // 留出短暂的发送时间；若对端已经关闭，保留先到的关闭原因。
            tokio::time::sleep(Duration::from_millis(100)).await;
            if final_conn.close_reason().is_none() {
                let (code, reason) = viewer_close(voluntary);
                sh.context.trace.record(|| tracing::debug!(target: "shutdown", code, voluntary, "Closing QUIC connection"));
                final_conn.close(code.into(), reason);
            }
            sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Releasing active endpoint"));
            if let Ok(final_ep) = &last_endpoint {
                close_endpoint(final_ep).await;
            }
        });
        // 等待控制消息发送和网络关闭之后才回收写任务，避免提前取消 ReleaseAll。
        rt.block_on(services.control_tasks.shutdown());
        sh.context.trace.record(|| tracing::debug!(target: "shutdown", "Control tasks stopped"));
        sh.context.trace.record(|| tracing::info!(target: "shutdown", "Rendering and playback stopped, connection cleanup complete"));
        // 所有本地资源收尾后再向上层返回管理任务的异常；成功路径只交回空值。
        last_endpoint.map(drop)
    }
}

// 首次握手前启动并跨服务交接保留的会话资源。只有接入窗口后才交给 ViewerSession。
pub(in crate::viewer_node) struct SessionResources<'a> {
    // 仅窗口接入前借用启动参数，后台任务只保留自己的配置。
    options: &'a ViewerOptions,
    // 整个启动流程和窗口共用同一个父进程停止信号。
    pub(in crate::viewer_node) stop: watch::Receiver<bool>,
    // 服务交接时只重建接收任务，保留发送队列和本地服务。
    handle: SessionHandle,
    services: SessionServices,
    // 握手成功后把接收端和分屏授权版本一起交给连接管理器。
    events: SessionEvents,
    bound_scope: u64,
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
            controls: ControlState::new(ctrl_tx, caps),
            metrics: SessionMetrics::new(initial_dial),
            presentation: PresentationState::default(),
            lifecycle: SessionLifecycle::default(),
            connection: ConnectionStatus::new(current),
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

    // 只有通过握手的活动连接才能进入窗口会话，失败时原地清理渲染和后台服务。
    pub(in crate::viewer_node) fn attach_window(
        self,
        endpoint: InitialEndpointGuard,
        route: Route,
        presentation: ViewerPresentation,
        mut active: ActiveConnection,
        picture: PictureInfo,
    ) -> Result<ViewerSession> {
        let Self { options, stop, handle, mut services, events, bound_scope } = self;
        let trace = &handle.shared.context.trace;
        trace.record(|| tracing::debug!(target: "window", width = picture.width, height = picture.height, platform = std::env::consts::OS, "Preparing presentation"));
        let window = match SessionWindow::attach(&handle, &picture, presentation) {
            Ok(window) => window,
            Err(error) => {
                trace.failure("window_render", &error);
                // 渲染未就绪，窗口循环不会接管清理责任。先停本轮接收，再关跨连接服务。
                endpoint.runtime().block_on(active.tasks.shutdown());
                services.stop_before_window(endpoint.runtime(), &route.ep, trace);
                return Err(error);
            }
        };
        trace.record(|| tracing::info!(target: "session", "Renderer attached, monitoring connection"));

        // 窗口就绪后才交出线路及两个事件接收端。播放器的停止权留在会话内。
        let bindings = WindowBindings {
            state: window.state.clone(),
            bound_scope,
            paired_child: options.popout_pipe && !handle.shared.context.primary,
            clipboard: services.clipboard.clone(),
            audio_reset: services.audio_stop.as_ref().map(|stop| stop.0.clone()),
        };
        let manager = ConnectionManager::new(active, route, events, handle.clone(), bindings);
        let tasks = SessionStart {
            manager, stop, encoder: picture.encoder, stats: StatsOptions::new(options), script: options.script.clone(),
        };
        Ok(ViewerSession { endpoint, handle, window, services, tasks })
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
