use super::{PictureInfo, SessionHandle};
use crate::viewer_node::video::RenderState;
#[cfg(not(windows))]
use crate::viewer_node::video::render_error;
#[cfg(not(windows))]
use crate::viewer_node::render;
use crate::viewer_node::startup::ViewerPresentation;
use crate::viewer_node::{Arc, Result, WindowState, log, status, window as platform_window};

// 窗口循环及渲染线程共同构成的展示端。网络重连不重复创建它们。
pub(in crate::viewer_node) struct SessionWindow {
    // 焦点、关闭标志等平台窗口状态。
    pub(in crate::viewer_node) state: Arc<WindowState>,
    // 等待渲染退出前必须先关闭帧队列。
    pub(in crate::viewer_node) render: std::thread::JoinHandle<()>,
    #[cfg(windows)]
    // Windows 独立 UI 线程的操作句柄，调用方通过它等待关窗。
    viewer: platform_window::ViewerWindowHandle,
}

impl SessionWindow {
    // Windows 等待窗口线程通知，其他平台在调用线程驱动事件循环，直至窗口关闭。
    pub(in crate::viewer_node) fn wait_until_closed(&self) {
        // Windows 的 UI 线程已在拨号时启动，其他平台在当前主线程运行消息循环。
        #[cfg(windows)]
        self.viewer.wait_closed();
        #[cfg(not(windows))]
        platform_window::run_loop();
    }

    // 按平台接入画面。这里仅依赖已准备的显示资源，不再判断窗口由哪个入口启动。
    // 从 session 借用队列和控制入口，按 picture 更新尺寸并消费 presentation；返回带渲染线程的窗口。
    pub(in crate::viewer_node) fn attach(
        session: &SessionHandle,
        picture: &PictureInfo,
        presentation: ViewerPresentation,
    ) -> Result<Self> {
        #[cfg(all(debug_assertions, target_os = "macos"))]
        if std::env::var_os("AIDESK_TEST_VIEWER_FAIL_RENDER").is_some() && std::env::var_os("AIDESK_TEST_VIEWER_SECOND_SCREEN").is_some() {
            anyhow::bail!("test renderer initialization failure");
        }
        let (sh, frames) = (&session.shared, &session.frames);
        let ctrl_tx = &sh.controls.ctrl;
        let (width, height, encoder) = (picture.width, picture.height, &picture.encoder);
        log!("stream {width}x{height}, host encoder {encoder}");
        // Windows 的占位窗口在拿到有效流尺寸后更新。编码器为空表示主机还未返回真实画面信息。
        #[cfg(windows)]
        let ViewerPresentation { viewer, state: wstate, renderer } = presentation;
        #[cfg(windows)]
        {
            viewer.ready()?;
            if !encoder.is_empty() {
                platform_window::set_stream((width, height));
            }
            viewer.reveal();
        }
        // macOS 和 Linux 要在主线程创建窗口，此时可以直接采用主机返回的尺寸。
        #[cfg(not(windows))]
        let wstate = WindowState::new(ctrl_tx.clone(), (width, height), !sh.context.view_only, false);
        #[cfg(not(windows))]
        let hwnd = platform_window::create(wstate.clone(), &presentation.title, platform_window::initial_client_size((width, height)))?;
        // 窗口就绪后、渲染线程开始呈现前上报，确保首帧不会早于 connected。
        sh.presentation.paused.report_connected(status);
        // 手柄只由可控制的主窗口转发，分离窗口不重复捕获。
        if sh.context.primary && !sh.context.view_only {
            #[cfg(windows)]
            let gamepad = crate::gamepad::GamepadViewer::start_with_window(
                ctrl_tx.clone(),
                wstate.focused.clone(),
                sh.controls.gamepad_ready.clone(),
                viewer.clone(),
            );
            #[cfg(not(windows))]
            let gamepad = crate::gamepad::GamepadViewer::start(ctrl_tx.clone(), wstate.focused.clone(), sh.controls.gamepad_ready.clone());
            *sh.controls.gamepad.lock().unwrap() = Some(gamepad);
        }
        #[cfg(windows)]
        {
            let frames_wake = frames.clone();
            platform_window::set_resize_wake(Arc::new(move || frames_wake.wake()));
        }
        // 没有新视频帧时，光标更新也需要唤醒渲染线程。
        {
            let frames_wake = frames.clone();
            platform_window::set_cursor_wake(Arc::new(move || frames_wake.wake()));
        }

        // Windows 让已经完成探测的线程接管帧队列，避免再次选择 GPU 或跨线程传递 D3D 上下文。
        // 渲染线程只持有画面、控制反馈和计时所需的状态，不持有会话和连接管理句柄。
        let render_state = RenderState {
            controls: sh.controls.clone(), metrics: sh.metrics.clone(), connection: sh.connection.clone(),
            presentation: sh.presentation.clone(), lifecycle: sh.lifecycle.clone(), trace: sh.context.trace.clone(),
        };
        #[cfg(windows)]
        let render = renderer.attach(render_state, frames.clone())?;
        #[cfg(not(windows))]
        let render = {
            let (sh, frames) = (render_state, frames.clone());
            std::thread::Builder::new().name("render".into()).spawn(crate::session_log::worker(move || {
                if let Err(e) = render::render_loop(&sh, frames, hwnd) {
                    render_error(&sh, e);
                }
            }))?
        };
        Ok(Self {
            state: wstate,
            render,
            #[cfg(windows)]
            viewer,
        })
    }
}
