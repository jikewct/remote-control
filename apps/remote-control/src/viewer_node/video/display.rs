use crate::viewer_node::{
    Arc, AtomicBool, AtomicU64, AtomicU8, Duration, Instant, Mutex, Ordering, PathBuf, Result, SocketAddr,
    ViewerCommand, anyhow, bail, log, tr, window,
};

/// 主窗口为独立分屏进程保留的启动参数。每个子进程自行建立连接，不传递现有 QUIC 句柄。
pub(in crate::viewer_node) struct DetachSpec {
    // 由 Runtime 提供的子进程命令构造函数。
    pub(in crate::viewer_node) viewer_command: ViewerCommand,
    // 需要子窗口继承的诊断级别。
    pub(in crate::viewer_node) viewer_log: Option<tracing::level_filters::LevelFilter>,
    // 远端设备的端点字符串。
    pub(in crate::viewer_node) device: String,
    // 仅供日志区分设备的可选设备码。
    pub(in crate::viewer_node) device_code: Option<String>,
    // 子窗口读取的本机身份文件路径。
    pub(in crate::viewer_node) key: PathBuf,
    // 继承的显式直连地址。
    pub(in crate::viewer_node) addr: Vec<SocketAddr>,
    // 分屏不得放宽父窗口的公共中转限制。
    pub(in crate::viewer_node) no_public: bool,
    // 创建分屏时还会核对窗口当前的输入许可。
    pub(in crate::viewer_node) read_only: bool,
}

#[derive(Default)]
// 以窗口实例为单位保存分屏、授权和快捷操作状态，生命周期长于单条网络连接。
pub(crate) struct ViewLocal {
    // 主窗口注册一次的分屏启动模板。
    pub(in crate::viewer_node) spec: std::sync::OnceLock<Arc<DetachSpec>>,
    // 当前正在启动的显示器标识，用于拦截连续点击。
    pub(in crate::viewer_node) opening: Mutex<Vec<String>>,
    // 远端能力及当前状态是否允许打开分屏。
    pub(in crate::viewer_node) popouts: AtomicBool,
    // 私有显示切换相关的共享标记。
    pub(crate) private_switch: AtomicBool,
    // 当前活动控制写流确认支持的锁定键掩码。
    pub(crate) lock_keys_supported: AtomicU8,
    // 子窗口下一次私有握手使用的授权。
    pub(in crate::viewer_node) child_grant: Mutex<Option<String>>,
    // 私有分屏启动请求的版本，失效后不能继续建窗。
    pub(in crate::viewer_node) private_epoch: AtomicU64,
    // 偶数允许呈现，奇数表示暂停，变化后旧画面必须作废。
    pub(in crate::viewer_node) picture_epoch: AtomicU64,
    // 让授权变更与最终像素使用串行，避免检查后又被撤销。
    pub(in crate::viewer_node) present: Mutex<()>,
    // 主窗口向已注册子进程发布显示范围和授权。
    pub(in crate::viewer_node) hub: crate::popout_link::ParentHub,
    // 当前设备对应的终端启动回调。
    pub(crate) terminal: std::sync::OnceLock<Box<dyn Fn() -> Result<()> + Send + Sync>>,
}

// 返回当前窗口的本地状态。Windows 按绑定实例区分，其他平台在查看器进程内共享。
pub(crate) fn local() -> Arc<ViewLocal> {
    #[cfg(windows)]
    { window::current_instance().local.clone() }
    #[cfg(not(windows))]
    {
        // macOS 查看器以独立进程运行，进程内只有一份窗口本地状态。
        static LOCAL: std::sync::LazyLock<Arc<ViewLocal>> = std::sync::LazyLock::new(Default::default);
        LOCAL.clone()
    }
}

/// 同一显示器只允许一份分屏，区分新建、正在启动和可直接前置的已有进程。
#[derive(Debug, PartialEq, Eq)]
enum PopoutAction { Start, Pending, Existing(u32) }

// 调用方持有 slots 的锁，在同一临界区内查重并占位。仅当目标没有待启动记录时才调用 tracked 查询已有进程。
fn reserve_popout(slots: &mut Vec<String>, display: &str, tracked: impl FnOnce() -> Option<u32>) -> PopoutAction {
    if slots.iter().any(|d| d == display) { return PopoutAction::Pending; }
    if let Some(pid) = tracked() { return PopoutAction::Existing(pid); }
    slots.push(display.to_owned());
    PopoutAction::Start
}

/// 根据稳定标识 display 和显示名 label 打开或激活分屏；private_intent 记录本次点击的隐私意图。
pub fn detach_display(display: String, label: String, private_intent: bool) {
    if !can_detach_display() || display.is_empty() { return; }
    let epoch = local().private_epoch.load(Ordering::Acquire);
    let (selected, monitors) = window::monitors_list();
    let Some(idx) = monitors.iter().position(|m| m.id == display) else { return };
    if window::pending_privacy() == Some(false) { return; }
    let private = private_intent || window::privacy_physical() || window::pending_privacy() == Some(true);
    if private && !private_target(&monitors[idx], idx == selected) { return; }
    let action = reserve_popout(&mut local().opening.lock().unwrap_or_else(|e| e.into_inner()), &display,
        || window::tracked_child(&display));
    match action {
        PopoutAction::Pending => return,
        PopoutAction::Existing(pid) => { window::focus_tracked_child(pid, &display); return; }
        PopoutAction::Start => {}
    }
    let hold = Opening(display.clone());
    if std::thread::Builder::new()
        .name("pop-out".into())
        .spawn(crate::session_log::worker(move || {
            let hold = hold;
            let result = if private {
                window::preparing_display(&label, |cancelled| open_private_display(&hold.0, &label, epoch, cancelled))
            } else {
                detach_in(&hold.0, &label, None, &|| false).map(|_| ())
            };
            if let Err(e) = result {
                log!("open a display window: {e:#}");
                window::mark_failed(&hold.0);
                drop(hold);
                if private { window::show_popout_error(&label, e.to_string()); }
            }
        }))
        .is_err()
    {
        window::mark_failed(&display);
    }
}


// 由主窗口发布当前可分离的屏幕范围，confirmed 标记本轮是否已确认，分屏不向下重复发布。
pub(in crate::viewer_node) fn publish_popout_scope(confirmed: bool) {
    use crate::popout_link::{Mode, Scope};
    if window::detached() { return; }
    let (selected, monitors) = window::monitors_list();
    let targets = if window::privacy_physical() {
        monitors.into_iter().enumerate()
            .filter(|(idx, m)| private_target(m, *idx == selected))
            .map(|(_, m)| m.id)
            .collect()
    } else {
        monitors.into_iter().map(|m| m.id).collect()
    };
    local().hub.publish(Scope { mode: Mode::Ordinary, targets }, confirmed);
}

// 推进隐私版本，使所有尚未完成的旧启动操作在下一次检查时失效。
pub(in crate::viewer_node) fn clear_private_popout() {
    local().private_epoch.fetch_add(1, Ordering::Release);
}

// 只有具有稳定标识、非当前画面的虚拟屏幕可作为此处的私有分屏目标。
pub(crate) fn private_target(target: &crate::proto::MonitorDesc, current: bool) -> bool {
    target.is_virtual && !target.id.is_empty() && !current
}

// 按 epoch 启动指定屏幕，轮询 cancelled 和子窗可见状态；用户取消按正常结束处理，过期或超时返回错误。
fn open_private_display(display: &str, label: &str, epoch: u64, cancelled: &dyn Fn() -> bool) -> Result<()> {
    let expired = || local().private_epoch.load(Ordering::Acquire) != epoch;
    if cancelled() { return Ok(()); }
    if expired() { bail!("{}", tr("隐私会话已结束，请重新打开", "Privacy session changed; open the display again")); }
    let pid = match detach_in(display, label, None, &|| cancelled() || expired()) {
        Err(_) if cancelled() => return Ok(()),
        other => other?,
    };
    let deadline = Instant::now() + window::START_GRACE;
    loop {
        if cancelled() || expired() || Instant::now() >= deadline {
            window::cancel_starting_child(pid);
            if cancelled() { return Ok(()); }
            bail!("{}", tr("隐私副窗未能打开，主窗口不变", "The private window could not open; the main window is unchanged"));
        }
        match window::starting_child_shown(pid) {
            Some(true) => return Ok(()),
            Some(false) => std::thread::sleep(Duration::from_millis(150)),
            None => bail!("{}", private_start_failure(display, pid)),
        }
    }
}

/// 仅接受与本次 display 和 pid 匹配的固定失败标记，返回受控提示，不向界面透传子进程日志。
fn private_start_failure(display: &str, pid: u32) -> &'static str {
    use std::io::Read;
    if let Some(spec) = local().spec.get() {
        let path = spec.key.with_file_name(format!("popout-{}.log", file_safe(display)));
        if let Ok(f) = std::fs::File::open(path) {
            let mut buf = Vec::new();
            let _ = f.take(64 * 1024).read_to_end(&mut buf);
            let marker = format!("@popout-capture-failed {pid}");
            if String::from_utf8_lossy(&buf).lines().any(|line| line == marker) {
                return capture_unavailable_text();
            }
        }
    }
    tr("副窗在显示画面前已退出，主窗口不变", "The secondary window exited before showing a picture; the main window is unchanged")
}

#[cfg(test)]
#[test]
// 验证同屏重复点击复用仍存活的子进程，即使原分屏正处于暂停状态。
fn repeat_popout_click_reuses_a_live_child_even_when_paused() {
    let mut opening = Vec::new();
    assert_eq!(reserve_popout(&mut opening, "v2", || None), PopoutAction::Start);
    assert_eq!(reserve_popout(&mut opening, "v2", || panic!("already opening")), PopoutAction::Pending);
    opening.clear(); // 窗口已经登记；隐私切换时即使正在等画面，也仍可复用。
    assert_eq!(reserve_popout(&mut opening, "v2", || Some(23)), PopoutAction::Existing(23));
    assert!(opening.is_empty());
    assert_eq!(reserve_popout(&mut opening, "v4", || None), PopoutAction::Start);
    assert_eq!(reserve_popout(&mut opening, "v2", || None), PopoutAction::Start); // 旧进程已经退出，允许重新启动。
}

#[cfg(test)]
#[test]
// 验证授权失效或启动已取消时不会误建新的私有窗口。
fn private_popout_cancelled_or_closed_epoch_never_starts_a_child() {
    let epoch = local().private_epoch.load(Ordering::Acquire);
    assert!(open_private_display("B", "Display 2", epoch, &|| true).is_ok());
    assert!(open_private_display("B", "Display 2", epoch.wrapping_sub(1), &|| false).is_err());
}

// 分屏启动占位的作用域守卫，携带待移除的显示器标识。
struct Opening(String);
impl Drop for Opening {
    // 成功、失败或提前返回都释放占位并通知工具栏刷新。
    fn drop(&mut self) {
        local().opening.lock().unwrap_or_else(|e| e.into_inner()).retain(|id| id != &self.0);
        crate::toolbar::refresh();
    }
}

// 复制待启动列表，调用方读取期间无需持有分屏管理锁。
pub fn pending_popouts() -> Vec<String> {
    local().opening.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

// 同时检查本地启动模板和动态分屏能力，缺少任意一项都不能启动。
pub fn can_detach_display() -> bool {
    local().spec.get().is_some() && local().popouts.load(Ordering::Acquire)
}

/// 将显示器标识清洗成至多 64 个安全文件名字符，避免把设备路径当成本地目录。
fn file_safe(id: &str) -> String {
    id.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(64).collect()
}

// 用继承的参数和 label 创建指定 display 的子进程，private_grant 经管道交付；成功跟踪后返回 PID。
fn detach_in(display: &str, label: &str, private_grant: Option<&str>, cancelled: &dyn Fn() -> bool) -> Result<u32> {
    use std::io::Write;
    let Some(spec) = local().spec.get().cloned() else { bail!("no session to open a window from") };
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    #[cfg(windows)]
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // 只传主机基础名称，分屏会在 window::name() 中
    // 动态附加当前显示器标签，避免切屏后仍显示旧名称。
    let title = if window::name().is_empty() {
        label.to_string()
    } else {
        window::name()
    };
    let mut args: Vec<String> = vec![
        "view".into(),
        spec.device.clone(),
        format!("--display={display}"),
        format!("--name={title}"),
    ];
    args.extend(["--parent".into(), window::this_window().to_string(), "--popout-pipe".into()]);
    if private_grant.is_some() { args.push("--private-display".into()); }
    if spec.read_only || !window::input() {
        args.push("--view-only".into());
    }

    // 子窗口使用同一身份向 Host 获取最新线路，只继承用户显式限制。
    for addr in &spec.addr {
        args.extend(["--addr".into(), addr.to_string()]);
    }
    if spec.no_public { args.push("--no-public".into()); }
    if let Some(level) = spec.viewer_log {
        args.push(format!("--viewer-log={level}"));
    }
    if let Some(code) = &spec.device_code {
        args.push(format!("--device-code={code}"));
    }
    let name = format!("popout-{}.log", file_safe(display));
    let mut out = std::fs::File::create(spec.key.with_file_name(name))?;
    let mut cmd = (spec.viewer_command)(&args)?;
    cmd.arg("--key").arg(&spec.key)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::from(out.try_clone()?))
        .stderr(std::process::Stdio::from(out.try_clone()?));
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let spawned = cmd.spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let _ = writeln!(out, "spawn failed: {e:#}");
            return Err(e.into());
        }
    };
    if private_grant.is_some() {
        let write_res = (|| -> Result<()> {
            let input = child.stdin.as_mut().ok_or_else(|| anyhow!("missing session pipe"))?;
            if let Some(grant) = private_grant { writeln!(input, "{grant}")?; }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
        unsafe {
            let _ = AllowSetForegroundWindow(child.id());
        }
    }
    let pid = child.id();
    let pipe = match local().hub.writer(child.stdin.take().ok_or_else(|| anyhow!("missing window state pipe"))?) {
        Ok(pipe) => pipe,
        Err(e) => { let _ = child.kill(); let _ = child.wait(); return Err(e); }
    };
    window::track_detached(display.to_string(), child, pipe);
    Ok(pid)
}

// 在呈现锁内切换等待状态，仅在状态改变时推进画面版本；macOS 还需清除已提交的旧画面。
pub(crate) fn popout_picture_wait(waiting: bool) {
    let changed = {
        let state = local();
        let _guard = state.present.lock().unwrap();
        let old = state.picture_epoch.load(Ordering::Relaxed);
        if (old & 1 != 0) != waiting {
            state.picture_epoch.store(old.wrapping_add(1), Ordering::Release);
            true
        } else {
            false
        }
    };
    #[cfg(target_os = "macos")]
    if changed {
        crate::macviewer::clear_current_picture();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = changed;
}

// 只让实际读取分屏像素的最后一步和权限变化互斥。
// 仅在解码前检查还不够，呈现可能等待，窗口缩放也会复用缓存图像。
#[cfg(any(windows, target_os = "macos", test))]
// 仅当分屏未被暂停且 epoch 仍匹配时执行最终消费 f，返回其结果；旧授权对应的画面返回 None。
pub(in crate::viewer_node) fn with_current_picture<T>(detached: bool, epoch: u64, f: impl FnOnce() -> T) -> Option<T> {
    let state = local();
    let _guard = detached.then(|| state.present.lock().unwrap());
    (!detached || (epoch & 1 == 0 && local().picture_epoch.load(Ordering::Acquire) == epoch)).then(f)
}

#[cfg(target_os = "macos")]
// macOS 在锁内把当前版本交给呈现回调；主窗口不参与分屏授权，使用固定值零。
pub(crate) fn with_present_epoch(f: impl FnOnce(u64)) {
    if !crate::window::detached() {
        f(0);
        return;
    }
    let state = local();
    let _guard = state.present.lock().unwrap();
    f(state.picture_epoch.load(Ordering::Acquire));
}

// 返回当前语言下无法开始采集的提示，供私有分屏失败路径使用。
pub(in crate::viewer_node) fn capture_unavailable_text() -> &'static str {
    tr(
        "已找到指定的虚拟屏，但被控端未能开始抓取这块屏的画面",
        "The requested virtual display was found, but the host could not start capturing it",
    )
}

// 返回采集已开始但随后中断的提示，与首次不可用分开处理。
pub(in crate::viewer_node) fn capture_interrupted_text() -> &'static str {
    tr("被控端对这块虚拟屏的画面采集已中断", "The host stopped capturing the requested virtual display")
}
