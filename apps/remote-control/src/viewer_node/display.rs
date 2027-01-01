use super::*;
/// What a window popped out of this one needs to start a session of its own.
pub(super) struct DetachSpec {
    pub(super) viewer_command: ViewerCommand,
    pub(super) viewer_log: Option<tracing::level_filters::LevelFilter>,
    pub(super) device: String,
    pub(super) device_code: Option<String>,
    pub(super) key: PathBuf,
    pub(super) addr: Vec<SocketAddr>,
    pub(super) no_public: bool,
    pub(super) read_only: bool,
}

#[derive(Default)]
pub(crate) struct ViewLocal {
    pub(super) spec: std::sync::OnceLock<Arc<DetachSpec>>,
    pub(super) opening: Mutex<Vec<String>>,
    pub(super) popouts: AtomicBool,
    pub(crate) private_switch: AtomicBool,
    pub(crate) lock_keys_supported: AtomicU8,
    pub(super) child_grant: Mutex<Option<String>>,
    pub(super) private_epoch: AtomicU64,
    pub(super) picture_epoch: AtomicU64,
    pub(super) present: Mutex<()>,
    pub(super) hub: crate::popout_link::ParentHub,
    pub(crate) terminal: std::sync::OnceLock<Box<dyn Fn() -> Result<()> + Send + Sync>>,
}

pub(crate) fn local() -> Arc<ViewLocal> {
    #[cfg(windows)]
    { window::current_instance().local.clone() }
    #[cfg(not(windows))]
    {
        // The macOS viewer remains a standalone process.
        static LOCAL: std::sync::LazyLock<Arc<ViewLocal>> = std::sync::LazyLock::new(Default::default);
        LOCAL.clone()
    }
}

/// One child per display in this parent session, including paused children.
#[derive(Debug, PartialEq, Eq)]
enum PopoutAction { Start, Pending, Existing(u32) }

fn reserve_popout(slots: &mut Vec<String>, display: &str, tracked: impl FnOnce() -> Option<u32>) -> PopoutAction {
    if slots.iter().any(|d| d == display) { return PopoutAction::Pending; }
    if let Some(pid) = tracked() { return PopoutAction::Existing(pid); }
    slots.push(display.to_owned());
    PopoutAction::Start
}

/// Open or bring forward this exact display's window; never switch the main picture.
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


pub(super) fn publish_popout_scope(confirmed: bool) {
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

pub(super) fn clear_private_popout() {
    local().private_epoch.fetch_add(1, Ordering::Release);
}

pub(crate) fn private_target(target: &crate::proto::MonitorDesc, current: bool) -> bool {
    target.is_virtual && !target.id.is_empty() && !current
}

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

/// Only accept a fixed failure marker from this launch; never show arbitrary log text.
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
fn repeat_popout_click_reuses_a_live_child_even_when_paused() {
    let mut opening = Vec::new();
    assert_eq!(reserve_popout(&mut opening, "v2", || None), PopoutAction::Start);
    assert_eq!(reserve_popout(&mut opening, "v2", || panic!("already opening")), PopoutAction::Pending);
    opening.clear(); // Now tracked, whether it has a picture or is waiting after a privacy switch.
    assert_eq!(reserve_popout(&mut opening, "v2", || Some(23)), PopoutAction::Existing(23));
    assert!(opening.is_empty());
    assert_eq!(reserve_popout(&mut opening, "v4", || None), PopoutAction::Start);
    assert_eq!(reserve_popout(&mut opening, "v2", || None), PopoutAction::Start); // old process actually exited
}

#[cfg(test)]
#[test]
fn private_popout_cancelled_or_closed_epoch_never_starts_a_child() {
    let epoch = local().private_epoch.load(Ordering::Acquire);
    assert!(open_private_display("B", "Display 2", epoch, &|| true).is_ok());
    assert!(open_private_display("B", "Display 2", epoch.wrapping_sub(1), &|| false).is_err());
}

struct Opening(String);
impl Drop for Opening {
    fn drop(&mut self) {
        local().opening.lock().unwrap_or_else(|e| e.into_inner()).retain(|id| id != &self.0);
        crate::toolbar::refresh();
    }
}

pub fn pending_popouts() -> Vec<String> {
    local().opening.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn can_detach_display() -> bool {
    local().spec.get().is_some() && local().popouts.load(Ordering::Acquire)
}

/// A display id as part of a file name: the host's device names carry `\`.
fn file_safe(id: &str) -> String {
    id.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(64).collect()
}

fn detach_in(display: &str, label: &str, private_grant: Option<&str>, cancelled: &dyn Fn() -> bool) -> Result<u32> {
    use std::io::Write;
    let Some(spec) = local().spec.get().cloned() else { bail!("no session to open a window from") };
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    #[cfg(windows)]
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Pass the base host name; the detached window dynamically appends its
    // currently selected display label in `window::name()`.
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

// Serialize only the final detached-window pixel consumer against permission changes.
// Checking before decode is not enough: Present can wait and a resize reuses the last image.
#[cfg(any(windows, target_os = "macos", test))]
pub(super) fn with_current_picture<T>(detached: bool, epoch: u64, f: impl FnOnce() -> T) -> Option<T> {
    let state = local();
    let _guard = detached.then(|| state.present.lock().unwrap());
    (!detached || (epoch & 1 == 0 && local().picture_epoch.load(Ordering::Acquire) == epoch)).then(f)
}

#[cfg(target_os = "macos")]
pub(crate) fn with_present_epoch(f: impl FnOnce(u64)) {
    if !crate::window::detached() {
        f(0);
        return;
    }
    let state = local();
    let _guard = state.present.lock().unwrap();
    f(state.picture_epoch.load(Ordering::Acquire));
}
