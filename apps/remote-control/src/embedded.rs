//! Scoped CLI adapters for applications with their own identity and local IPC.

use anyhow::{Result, bail};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    sync::Arc,
};

pub use crate::term::{CpCliOpts, ExecCliOpts, GuiReq, ShellKind};
pub use iroh::EndpointId;

pub type NodeRequest = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;

#[cfg(feature = "desktop")]
pub use crate::audio::agent::serve as audio_agent;
#[cfg(all(feature = "desktop", target_os = "macos"))]
pub use crate::privacy::run_cover as privacy_cover;
#[cfg(feature = "desktop")]
pub use crate::view::EmbeddedView;

#[cfg(feature = "desktop")]
struct ViewerContext {
    key: PathBuf,
    request: NodeRequest,
}

#[cfg(feature = "desktop")]
static VIEWER: std::sync::OnceLock<ViewerContext> = std::sync::OnceLock::new();

#[cfg(feature = "desktop")]
pub(crate) fn set_viewer(key: PathBuf, request: NodeRequest) -> Result<()> {
    VIEWER
        .set(ViewerContext { key, request })
        .map_err(|_| anyhow::anyhow!("an embedded viewer is already running"))
}

#[cfg(feature = "desktop")]
pub(crate) fn viewer_key() -> Option<&'static Path> {
    VIEWER.get().map(|context| context.key.as_path()).or_else(lobby_key)
}

#[cfg(feature = "desktop")]
pub(crate) fn viewer_reply(request: &str) -> Option<Result<String>> {
    match VIEWER.get() {
        Some(context) => Some((context.request)(request)),
        None => lobby_reply(request),
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn open_terminal(id: EndpointId) -> Result<()> {
    use std::process::{Command, Stdio};
    let key = viewer_key().ok_or_else(|| anyhow::anyhow!("missing embedded identity"))?;
    let exe = std::env::current_exe()?;
    let args = [
        std::ffi::OsString::from("__rc-shell"),
        "--key".into(),
        key.as_os_str().to_owned(),
        id.to_string().into(),
    ];
    #[cfg(target_os = "macos")]
    {
        let quote =
            |s: &std::ffi::OsStr| format!("'{}'", s.to_string_lossy().replace('\'', "'\\''"));
        let command = std::iter::once(exe.as_os_str())
            .chain(args.iter().map(|arg| arg.as_os_str()))
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        let script = format!(
            "tell application \"Terminal\"\nactivate\ndo script \"exec {}\"\nend tell",
            command.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let mut child = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        std::thread::spawn(move || {
            if let Err(error) = child.wait() {
                crate::log!("terminal launcher: {error}");
            }
        });
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if Command::new("wt.exe")
            .args([
                "-w",
                "new",
                "new-tab",
                "--title",
                "AIDesk terminal",
                "cmd.exe",
                "/d",
                "/c",
                "start",
                "AIDesk",
                "/wait",
                "/b",
            ])
            .arg(&exe)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        Command::new("cmd.exe")
            .args(["/d", "/c", "start", "AIDesk", "/wait", "/b"])
            .arg(&exe)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x10)
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        for (terminal, flag) in [
            ("x-terminal-emulator", "-e"),
            ("gnome-terminal", "--"),
            ("konsole", "-e"),
            ("xfce4-terminal", "-x"),
            ("kitty", "--"),
            ("alacritty", "-e"),
            ("xterm", "-e"),
        ] {
            if let Ok(mut child) = Command::new(terminal)
                .arg(flag)
                .arg(&exe)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                std::thread::spawn(move || {
                    if let Err(error) = child.wait() {
                        crate::log!("terminal launcher: {error}");
                    }
                });
                return Ok(());
            }
        }
        bail!("No supported terminal emulator found")
    }
}

struct Context {
    key: PathBuf,
    request: NodeRequest,
}

// The synchronous CLI polls its root future on the calling thread.
thread_local! {
    static COMMAND: RefCell<Option<Context>> = const { RefCell::new(None) };
}

fn scoped<T>(key: &Path, request: NodeRequest, action: impl FnOnce() -> T) -> T {
    struct Restore(Option<Context>);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMMAND.with_borrow_mut(|context| *context = self.0.take());
        }
    }
    let _restore = Restore(COMMAND.replace(Some(Context {
        key: key.to_owned(),
        request,
    })));
    action()
}

pub(crate) fn active() -> bool {
    COMMAND.with_borrow(|context| context.is_some())
}

pub(crate) fn init_language() {
    let key = COMMAND
        .with_borrow(|context| context.as_ref().map(|c| c.key.clone()))
        .unwrap_or_else(crate::net::default_key_path);
    crate::i18n::init_from_key(&key);
}

pub(crate) fn ask(request: &str) -> Option<Result<String>> {
    let call = COMMAND.with_borrow(|context| context.as_ref().map(|c| c.request.clone()))?;
    Some(
        call(request).and_then(|reply| match reply.split_once('\t') {
            Some(("ok", rest)) => Ok(rest.to_owned()),
            Some((_, error)) => bail!("{error}"),
            None => bail!("unexpected local node reply"),
        }),
    )
}

/// Runs outside a Tokio runtime; the existing CLI owns its runtime and stdio.
pub fn exec(
    key: &Path,
    request: NodeRequest,
    device: &str,
    command: &str,
    options: ExecCliOpts,
) -> Result<i32> {
    scoped(key, request, || {
        crate::term::exec_with_opts(device, command, options)
    })
}

/// Uses the caller's terminal and returns errors without waiting for Enter.
pub fn shell(key: &Path, request: NodeRequest, device: &str) -> Result<i32> {
    scoped(key, request, || crate::term::shell(device))
}

pub fn copy(
    key: &Path,
    request: NodeRequest,
    from: &str,
    to: &str,
    options: CpCliOpts,
) -> Result<()> {
    scoped(key, request, || {
        crate::term::cp_with_opts(from, to, options)
    })
}

pub fn windows(
    key: &Path,
    request: NodeRequest,
    device: &str,
    filter: Option<&str>,
    wait: f64,
    json: bool,
) -> Result<()> {
    scoped(key, request, || {
        crate::term::windows(device, filter, wait, json)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn shot(
    key: &Path,
    request: NodeRequest,
    device: &str,
    out: Option<PathBuf>,
    hwnd: u64,
    monitor: Option<u8>,
    region: Option<&str>,
    max_width: u32,
    vdisplay: bool,
    format: Option<&str>,
    quality: u8,
    json: bool,
) -> Result<()> {
    scoped(key, request, || {
        crate::term::shot(
            device, out, hwnd, monitor, region, max_width, vdisplay, format, quality, json,
        )
    })
}

pub fn ui(
    key: &Path,
    request: NodeRequest,
    device: &str,
    action: GuiReq,
    json: bool,
) -> Result<()> {
    scoped(key, request, || crate::term::ui(device, action, json))
}

#[cfg(feature = "desktop")]
pub fn host_process<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
    crate::setup_process();
    #[cfg(target_os = "macos")]
    {
        crate::macsys::ask_host_permissions();
        crate::macsys::with_main_run_loop(run)
    }
    #[cfg(not(target_os = "macos"))]
    {
        run()
    }
}

/// An application's lobby owns the main thread; its node belongs to the application.
/// `connect` runs only after acquiring the lobby's single-instance lock.
#[cfg(feature = "desktop")]
pub struct LobbyOptions {
    pub key: PathBuf,
    pub connect: Arc<dyn Fn() -> Result<NodeRequest> + Send + Sync>,
    /// Must be idempotent. Stop only nodes created by this lobby, never an attached host.
    pub shutdown: Arc<dyn Fn() + Send + Sync>,
    /// Nonblocking account-directory snapshot; HTTP and session access stay in the application.
    pub directory: Option<Arc<dyn Fn() -> LobbyDirectory + Send + Sync>>,
    pub refresh_directory: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(feature = "desktop")]
struct LobbyContext {
    options: LobbyOptions,
    request: std::sync::OnceLock<NodeRequest>,
}

#[cfg(feature = "desktop")]
static LOBBY: std::sync::OnceLock<LobbyContext> = std::sync::OnceLock::new();

#[cfg(feature = "desktop")]
pub fn lobby(options: LobbyOptions) -> Result<()> {
    let key = options.key.clone();
    LOBBY.set(LobbyContext { options, request: Default::default() })
        .map_err(|_| anyhow::anyhow!("an embedded lobby is already running"))?;
    crate::setup_process();
    let result = crate::lobby::run(crate::lobby::LobbyArgs::embedded(key));
    stop_lobby();
    result
}

#[cfg(feature = "desktop")]
pub(crate) fn lobby_key() -> Option<&'static Path> {
    Some(LOBBY.get()?.options.key.as_path())
}

#[cfg(feature = "desktop")]
pub(crate) fn connect_lobby() -> Result<()> {
    if let Some(context) = LOBBY.get() {
        let request = (context.options.connect)()?;
        check_node(&request)?;
        context.request.set(request).map_err(|_| anyhow::anyhow!("lobby already connected"))?;
    }
    Ok(())
}

#[cfg(feature = "desktop")]
pub(crate) fn lobby_reply(line: &str) -> Option<Result<String>> {
    let context = LOBBY.get()?;
    Some(context.request.get().ok_or_else(|| anyhow::anyhow!("lobby node is not connected"))
        .and_then(|request| request(line)))
}

#[cfg(feature = "desktop")]
pub(crate) fn stop_lobby() {
    if let Some(context) = LOBBY.get() { (context.options.shutdown)(); }
}

#[cfg(feature = "desktop")]
pub fn check_node(request: &NodeRequest) -> Result<()> {
    crate::node::Node::check_local_ipc_version(|line| request(line))
}

/// Preserve the node's bounded long-poll and connection-code operation budgets.
pub fn request_timeout(request: &str, default: std::time::Duration) -> std::time::Duration {
    crate::node::request_timeout(request, default)
}

/// Account membership is display metadata, never a remote-control grant.
#[cfg(feature = "desktop")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LobbyDevice {
    pub endpoint_id: String,
    pub device_code: String,
    pub name: String,
    pub platform: String,
    pub online: bool,
}

#[cfg(feature = "desktop")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LobbyDirectory {
    pub devices: Vec<LobbyDevice>,
    pub message: String,
    pub refreshing: bool,
}

#[cfg(feature = "desktop")]
pub(crate) fn lobby_directory() -> Option<LobbyDirectory> {
    Some((LOBBY.get()?.options.directory.as_ref()?)())
}

#[cfg(feature = "desktop")]
pub(crate) fn refresh_lobby_directory() {
    if let Some(refresh) = LOBBY.get().and_then(|c| c.options.refresh_directory.as_ref()) { refresh(); }
}
