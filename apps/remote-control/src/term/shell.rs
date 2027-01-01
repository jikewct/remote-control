#[cfg(windows)]
use std::ffi::c_void;
use std::io::Write;

#[cfg(windows)]
use anyhow::anyhow;
use anyhow::{Result, bail};
use tokio::sync::mpsc::Sender;

use super::{
    client::{Session, bye, connect, find, runtime},
    protocol::{EXIT, Fields, INPUT, OUTPUT, Open, RESIZE, What, read_frame, resize, write_frame},
};
use crate::{
    i18n::{is_en, tr},
};

/// This console in raw VT mode while the shell runs; the old modes come back when dropped.
#[cfg(windows)]
struct RawConsole {
    input: windows::Win32::Foundation::HANDLE,
    output: windows::Win32::Foundation::HANDLE,
    modes: (u32, u32),
    cp: (u32, u32),
}

#[cfg(windows)]
impl RawConsole {
    fn new() -> Result<RawConsole> {
        use windows::Win32::System::Console::*;
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE)?;
            let output = GetStdHandle(STD_OUTPUT_HANDLE)?;
            let (mut mi, mut mo) = (CONSOLE_MODE(0), CONSOLE_MODE(0));
            GetConsoleMode(input, &mut mi).map_err(|_| {
                anyhow!(
                    "{}",
                    tr(
                        "shell 要在终端窗口里用；给程序调用请用 exec",
                        "shell must be run inside a terminal window; use exec for programmatic invocation",
                    )
                )
            })?;
            GetConsoleMode(output, &mut mo)?;
            let me = RawConsole { input, output, modes: (mi.0, mo.0), cp: (GetConsoleCP(), GetConsoleOutputCP()) };
            SetConsoleMode(input, ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT)?;
            SetConsoleMode(output, mo | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN)?;
            let _ = SetConsoleCP(65001);
            let _ = SetConsoleOutputCP(65001);
            Ok(me)
        }
    }

    /// Columns and rows of the visible window.
    fn size(&self) -> (u16, u16) {
        use windows::Win32::System::Console::*;
        let mut i = CONSOLE_SCREEN_BUFFER_INFO::default();
        if unsafe { GetConsoleScreenBufferInfo(self.output, &mut i) }.is_err() {
            return (120, 30);
        }
        ((i.srWindow.Right - i.srWindow.Left + 1).max(1) as u16, (i.srWindow.Bottom - i.srWindow.Top + 1).max(1) as u16)
    }
}

#[cfg(windows)]
impl Drop for RawConsole {
    fn drop(&mut self) {
        use windows::Win32::System::Console::*;
        unsafe {
            let _ = SetConsoleMode(self.input, CONSOLE_MODE(self.modes.0));
            let _ = SetConsoleMode(self.output, CONSOLE_MODE(self.modes.1));
            let _ = SetConsoleCP(self.cp.0);
            let _ = SetConsoleOutputCP(self.cp.1);
        }
    }
}

// Stop reading before restoring console modes, even on transport errors.
struct KeyReader {
    keys: tokio::sync::mpsc::Receiver<Vec<u8>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for KeyReader {
    fn drop(&mut self) {
        self.keys.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Keys typed here, as UTF-8, on a thread of their own.
#[cfg(windows)]
fn read_keys(input: windows::Win32::Foundation::HANDLE, tx: Sender<Vec<u8>>) -> std::thread::JoinHandle<()> {
    let raw = input.0 as isize;
    std::thread::spawn(move || {
        use windows::Win32::{
            Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::{Console::{INPUT_RECORD, KEY_EVENT, ReadConsoleInputW}, Threading::WaitForSingleObject},
        };
        let input = HANDLE(raw as *mut c_void);
        let mut buf = [INPUT_RECORD::default(); 128];
        let mut carry: Option<u16> = None;
        // Cancelling a pending ReadConsoleW can consume the next console read.
        // Wait for records instead, so disconnect never leaves a pending read.
        while !tx.is_closed() {
            match unsafe { WaitForSingleObject(input, 50) } {
                WAIT_TIMEOUT => continue,
                WAIT_OBJECT_0 if !tx.is_closed() => {}
                _ => return,
            }
            let mut n = 0;
            if unsafe { ReadConsoleInputW(input, &mut buf, &mut n) }.is_err() { return; }
            let mut units: Vec<u16> = carry.take().into_iter().collect();
            for record in &buf[..n as usize] {
                if u32::from(record.EventType) != KEY_EVENT { continue; }
                let key = unsafe { record.Event.KeyEvent };
                let ch = unsafe { key.uChar.UnicodeChar };
                if key.bKeyDown.as_bool() && ch != 0 {
                    units.extend(std::iter::repeat_n(ch, usize::from(key.wRepeatCount.max(1))));
                }
            }
            if units.last().is_some_and(|u| (0xD800..0xDC00).contains(u)) {
                carry = units.pop();
            }
            if !units.is_empty() && tx.blocking_send(String::from_utf16_lossy(&units).into_bytes()).is_err() {
                return;
            }
        }
    })
}

/// Unix: the terminal in raw mode while the shell runs (keys go to the remote
/// shell as typed, Ctrl+C included); the old settings come back when dropped.
#[cfg(unix)]
struct RawConsole {
    input: i32,
    saved: libc::termios,
}

#[cfg(unix)]
impl RawConsole {
    fn new() -> Result<RawConsole> {
        let input = libc::STDIN_FILENO;
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::isatty(input) } != 1 || unsafe { libc::tcgetattr(input, &mut saved) } != 0 {
            bail!(
                "{}",
                tr(
                    "shell 要在终端窗口里用；给程序调用请用 exec",
                    "shell must be run inside a terminal window; use exec for programmatic invocation",
                )
            );
        }
        let mut raw = saved;
        unsafe {
            libc::cfmakeraw(&mut raw);
            // Output keeps turning \n into \r\n, as the remote shell's own output expects a VT.
            raw.c_oflag |= libc::OPOST | libc::ONLCR;
            if libc::tcsetattr(input, libc::TCSANOW, &raw) != 0 {
                bail!("tcsetattr: {}", std::io::Error::last_os_error());
            }
        }
        Ok(RawConsole { input, saved })
    }

    /// Columns and rows of the terminal.
    fn size(&self) -> (u16, u16) {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        for fd in [libc::STDOUT_FILENO, self.input] {
            if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
                return (ws.ws_col, ws.ws_row);
            }
        }
        (120, 30)
    }
}

#[cfg(unix)]
impl Drop for RawConsole {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.input, libc::TCSANOW, &self.saved) };
    }
}

/// Unix: bytes typed here, on a thread of their own.
#[cfg(unix)]
fn read_keys(input: i32, tx: Sender<Vec<u8>>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !tx.is_closed() {
            let mut fd = libc::pollfd { fd: input, events: libc::POLLIN, revents: 0 };
            match unsafe { libc::poll(&mut fd, 1, 50) } {
                0 => continue,
                -1 if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => continue,
                -1 => return,
                _ => {}
            }
            let n = unsafe { libc::read(input, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if n <= 0 || tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                return;
            }
        }
    })
}

/// Writes the shell's output; what is not UTF-8 shows as replacement characters.
fn show(carry: &mut Vec<u8>, b: &[u8]) {
    carry.extend_from_slice(b);
    let keep = match std::str::from_utf8(carry) {
        Err(e) if e.error_len().is_none() => carry.len() - e.valid_up_to(),
        _ => 0,
    };
    let done: Vec<u8> = carry.drain(..carry.len() - keep).collect();
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(String::from_utf8_lossy(&done).as_bytes());
    let _ = o.flush();
}

#[cfg(all(unix, feature = "desktop", not(feature = "viewer-node")))]
/// The device of this session window, for its 【终端】 button.
static SESSION: std::sync::Mutex<Option<(iroh::EndpointId, String)>> = std::sync::Mutex::new(None);

#[cfg(all(feature = "desktop", not(feature = "viewer-node")))]
pub fn set_session(id: iroh::EndpointId, name: &str) {
    #[cfg(windows)]
    let _ = crate::view::local().terminal.set((id, name.to_string()));
    #[cfg(unix)]
    { *SESSION.lock().unwrap() = Some((id, name.to_string())); }
}

#[cfg(feature = "viewer-node")]
pub fn open_for_session() {
    if let Some(open) = crate::view::local().terminal.get()
        && let Err(error) = open()
    {
        crate::log!("terminal window: {error:#}");
    }
}

#[cfg(all(feature = "desktop", not(feature = "viewer-node")))]
pub fn open_for_session() {
    #[cfg(windows)]
    let session = crate::view::local().terminal.get().cloned();
    #[cfg(unix)]
    let session = SESSION.lock().unwrap().clone();
    #[cfg(feature = "embedded")]
    if let Some((id, _)) = session.as_ref() && crate::embedded::viewer_key().is_some() {
        if let Err(error) = crate::embedded::open_terminal(*id) { crate::log!("terminal window: {error:#}"); }
        return;
    }
    if let Some((id, name)) = session
        && let Err(e) = open_window(id, &name)
    {
        crate::log!("terminal window: {e:#}");
    }
}

/// A terminal window with `remote-control shell` to `id`: Windows Terminal, else a console window.
#[cfg(all(windows, feature = "desktop"))]
pub fn open_window(id: iroh::EndpointId, _name: &str) -> Result<()> {
    #[cfg(all(feature = "embedded", feature = "desktop"))]
    if crate::embedded::lobby_key().is_some() { return crate::embedded::open_terminal(id); }
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NEW_CONSOLE: u32 = 0x10;
    let exe = crate::install::live_exe()?;
    let id = id.to_string();
    // Pass a fixed title to wt.exe because wt parses `;` in `--title` as a subcommand separator;
    // `shell_inner` sets the sanitized `{name} · 终端` title via OSC 0 once connected.
    // A GUI-subsystem child does not receive ConPTY automatically; `cmd /c start /wait /b`
    // hosts the ConPTY and waits while `remote-control shell` attaches to it.
    // Never inherit the caller's stdio (a viewer window's stdout is piped to the lobby for `@status`).
    let wt = std::process::Command::new("wt.exe")
        .args(["-w", "new", "new-tab", "--title", tr("终端", "Terminal"), "cmd.exe", "/d", "/c", "start", "remote control", "/wait", "/b"])
        .arg(&exe)
        .args(["shell", &id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if wt.is_ok() {
        return Ok(());
    }
    let conhost = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "start", "remote control", "/wait", "/b"])
        .arg(&exe)
        .args(["shell", &id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn();
    if conhost.is_ok() {
        return Ok(());
    }
    std::process::Command::new(&exe)
        .args(["shell", &id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()?;
    Ok(())
}

/// macOS: a Terminal window with `remote-control shell` to `id`.
#[cfg(all(target_os = "macos", feature = "desktop"))]
pub fn open_window(id: iroh::EndpointId, _name: &str) -> Result<()> {
    #[cfg(all(feature = "embedded", feature = "desktop"))]
    if crate::embedded::lobby_key().is_some() { return crate::embedded::open_terminal(id); }
    use std::process::Stdio;
    let exe = crate::install::live_exe()?;
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let cmd = format!("exec {} shell {}", quote(&exe.to_string_lossy()), quote(&id.to_string()));
    let script = format!(
        "tell application \"Terminal\"\nactivate\ndo script \"{}\"\nend tell",
        cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let mut child = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::spawn(move || { let _ = child.wait(); });
    Ok(())
}

/// Linux: open a terminal emulator running `remote-control shell <id>`.
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub fn open_window(id: iroh::EndpointId, _name: &str) -> Result<()> {
    #[cfg(all(feature = "embedded", feature = "desktop"))]
    if crate::embedded::lobby_key().is_some() { return crate::embedded::open_terminal(id); }
    use std::process::Stdio;
    let exe = crate::install::live_exe()?;
    let id = id.to_string();
    let exe_str = exe.to_string_lossy().into_owned();
    let candidates: &[(&str, &[&str])] = &[
        ("x-terminal-emulator", &["-e"]),
        ("gnome-terminal", &["--"]),
        ("konsole", &["-e"]),
        ("xfce4-terminal", &["-x"]),
        ("kitty", &["--"]),
        ("alacritty", &["-e"]),
        ("xterm", &["-e"]),
    ];
    for &(term, flag) in candidates {
        if let Ok(mut child) = std::process::Command::new(term)
            .args(flag)
            .args([&exe_str, "shell", &id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            std::thread::spawn(move || { let _ = child.wait(); });
            return Ok(());
        }
    }
    anyhow::bail!("{}", tr("未找到可用的终端程序", "No supported terminal emulator found"))
}

fn clean_title(s: &str) -> String {
    s.chars().filter(|&c| !c.is_control() && !('\u{007f}'..='\u{009f}').contains(&c)).collect()
}

/// Ensures an interactive `shell` invocation has a console when launched from a
/// GUI-subsystem parent (e.g. `CREATE_NEW_CONSOLE` without a parent console).
/// Preserves redirected/piped stdio (pipes or files) so non-interactive callers
/// still get the `exec` guidance error instead of a stray console window.
#[cfg(windows)]
fn ensure_console() {
    use windows::Win32::{
        Foundation::GENERIC_READ,
        Foundation::GENERIC_WRITE,
        Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType,
            OPEN_EXISTING,
        },
        System::Console::{
            ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, CONSOLE_MODE, GetConsoleMode, GetConsoleWindow,
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        },
    };
    use windows::core::w;
    unsafe {
        if !GetConsoleWindow().0.is_null() {
            return;
        }
        // Already attached to a real console (e.g. ConPTY without a visible console HWND).
        if let Ok(hin) = GetStdHandle(STD_INPUT_HANDLE) {
            let mut mode = CONSOLE_MODE(0);
            if GetConsoleMode(hin, &mut mode).is_ok() {
                return;
            }
        }
        // Only treat actual pipes or files as non-interactive redirection; `Stdio::null()`
        // opens `NUL` (`FILE_TYPE_CHAR` without console mode) and must still allocate a console.
        let redirected = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE].into_iter().any(|kind| {
            GetStdHandle(kind).ok().is_some_and(|h| {
                !h.is_invalid()
                    && !h.0.is_null()
                    && matches!(GetFileType(h), FILE_TYPE_PIPE | FILE_TYPE_DISK)
            })
        });
        if redirected {
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() {
            let _ = AllocConsole();
        }
        // If inherited handles pointed to NUL, rebind stdin/stdout/stderr to the new console.
        let need_in = GetStdHandle(STD_INPUT_HANDLE).ok().is_none_or(|h| {
            let mut m = CONSOLE_MODE(0);
            GetConsoleMode(h, &mut m).is_err()
        });
        if need_in
            && let Ok(cin) = CreateFileW(
                w!("CONIN$"),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        {
            let _ = SetStdHandle(STD_INPUT_HANDLE, cin);
        }
        let need_out = GetStdHandle(STD_OUTPUT_HANDLE).ok().is_none_or(|h| {
            let mut m = CONSOLE_MODE(0);
            GetConsoleMode(h, &mut m).is_err()
        });
        if need_out
            && let Ok(cout) = CreateFileW(
                w!("CONOUT$"),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        {
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, cout);
            let _ = SetStdHandle(STD_ERROR_HANDLE, cout);
        }
    }
}

/// Unix: a terminal is there or it is not; `RawConsole::new` says which.
#[cfg(unix)]
fn ensure_console() {}

/// `remote-control shell`: PowerShell there, in this console window. A
/// failure stays on screen until a key, since the window closes after.
pub fn shell(device: &str) -> Result<i32> {
    #[cfg(feature = "embedded")]
    crate::embedded::init_language();
    #[cfg(not(feature = "embedded"))]
    crate::i18n::init_from_key(&crate::net::default_key_path());
    ensure_console();
    #[cfg(feature = "embedded")]
    if crate::embedded::active() {
        return shell_inner(device);
    }
    let r = shell_inner(device);
    if let Err(e) = &r {
        eprintln!("\r\n{e:#}\r\n{}", tr("按回车关闭", "Press Enter to close"));
        let _ = std::io::stdin().read_line(&mut String::new());
        std::process::exit(255);
    }
    r
}

fn shell_inner(device: &str) -> Result<i32> {
    static TERMINAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = TERMINAL.try_lock().map_err(|_| anyhow::anyhow!("terminal already in use"))?;
    let rt = runtime()?;
    rt.block_on(async {
        let (id, name) = find(device)?;
        let safe_name = clean_title(&name);
        let raw = RawConsole::new()?;
        let (cols, rows) = raw.size();
        #[cfg(feature = "embedded")]
        let embedded = crate::embedded::active();
        #[cfg(not(feature = "embedded"))]
        let embedded = false;
        if !embedded { print!("\x1b]0;{safe_name} · {}\x07", tr("终端", "Terminal")); }
        if is_en() {
            eprintln!("Connecting to \"{safe_name}\"...\r");
        } else {
            eprintln!("正在连接「{safe_name}」……\r");
        }
        let mut open = Open::basic(What::Shell, String::new(), String::new());
        open.cols = cols;
        open.rows = rows;
        let Session { ep, conn, mut send, mut recv, .. } = connect(id, open).await?;
        let (tx, keys) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let mut reader = KeyReader { keys, worker: Some(read_keys(raw.input, tx)) };
        let mut size = (cols, rows);
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
        let mut carry = Vec::new();
        // A resize or keystroke must not cancel a partially read frame.
        let code = 'session: loop {
            let frame = read_frame(&mut recv);
            tokio::pin!(frame);
            let incoming = loop {
                tokio::select! {
                    k = reader.keys.recv() => match k {
                        Some(k) => write_frame(&mut send, INPUT, &k).await?,
                        None => break 'session 0,
                    },
                    _ = tick.tick() => {
                        let now = raw.size();
                        if now != size {
                            size = now;
                            write_frame(&mut send, RESIZE, &resize(now.0, now.1)).await?;
                        }
                    }
                    f = &mut frame => break f,
                }
            };
            match incoming {
                Ok(Some((OUTPUT, b))) => show(&mut carry, &b),
                Ok(Some((EXIT, b))) => break Fields::new(&b).u32()? as i32,
                Ok(Some(_)) => {}
                _ => {
                    if is_en() {
                        bail!("Connection to \"{name}\" was lost");
                    } else {
                        bail!("和「{name}」的连接断开了");
                    }
                }
            }
        };
        drop(reader);
        drop(raw);
        bye(&conn, &ep).await;
        Ok(code)
    })
}
