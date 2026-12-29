//! Embedded hosts keep their user token. A service-owned, session-local helper
//! exposes only desktop inspection, bounded input and secure-desktop capture.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use rc_proto::desktop_frame;
use std::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{POINT, RECT},
    System::{RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId},
    UI::{
        Input::KeyboardAndMouse::{
            INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT, MOUSE_EVENT_FLAGS, MOUSEINPUT, SendInput, VIRTUAL_KEY,
        },
        WindowsAndMessaging::GetCursorPos,
    },
};

pub mod service;
static CLIENT: AtomicBool = AtomicBool::new(false);
const WAIT: Duration = Duration::from_secs(2);
static MOUSE_EVENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static KEY_EVENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CAPTURED_FRAMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
thread_local! {
    static OBSERVED: RefCell<Option<(Instant, String)>> = const { RefCell::new(None) };
    static ATTACHED: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command")]
enum Request {
    Ping,
    Statistics,
    Desktop,
    Cursor,
    Input { events: Vec<Event> },
    Capture { rect: [i32; 4] },
    Sas,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind")]
enum Event {
    Mouse { x: i32, y: i32, data: u32, flags: u32, time: u32, extra: u64 },
    Key { vk: u16, scan: u16, flags: u32, time: u32, extra: u64 },
}
#[derive(Serialize, Deserialize)]
struct Reply {
    value: Option<serde_json::Value>,
    error: Option<String>,
}

fn session_id() -> Result<u32> {
    let mut session = 0;
    unsafe {
        ProcessIdToSessionId(GetCurrentProcessId(), &mut session)?;
    }
    Ok(session)
}
fn pipe_name(session: u32, version: u16) -> String {
    format!(r"\\.\pipe\AIDesk.Desktop.{session}.v{version}")
}
fn exchange(request: &Request) -> Result<serde_json::Value> {
    exchange_on(&pipe_name(session_id()?, desktop_frame::VERSION), request)
}
fn exchange_on(pipe: &str, request: &Request) -> Result<serde_json::Value> {
    let reply = crate::pipe::call_system(pipe, &serde_json::to_string(request)?, WAIT)?;
    let reply: Reply = serde_json::from_str(&reply)?;
    if let Some(error) = reply.error {
        bail!("desktop service: {error}");
    }
    reply.value.context("desktop service returned no value")
}
// 管道名标识协议版本。旧版仅做经过服务身份校验的 Ping，绝不向它发送输入或截图。
fn detect_protocol(mut ping: impl FnMut(u16) -> bool) -> Option<u16> {
    [desktop_frame::VERSION, 1].into_iter().find(|&version| ping(version))
}

fn helper_protocol(session: u32) -> Option<u16> {
    detect_protocol(|version| {
        exchange_on(&pipe_name(session, version), &Request::Ping)
            .is_ok_and(|value| value.as_u64() == Some(1))
    })
}

fn upgrade_hint(protocol: Option<u16>) -> Option<String> {
    let version = protocol?;
    let expected = desktop_frame::VERSION;
    (version != expected).then(|| format!(
        "Windows Helper 协议不兼容（当前 v{version}，需要 v{expected}），锁屏采集和特权输入不可用。请在 Windows 仓库根目录运行 npm run helper:install"
    ))
}

pub fn enable_client() {
    let mut previous = None;
    let mut poll = move || {
        let protocol = session_id().ok().and_then(helper_protocol);
        if protocol == previous { return; }
        previous = protocol;
        let available = protocol == Some(desktop_frame::VERSION);
        CLIENT.store(available, Ordering::Release);
        if let Some(hint) = upgrade_hint(protocol) {
            crate::log!("{hint}");
        } else if let Some(version) = protocol {
            crate::log!(
                "desktop service available=true, helper_protocol=v{version}, required_protocol=v{}, compatible=true; Host keeps its user token",
                desktop_frame::VERSION
            );
        } else {
            crate::log!("desktop service available=false; Host keeps its user token");
        }
    };
    poll();
    if let Err(error) = std::thread::Builder::new().name("desktop-service-watch".into()).spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            poll();
        }
    }) {
        crate::log!("desktop service watcher failed: {error}");
    }
}
pub(crate) fn client_enabled() -> bool {
    CLIENT.load(Ordering::Acquire)
}
fn observe() -> Result<String> {
    if let Some(name) = OBSERVED.with_borrow(|v| v.as_ref().filter(|(t, _)| t.elapsed() < Duration::from_millis(30)).map(|(_, n)| n.clone())) {
        return Ok(name);
    }
    let name: String = serde_json::from_value(exchange(&Request::Desktop)?)?;
    OBSERVED.with_borrow_mut(|v| *v = Some((Instant::now(), name.clone())));
    Ok(name)
}
pub(crate) fn follow() -> Result<Option<String>> {
    let name = observe()?;
    ATTACHED.with_borrow_mut(|v| *v = Some(name.clone()));
    Ok((!name.eq_ignore_ascii_case("Default")).then_some(name))
}
pub(crate) fn switched() -> bool {
    match observe() {
        Ok(name) => ATTACHED.with_borrow(|v| v.as_ref() != Some(&name)),
        Err(_) => true,
    }
}
/// 解锁可能发生在桌面轮询与截图之间。绕过缓存，只有确认切换后才重建采集。
pub(crate) fn switched_after_capture_error() -> bool {
    OBSERVED.with_borrow_mut(|cached| *cached = None);
    let Ok(current) = observe() else { return false };
    ATTACHED.with_borrow(|previous| previous.as_ref().is_some_and(|name| name != &current))
}

pub(crate) fn send(inputs: &[INPUT]) -> Result<u32> {
    ensure!(inputs.len() <= 128, "too many input events");
    let events = inputs
        .iter()
        .map(|i| unsafe {
            if i.r#type == INPUT_MOUSE {
                let m = i.Anonymous.mi;
                Ok(Event::Mouse { x: m.dx, y: m.dy, data: m.mouseData, flags: m.dwFlags.0, time: m.time, extra: m.dwExtraInfo as u64 })
            } else if i.r#type == INPUT_KEYBOARD {
                let k = i.Anonymous.ki;
                Ok(Event::Key { vk: k.wVk.0, scan: k.wScan, flags: k.dwFlags.0, time: k.time, extra: k.dwExtraInfo as u64 })
            } else {
                bail!("unsupported input type")
            }
        })
        .collect::<Result<Vec<_>>>()?;
    serde_json::from_value(exchange(&Request::Input { events })?).map_err(Into::into)
}
pub(crate) fn cursor() -> Result<POINT> {
    let p: [i32; 2] = serde_json::from_value(exchange(&Request::Cursor)?)?;
    Ok(POINT { x: p[0], y: p[1] })
}
pub(crate) fn sas() -> Result<()> {
    exchange(&Request::Sas)?;
    Ok(())
}

pub(crate) fn frame(rect: RECT, mut buffer: Vec<u8>) -> Result<(desktop_frame::Frame, Duration)> {
    let rect = [rect.left, rect.top, rect.right, rect.bottom];
    let (width, height) = checked_size(rect)?;
    buffer.resize(desktop_frame::reply_limit(width, height)?, 0);
    let (response, setup) = crate::pipe::call_system_bytes(
        &pipe_name(session_id()?, desktop_frame::VERSION), &serde_json::to_string(&Request::Capture { rect })?,
        WAIT, buffer,
    )?;
    Ok((desktop_frame::Frame::decode(response, width, height)?, setup))
}
fn checked_size(r: [i32; 4]) -> Result<(u32, u32)> {
    let width = u32::try_from(i64::from(r[2]) - i64::from(r[0])).context("invalid capture width")?;
    let height = u32::try_from(i64::from(r[3]) - i64::from(r[1])).context("invalid capture height")?;
    desktop_frame::pixel_bytes(width, height)?;
    Ok((width, height))
}
fn control_reply(value: serde_json::Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&Reply { value: Some(value), error: None })?)
}

/// Helper 先验证 SYSTEM 身份，再开放仅当前会话可调用的固定能力管道。
pub fn run_helper() -> Result<()> {
    ensure!(crate::install::current_process_is_system(), "desktop helper requires LocalSystem");
    service::initialize_logs("helper")?;
    crate::setup_process();
    crate::desktop::enable();
    crate::pipe::serve_bytes(&pipe_name(session_id()?, desktop_frame::VERSION), crate::pipe::Access::SessionUser, |wire| {
        let request = serde_json::from_str::<Request>(wire).map_err(anyhow::Error::from);
        let capture = matches!(&request, Ok(Request::Capture { .. }));
        match request.and_then(handle_request) {
            Ok(reply) => reply,
            Err(error) if capture => desktop_frame::encode_error(&error.to_string()),
            Err(error) => serde_json::to_vec(&Reply { value: None, error: Some(error.to_string()) })
                .unwrap_or_else(|_| b"{\"error\":\"serialization failed\"}".to_vec()),
        }
    })
}
fn handle_request(request: Request) -> Result<Vec<u8>> {
    if matches!(request, Request::Ping) {
        return control_reply(serde_json::json!(1));
    }
    // 每个管道工作线程独立跟随桌面，不能依赖服务线程或别的请求线程的附着状态。
    let desktop = crate::desktop::follow()?.context("helper desktop following is off")?;
    match request {
        Request::Ping => unreachable!("ping handled before desktop attachment"),
        Request::Statistics => control_reply(serde_json::json!({
            "mouse_events":MOUSE_EVENTS.load(Ordering::Relaxed),
            "key_events":KEY_EVENTS.load(Ordering::Relaxed),
            "captured_frames":CAPTURED_FRAMES.load(Ordering::Relaxed),
            "frame_protocol":desktop_frame::VERSION, "frame_format":"bgra8",
        })),
        Request::Desktop => {
            // Win11 LockApp 可能留在 Default；Host 仍必须选择特权采集路径。
            let name = if desktop.eq_ignore_ascii_case("Default") && crate::desktop::session_locked(true) == Some(true) {
                "LockedDefault".to_string()
            } else {
                desktop
            };
            control_reply(serde_json::json!(name))
        }
        Request::Cursor => {
            let mut p = POINT::default();
            unsafe {
                GetCursorPos(&mut p)?;
            }
            control_reply(serde_json::json!([p.x, p.y]))
        }
        Request::Input { events } => {
            ensure!(events.len() <= 128, "too many input events");
            let mouse_events = events.iter().filter(|event| matches!(event, Event::Mouse { .. })).count() as u64;
            let key_events = events.len() as u64 - mouse_events;
            let inputs: Vec<INPUT> = events
                .into_iter()
                .map(|e| match e {
                    Event::Mouse { x, y, data, flags, time, extra } => INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT { dx: x, dy: y, mouseData: data, dwFlags: MOUSE_EVENT_FLAGS(flags), time, dwExtraInfo: extra as usize },
                        },
                    },
                    Event::Key { vk, scan, flags, time, extra } => INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(vk),
                                wScan: scan,
                                dwFlags: KEYBD_EVENT_FLAGS(flags),
                                time,
                                dwExtraInfo: extra as usize,
                            },
                        },
                    },
                })
                .collect();
            let count = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
            ensure!(count as usize == inputs.len(), "Windows rejected input");
            MOUSE_EVENTS.fetch_add(mouse_events, Ordering::Relaxed);
            KEY_EVENTS.fetch_add(key_events, Ordering::Relaxed);
            control_reply(serde_json::json!(count))
        }
        Request::Capture { rect } => {
            let _capture = CAPTURE_LOCK.lock().map_err(|_| anyhow::anyhow!("capture worker poisoned"))?;
            ensure!(
                !desktop.eq_ignore_ascii_case("Default") || crate::desktop::session_locked(true) == Some(true),
                "broker capture is only for a secure desktop"
            );
            let (width, height) = checked_size(rect)?;
            let frame = capture_frame(rect, width, height)?;
            CAPTURED_FRAMES.fetch_add(1, Ordering::Relaxed);
            Ok(frame)
        }
        Request::Sas => {
            service::request_sas()?;
            control_reply(serde_json::json!(true))
        }
    }
}
fn capture_frame(rect: [i32; 4], width: u32, height: u32) -> Result<Vec<u8>> {
    use windows::Win32::Graphics::Gdi::*;
    struct CaptureDc {
        screen: HDC,
        memory: HDC,
        bitmap: HBITMAP,
        old: HGDIOBJ,
    }
    impl Drop for CaptureDc {
        fn drop(&mut self) {
            unsafe {
                if !self.old.is_invalid() {
                    SelectObject(self.memory, self.old);
                }
                if !self.bitmap.is_invalid() {
                    let _ = DeleteObject(self.bitmap.into());
                }
                if !self.memory.is_invalid() {
                    let _ = DeleteDC(self.memory);
                }
                if !self.screen.is_invalid() {
                    ReleaseDC(None, self.screen);
                }
            }
        }
    }
    unsafe {
        let mut dc = CaptureDc { screen: GetDC(None), memory: HDC::default(), bitmap: HBITMAP::default(), old: HGDIOBJ::default() };
        ensure!(!dc.screen.is_invalid(), "GetDC failed");
        dc.memory = CreateCompatibleDC(Some(dc.screen));
        ensure!(!dc.memory.is_invalid(), "CreateCompatibleDC failed");
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        dc.bitmap = CreateDIBSection(Some(dc.memory), &bmi, DIB_RGB_COLORS, &mut bits, None, 0)?;
        dc.old = SelectObject(dc.memory, dc.bitmap.into());
        BitBlt(dc.memory, 0, 0, width as i32, height as i32, Some(dc.screen), rect[0], rect[1], SRCCOPY | CAPTUREBLT)?;
        let _ = GdiFlush();
        ensure!(!bits.is_null(), "null capture pixels");
        // GDI 原始像素直接复制到二进制响应，不压缩、不交换 BGRA 通道。
        let pixels = std::slice::from_raw_parts(bits.cast::<u8>(), desktop_frame::pixel_bytes(width, height)?);
        desktop_frame::encode_frame(width, height, pixels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unbounded_or_hardware_input_before_contacting_service() {
        assert!(send(&vec![INPUT::default(); 129]).is_err());
        let hardware = INPUT { r#type: windows::Win32::UI::Input::KeyboardAndMouse::INPUT_HARDWARE, ..Default::default() };
        assert!(send(&[hardware]).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"command":"Exec","command_line":"cmd.exe"}"#).is_err());
    }
    #[test]
    fn ordinary_helper_launch_is_rejected() {
        if !crate::install::current_process_is_system() {
            assert!(run_helper().is_err());
        }
    }
    #[test]
    fn protocol_probe_prefers_current_and_only_warns_for_confirmed_legacy() {
        let current = desktop_frame::VERSION;
        assert_eq!(detect_protocol(|v| { assert_eq!(v, current); true }), Some(current));
        assert!(upgrade_hint(Some(current)).is_none());
        let legacy = detect_protocol(|v| v == 1);
        assert_eq!(legacy, Some(1));
        assert!(upgrade_hint(legacy).unwrap().contains("npm run helper:install"));
        assert!(upgrade_hint(detect_protocol(|_| false)).is_none());
    }
    #[test]
    fn bounds_and_wire_roundtrip() {
        assert!(checked_size([0, 0, 0, 100]).is_err());
        assert!(checked_size([i32::MIN, 0, i32::MAX, 10]).is_err());
        assert!(checked_size([0, 0, 16384, 16384]).is_err());
        assert_eq!(checked_size([-1920, 0, 0, 1080]).unwrap(), (1920, 1080));
    }
}
