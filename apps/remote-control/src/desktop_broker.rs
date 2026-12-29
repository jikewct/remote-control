//! Embedded hosts keep their user token. A service-owned, session-local helper
//! exposes only desktop inspection, bounded input and secure-desktop capture.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    io::Cursor,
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
const MAX_PIXELS: usize = 16_777_216;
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
struct Frame {
    width: u32,
    height: u32,
    png: String,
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
fn pipe_name(session: u32) -> String {
    format!(r"\\.\pipe\AIDesk.Desktop.{session}.v1")
}
fn exchange(request: &Request) -> Result<serde_json::Value> {
    let reply = crate::pipe::call_system(&pipe_name(session_id()?), &serde_json::to_string(request)?, WAIT)?;
    let reply: Reply = serde_json::from_str(&reply)?;
    if let Some(error) = reply.error {
        bail!("desktop service: {error}");
    }
    reply.value.context("desktop service returned no value")
}
pub fn enable_client() {
    let poll = || {
        let available = exchange(&Request::Ping).is_ok();
        if CLIENT.swap(available, Ordering::AcqRel) != available {
            crate::log!("desktop service available={available}; Host keeps its user token");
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

pub(crate) fn frame(rect: RECT) -> Result<Vec<u8>> {
    let f: Frame = serde_json::from_value(exchange(&Request::Capture { rect: [rect.left, rect.top, rect.right, rect.bottom] })?)?;
    let (width, height) = checked_size([rect.left, rect.top, rect.right, rect.bottom])?;
    ensure!((f.width, f.height) == (width, height), "desktop frame size changed");
    let data = unhex(&f.png)?;
    let mut reader = png::Decoder::new(Cursor::new(data)).read_info()?;
    ensure!(reader.info().width == width && reader.info().height == height, "PNG dimensions mismatch");
    ensure!(reader.output_buffer_size() == width as usize * height as usize * 4, "invalid PNG format");
    let mut pixels = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut pixels)?;
    ensure!(info.color_type == png::ColorType::Rgba && info.bit_depth == png::BitDepth::Eight, "invalid PNG color type");
    for p in pixels.chunks_exact_mut(4) {
        p.swap(0, 2);
    }
    Ok(pixels)
}
fn checked_size(r: [i32; 4]) -> Result<(u32, u32)> {
    let w = i64::from(r[2]) - i64::from(r[0]);
    let h = i64::from(r[3]) - i64::from(r[1]);
    ensure!(w > 0 && h > 0 && w <= 16384 && h <= 16384 && w * h <= MAX_PIXELS as i64, "invalid capture rectangle");
    Ok((w as u32, h as u32))
}
fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}
fn unhex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() % 2 == 0 && s.len() <= 32 * 1024 * 1024, "invalid frame payload");
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let a = (p[0] as char).to_digit(16).context("invalid hex")?;
            let b = (p[1] as char).to_digit(16).context("invalid hex")?;
            Ok(((a << 4) | b) as u8)
        })
        .collect()
}

/// Helper 先验证 SYSTEM 身份，再开放仅当前会话可调用的固定能力管道。
pub fn run_helper() -> Result<()> {
    ensure!(crate::install::current_process_is_system(), "desktop helper requires LocalSystem");
    service::initialize_logs("helper")?;
    crate::setup_process();
    crate::desktop::enable();
    crate::pipe::serve(&pipe_name(session_id()?), crate::pipe::Access::SessionUser, |wire| {
        let result = serde_json::from_str::<Request>(wire).map_err(anyhow::Error::from).and_then(handle_request);
        let reply = match result {
            Ok(value) => Reply { value: Some(value), error: None },
            Err(e) => Reply { value: None, error: Some(e.to_string()) },
        };
        serde_json::to_string(&reply).unwrap_or_else(|_| "{\"error\":\"serialization failed\"}".into())
    })
}
fn handle_request(request: Request) -> Result<serde_json::Value> {
    if matches!(request, Request::Ping) {
        return Ok(serde_json::json!(1));
    }
    // 每个管道工作线程独立跟随桌面，不能依赖服务线程或别的请求线程的附着状态。
    let desktop = crate::desktop::follow()?.context("helper desktop following is off")?;
    match request {
        Request::Ping => unreachable!("ping handled before desktop attachment"),
        Request::Statistics => Ok(serde_json::json!({
            "mouse_events":MOUSE_EVENTS.load(Ordering::Relaxed),
            "key_events":KEY_EVENTS.load(Ordering::Relaxed),
            "captured_frames":CAPTURED_FRAMES.load(Ordering::Relaxed),
        })),
        Request::Desktop => {
            // Win11 LockApp 可能留在 Default；Host 仍必须选择特权采集路径。
            let name = if desktop.eq_ignore_ascii_case("Default") && crate::desktop::session_locked(true) == Some(true) {
                "LockedDefault".to_string()
            } else {
                desktop
            };
            Ok(serde_json::json!(name))
        }
        Request::Cursor => {
            let mut p = POINT::default();
            unsafe {
                GetCursorPos(&mut p)?;
            }
            Ok(serde_json::json!([p.x, p.y]))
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
            Ok(serde_json::json!(count))
        }
        Request::Capture { rect } => {
            let _capture = CAPTURE_LOCK.lock().map_err(|_| anyhow::anyhow!("capture worker poisoned"))?;
            ensure!(
                !desktop.eq_ignore_ascii_case("Default") || crate::desktop::session_locked(true) == Some(true),
                "broker capture is only for a secure desktop"
            );
            let (width, height) = checked_size(rect)?;
            let mut pixels = capture_pixels(rect, width, height)?;
            for p in pixels.chunks_exact_mut(4) {
                p.swap(0, 2);
                p[3] = 255;
            }
            let mut encoded = Vec::new();
            let mut encoder = png::Encoder::new(&mut encoded, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            encoder.write_header()?.write_image_data(&pixels)?;
            ensure!(encoded.len() <= 15 * 1024 * 1024, "secure desktop frame too large");
            CAPTURED_FRAMES.fetch_add(1, Ordering::Relaxed);
            Ok(serde_json::to_value(Frame { width, height, png: hex(&encoded) })?)
        }
        Request::Sas => {
            service::request_sas()?;
            Ok(serde_json::json!(true))
        }
    }
}
fn capture_pixels(rect: [i32; 4], width: u32, height: u32) -> Result<Vec<u8>> {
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
        Ok(std::slice::from_raw_parts(bits.cast::<u8>(), width as usize * height as usize * 4).to_vec())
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
    fn bounds_and_wire_roundtrip() {
        assert!(checked_size([0, 0, 0, 100]).is_err());
        assert!(checked_size([i32::MIN, 0, i32::MAX, 10]).is_err());
        assert!(checked_size([0, 0, 16384, 16384]).is_err());
        assert_eq!(checked_size([-1920, 0, 0, 1080]).unwrap(), (1920, 1080));
        assert_eq!(unhex(&hex(&[0, 15, 16, 255])).unwrap(), [0, 15, 16, 255]);
        assert!(unhex("xx").is_err());
    }
}
