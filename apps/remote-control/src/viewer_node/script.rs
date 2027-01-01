//! 验证脚本和原生工具栏共用输入队列、画质、音频和选屏接口。
use super::*;

/// Moves the host's pointer to a few points and reports where it landed.
async fn run_probe(ctrl: &CtrlTx, metrics: &SessionMetrics) {
    let points = [(0.1, 0.1), (0.5, 0.5), (0.9, 0.2), (0.25, 0.85), (0.999, 0.999)];
    let mut worst: f64 = 0.0;
    for (fx, fy) in points {
        let (x, y) = ((fx * 65535.0) as u16, (fy * 65535.0) as u16);
        metrics.probe.lock().unwrap().clear();
        let _ = ctrl.send(Msg::Probe { x, y });
        let mut reply = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Some(p) = metrics.probe.lock().unwrap().first().copied() {
                reply = Some(p);
                break;
            }
        }
        match reply {
            Some((rx, ry)) => {
                let ex = (rx as f64 - x as f64).abs() / 655.35;
                let ey = (ry as f64 - y as f64).abs() / 655.35;
                worst = worst.max(ex).max(ey);
                log!(
                    "probe ({fx:.3}, {fy:.3}) -> ({:.3}, {:.3}), error {ex:.2}% / {ey:.2}%",
                    rx as f64 / 65535.0,
                    ry as f64 / 65535.0
                );
            }
            None => log!("probe ({fx:.3}, {fy:.3}): no reply"),
        }
    }
    log!("probe worst error {worst:.2}% of the picture size");
}

/// Runs the lines of `--script` as they are appended (see `ViewerOptions::script`).
pub(super) async fn script_loop(sh: &Shared, frames: &FrameQueue, path: &std::path::Path) {
    let mut done = 0usize;
    while !sh.lifecycle.is_stopping() {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let lines: Vec<&str> = text.split_inclusive('\n').filter(|l| l.ends_with('\n')).collect();
        for line in lines.iter().skip(done) {
            script_line(sh, frames, line.trim()).await;
        }
        done = done.max(lines.len());
    }
}

/// `picture res auto|native|1440|1080|720`, `picture fps auto|N`, `picture mbps N`
/// (0 = 自动), `picture sharp on|off`: as a click in the 画面 menu.
fn picture_line(f: &[&str]) -> bool {
    use crate::quality::{self, Res};
    let res = match f.get(1).copied() {
        Some("auto") => Some(Res::Auto),
        Some("native") => Some(Res::Native),
        Some(v) => v.parse().ok().filter(|&v| v >= 240).map(Res::Short),
        None => None,
    };
    let num = f.get(1).and_then(|v| v.parse::<u16>().ok());
    match (f.first().copied(), res, num) {
        (Some("res"), Some(r), _) => quality::current().choose_from("script", |c| c.res = r),
        (Some("fps"), Some(Res::Auto), _) => quality::current().choose_from("script", |c| c.fps = 0),
        (Some("fps"), _, Some(n)) if n <= 255 => quality::current().choose_from("script", |c| c.fps = n as u8),
        (Some("mbps"), _, Some(n)) => quality::current().choose_from("script", |c| c.mbps = n),
        (Some("sharp"), _, _) if matches!(f.get(1).copied(), Some("on" | "off")) => {
            quality::current().choose_from("script", |c| c.sharp = f[1] == "on")
        }
        (Some("route"), _, _) if matches!(f.get(1).copied(), Some("auto" | "relay")) => {
            quality::current().choose_from("script", |c| c.relay_only = f[1] == "relay")
        }
        _ => return false,
    }
    true
}

async fn script_line(sh: &Shared, frames: &FrameQueue, line: &str) {
    let f: Vec<&str> = line.split_whitespace().collect();
    let pos = |i: usize| f.get(i)?.parse::<f64>().ok().map(|v| (v.clamp(0.0, 1.0) * 65535.0).round() as u16);
    let pause = || tokio::time::sleep(Duration::from_millis(40));
    let command = f.first().copied();
    if sh.controls.ctrl.view_only && matches!(command, Some("move" | "click" | "keys" | "sas" | "probe" | "privacy")) {
        log!("script: input disabled in view-only session");
        return;
    }
    let ok = match command {
        Some(cmd @ ("move" | "click")) => match (pos(1), pos(2)) {
            (Some(x), Some(y)) => {
                let _ = sh.controls.ctrl.send(Msg::MouseMove { x, y });
                if cmd == "click" {
                    pause().await;
                    let _ = sh.controls.ctrl.send(Msg::MouseButton { button: 0, down: true });
                    pause().await;
                    let _ = sh.controls.ctrl.send(Msg::MouseButton { button: 0, down: false });
                }
                true
            }
            _ => false,
        },
        Some("keys") => {
            let scans: Vec<u16> =
                f[1..].iter().filter_map(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok()).collect();
            for &scan in &scans {
                let _ = sh.controls.ctrl.send(Msg::Key { scan, down: true });
                pause().await;
            }
            for &scan in scans.iter().rev() {
                let _ = sh.controls.ctrl.send(Msg::Key { scan, down: false });
                pause().await;
            }
            !scans.is_empty()
        }
        Some("shot") if f.len() >= 2 => {
            // The rest of the line, so the path may contain spaces.
            *sh.presentation.shot.lock().unwrap() = Some(PathBuf::from(line["shot".len()..].trim()));
            frames.wake();
            true
        }
        Some("sas") => {
            let _ = sh.controls.ctrl.send(Msg::ReleaseAll);
            let _ = sh.controls.ctrl.send(Msg::SendSas);
            true
        }
        Some("monitor") if !window::detached() => {
            use crate::keys::MonitorKey;
            let key = match f.get(1).copied() {
                Some("next") => Some(MonitorKey::Next),
                Some("prev") => Some(MonitorKey::Prev),
                Some(n) => n.parse::<u16>().ok().filter(|n| (1..=256).contains(n)).map(|n| MonitorKey::Pick((n - 1) as u8)),
                None => None,
            };
            if let Some(k) = key {
                window::pick_monitor(k);
            }
            key.is_some()
        }
        Some("probe") => {
            run_probe(&sh.controls.ctrl, &sh.metrics).await;
            true
        }
        Some("audio") if !window::detached() && matches!(f.get(1).copied(), Some("on" | "off")) => {
            crate::audio::config::choose(|cfg| cfg.enabled = f[1] == "on");
            true
        }
        Some("picture") => picture_line(&f[1..]),
        Some("full") => {
            window::toggle_fullscreen();
            true
        }
        Some("privacy") => match f.get(1).copied() {
            Some("on") => {
                window::request_privacy_screen(true);
                true
            }
            Some("off") => {
                window::request_privacy_screen(false);
                true
            }
            Some("overlay") => {
                crate::quality::current().set_privacy_overlay(true);
                true
            }
            Some("physical") => {
                crate::quality::current().set_privacy_overlay(false);
                true
            }
            _ => false,
        },
        _ => false,
    };
    // 只记录已识别的动作，避免把扫描码、文件路径或未知指令写入日志。
    log!("script: {}", if ok { command.unwrap_or_default() } else { "not understood" });
}
