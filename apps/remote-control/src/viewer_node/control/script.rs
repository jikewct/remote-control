//! 验证脚本和原生工具栏共用输入队列、画质、音频和选屏接口。
use crate::viewer_node::common::{PresentationState, SessionLifecycle};
use crate::viewer_node::{Arc, CtrlTx, Duration, FrameQueue, Msg, PathBuf, SessionMetrics, log, window};

/// 向 ctrl 发送多个归一化坐标，读取 metrics 中的实际落点并记录最大误差，不产生用户输入文本。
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

/// 脚本沿用普通输入队列的只读检查，截图通过画面状态和帧队列交给渲染线程。
pub(in crate::viewer_node) struct ScriptState {
    pub ctrl: CtrlTx,
    pub lifecycle: Arc<SessionLifecycle>,
    pub presentation: Arc<PresentationState>,
    pub metrics: Arc<SessionMetrics>,
    pub frames: Arc<FrameQueue>,
}

// 轮询新增完整行，会话停止后退出。
pub(in crate::viewer_node) async fn script_loop(sh: ScriptState, path: PathBuf) {
    let mut done = 0usize;
    while !sh.lifecycle.is_stopping() {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        // 文件尾可能只写入了半条命令，必须等换行符到达后才计入已处理行数。
        let lines: Vec<&str> = text.split_inclusive('\n').filter(|l| l.ends_with('\n')).collect();
        for line in lines.iter().skip(done) {
            script_line(&sh, line.trim()).await;
        }
        done = done.max(lines.len());
    }
}

/// 画质指令示例包括 `picture res auto|native|1440|1080|720`, `picture fps auto|N`, `picture mbps N`
/// 码率为 0 时自动选择；用 `picture sharp on|off` 切换清晰模式，效果与画面菜单一致。
// f 不含 picture 前缀；解析成功时调用与工具栏相同的设置入口，返回值只表示命令被识别。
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

// 将单行指令转换成控制消息或本地窗口请求。路径和键码只在执行时使用，不写入动作日志。
async fn script_line(sh: &ScriptState, line: &str) {
    let f: Vec<&str> = line.split_whitespace().collect();
    // 坐标输入限定在零到一，转换为协议使用的无符号十六位范围。
    let pos = |i: usize| f.get(i)?.parse::<f64>().ok().map(|v| (v.clamp(0.0, 1.0) * 65535.0).round() as u16);
    let pause = || tokio::time::sleep(Duration::from_millis(40));
    let command = f.first().copied();
    // 在构造控制消息前拦截只读窗口的交互命令，公共控制出口还会再次检查权限。
    if sh.ctrl.view_only && matches!(command, Some("move" | "click" | "keys" | "sas" | "probe" | "privacy")) {
        log!("script: input disabled in view-only session");
        return;
    }
    let ok = match command {
        Some(cmd @ ("move" | "click")) => match (pos(1), pos(2)) {
            (Some(x), Some(y)) => {
                let _ = sh.ctrl.send(Msg::MouseMove { x, y });
                if cmd == "click" {
                    pause().await;
                    let _ = sh.ctrl.send(Msg::MouseButton { button: 0, down: true });
                    pause().await;
                    let _ = sh.ctrl.send(Msg::MouseButton { button: 0, down: false });
                }
                true
            }
            _ => false,
        },
        // 按十六进制扫描码依次按下，再逆序释放，保持组合键的修饰键顺序。
        Some("keys") => {
            let scans: Vec<u16> =
                f[1..].iter().filter_map(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok()).collect();
            for &scan in &scans {
                let _ = sh.ctrl.send(Msg::Key { scan, down: true });
                pause().await;
            }
            for &scan in scans.iter().rev() {
                let _ = sh.ctrl.send(Msg::Key { scan, down: false });
                pause().await;
            }
            !scans.is_empty()
        }
        Some("shot") if f.len() >= 2 => {
            // 保留指令之后的全部文本，允许截图路径包含空格。
            *sh.presentation.shot.lock().unwrap() = Some(PathBuf::from(line["shot".len()..].trim()));
            sh.frames.wake();
            true
        }
        // 先释放已按下的键，再请求远端发送安全注意序列。
        Some("sas") => {
            let _ = sh.ctrl.send(Msg::ReleaseAll);
            let _ = sh.ctrl.send(Msg::SendSas);
            true
        }
        // 脚本的显示器编号从 1 开始，内部索引从 0 开始；固定显示器的分屏不响应切屏命令。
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
            run_probe(&sh.ctrl, &sh.metrics).await;
            true
        }
        // 修改共享音频配置，后续由控制写任务发送，子窗口不接管主窗口的音频偏好。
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
