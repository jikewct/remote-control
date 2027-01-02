use super::*;
use super::session::{privacy_rebind, rejoin_for};

/// 安全注意序列请求失败的提示保留时长，不永久占用主机状态区域。
const NO_SAS_SHOWN: Duration = Duration::from_secs(6);

/// 根据主机提示码返回工具栏标题与说明行；没有对应提示时返回 None。
pub(super) fn hint_text(what: u8) -> Option<(&'static str, Vec<(String, String)>)> {
    use crate::proto::{
        HINT_ELEVATED, HINT_LOCKED, HINT_MAC_PERMISSION, HINT_NO_DISPLAY, HINT_NO_SAS, HINT_RDP, HINT_UAC,
    };
    let row = |k: &str, v: &str| (k.to_string(), v.to_string());
    Some(match what {
        HINT_RDP => (
            tr("对方正被 Windows 远程桌面 (RDP) 占用", "Remote PC is in a Windows Remote Desktop (RDP) session"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr(
                        "Windows RDP 会将图形桌面从控制台移走，无法直接采集画面",
                        "Windows RDP detaches the console graphics session, preventing screen capture",
                    ),
                ),
                row(
                    tr("恢复", "Resume"),
                    tr(
                        "断开 Windows 远程桌面 (RDP) 后，画面会自动恢复",
                        "Disconnect the Windows RDP session and the display will return automatically",
                    ),
                ),
            ],
        ),
        HINT_MAC_PERMISSION => (
            tr("对方的 Mac 还没允许录制屏幕", "The remote Mac has not allowed screen recording yet"),
            vec![
                row(
                    tr("对方操作", "On the Mac"),
                    tr(
                        "系统设置 › 隐私与安全性 › 录屏与系统录音，打开 Remote Control，再重新打开它",
                        "System Settings › Privacy & Security › Screen & System Audio Recording: turn on Remote Control, then reopen it",
                    ),
                ),
                row(
                    tr("键鼠", "Input"),
                    tr("同一页的「辅助功能」也要打开 Remote Control", "Also turn it on under Accessibility on the same page"),
                ),
            ],
        ),
        HINT_NO_DISPLAY => (
            tr("对方没有可用的屏幕", "No display available on remote PC"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr("屏幕未开启、显示器未连接或笔记本合上了盖子", "Display is off/disconnected, or laptop lid is closed"),
                ),
                row(
                    tr("画面", "Display"),
                    tr("唤醒屏幕、接上显示器或打开盖子后自动回来", "Will return automatically when a display becomes active"),
                ),
            ],
        ),
        HINT_UAC => (
            tr(
                "对方屏幕上有管理员确认，请对方在自己电脑上核对并操作",
                "UAC prompt on remote PC — ask them to review and respond on their screen",
            ),
            vec![
                row(
                    tr("画面", "Display"),
                    tr("对方处理完后自动回来", "Will return automatically once handled"),
                ),
                row(
                    tr("以后", "Tip"),
                    tr(
                        "对方装上后台服务，就能远程点管理员确认",
                        "Install the background service on remote PC to interact with UAC",
                    ),
                ),
            ],
        ),
        HINT_LOCKED => (
            tr("对方已锁屏或正在显示屏保", "Remote screen is locked or showing a screensaver"),
            vec![row(
                tr("恢复", "Resume"),
                tr(
                    "请对方在自己的电脑上退出屏保；如系统提示，请先解锁",
                    "Ask someone at the remote computer to dismiss the screensaver or unlock the screen if prompted",
                ),
            )],
        ),
        HINT_NO_SAS => (
            tr("Ctrl+Alt+Del 没发过去", "Could not send Ctrl+Alt+Del"),
            vec![row(
                tr("原因", "Reason"),
                tr(
                    "对方未安装或未运行 Windows 后台服务，无法远程发送 Ctrl+Alt+Del",
                    "Windows background service is not installed or not running on the remote PC",
                ),
            )],
        ),
        HINT_ELEVATED => (
            tr("当前焦点为管理员窗口，无法远程操作", "Focused window requires administrator privileges"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr(
                        "被控端未安装后台服务，Windows 拦截了向管理员窗口的键鼠输入",
                        "Remote PC has no background service, so Windows blocks input to elevated windows",
                    ),
                ),
                row(
                    tr("解决", "Fix"),
                    tr(
                        "在被控端安装后台服务，或切换回普通窗口即可恢复控制",
                        "Install the background service on the remote PC, or switch back to a normal window",
                    ),
                ),
            ],
        ),
        _ => return None,
    })
}

const CSV_HEADER: &str = "t_s,fps,mbps,rate_mbps,path,path_rtt_ms,frame_rtt_p50_ms,frame_rtt_p95_ms,host_p50_ms,host_p95_ms,encode_p50_ms,decode_p50_ms,local_p50_ms,local_p95_ms,total_est_ms,input_p50_ms,input_p95_ms,skipped_pct,size_p50_pct,size_max_pct,key_requests,lost,decode_errors,recovered,failed,sim_dropped,fec_pct,max_gap_ms,resend_asked,resend_saved,session_epoch,window_ms,state,host_sample_seq,rx_shard_B,assembled_frames,ready_frames,picture_age_ms";

/// 每个窗口最多保留一个未完成的本地上报，独立线程避免阻塞采样。失败按退避间隔重试，每个刷新周期最多尝试三次。
#[derive(Default)]
struct DirectReport {
    // 上次检查时看到的直连地址，变化后重新计时。
    observed: Option<SocketAddr>,
    // 下一次允许发起本机请求的时间。
    next: Option<Instant>,
    // 连续尝试次数，用于控制失败后的重试间隔。
    attempts: u8,
    // 尚未回收的请求线程，返回本轮地址和 Host 是否接受。
    pending: Option<std::thread::JoinHandle<(SocketAddr, bool)>>,
}

impl DirectReport {
    // 从 conn 查询直连地址，必要时通过 request 异步上报；统计循环只回收已经结束的线程。
    fn observe(&mut self, conn: &Connection, request: &NodeRequest) {
        let now = Instant::now();
        let direct = net::direct_addr(conn);
        if self.observed != direct {
            self.observed = direct;
            self.next = None;
            self.attempts = 0;
        }
        // 旧请求返回时路径可能已经切换，只有地址仍然一致的成功回复才能延长当前有效期。
        if self.pending.as_ref().is_some_and(|h| h.is_finished()) {
            let outcome = self.pending.take().unwrap().join().ok();
            if let Some((addr, accepted)) = outcome
                && Some(addr) == direct
                && accepted
            {
                self.next = Some(now + crate::node::VIEW_HINT_TTL / 2);
                self.attempts = 0;
            }
        }
        let Some(addr) = direct else { return };
        if self.pending.is_some() || self.next.is_some_and(|due| now < due) {
            return;
        }
        self.attempts += 1;
        let delay = if self.attempts >= 3 {
            self.attempts = 0;
            crate::node::VIEW_HINT_TTL / 2
        } else {
            Duration::from_secs(2u64.pow(self.attempts.into()))
        };
        self.next = Some(now + delay);
        let request = request.clone();
        let req = format!("direct-seen\t{}\t{addr}", conn.remote_id());
        self.pending = std::thread::Builder::new().name("view-direct-seen".into()).spawn(crate::session_log::worker(move || {
            let reply = request(&req);
            let accepted = reply.is_ok_and(|reply| reply == "ok\t");
            (addr, accepted)
        })).ok();
    }
}

// 统计展示的完整快照。先计算所有字段，再一次性交给平台工具栏。
struct StatsPanel {
    // 按线路及连接质量选择的视觉状态。
    tone: toolbar::Tone,
    // 收起面板时可见的简短摘要。
    badge: String,
    // 展开面板后的名称和值列表。
    rows: Vec<(String, String)>,
}

// 按 english 选择语言，使用冻结的首帧指标生成耗时说明，避免随当前 RTT 变化。
fn format_first_frame(english: bool, metrics: Option<FirstFrameMetrics>) -> String {
    let tr = |zh, en| if english { en } else { zh };
    let Some(m) = metrics else {
        return tr("等待首帧", "Waiting for first frame").to_string();
    };
    let dur = if m.viewer_total_ms < 1000 {
        format!("{} ms", m.viewer_total_ms)
    } else {
        format!("{:.1} s", m.viewer_total_ms as f64 / 1000.0)
    };
    let init = match m.init_path {
        net::PathKind::None => return dur,
        net::PathKind::Direct => tr("直连", "Direct"),
        net::PathKind::Relay => tr("中转", "Relay"),
        net::PathKind::Public => tr("公共节点", "Public relay"),
    };
    if english {
        format!("{dur} · initial {init}")
    } else {
        format!("{dur} · 初连{init}")
    }
}

#[allow(clippy::too_many_arguments)]
// 结合语言、暂停标志、流尺寸、帧率码率、跳帧比例、路径与分段延迟生成 StatsPanel。
// 首帧及降级提示允许缺失，函数只负责展示格式，不读取网络或修改窗口。
fn stats_panel(
    english: bool,
    paused: bool,
    stream: Option<(u32, u32)>,
    (fps, mbps, skipped): (u64, f64, f64),
    (path, path_rtt): (net::PathKind, f64),
    [host_ms, net_ms, local_ms]: [f64; 3],
    input_ms: f64,
    first_frame: Option<FirstFrameMetrics>,
    degrade_hint: Option<&str>,
) -> StatsPanel {
    use net::PathKind;
    use toolbar::Tone;

    let tr = |zh, en| if english { en } else { zh };
    let (path_ui, tone) = match path {
        PathKind::None => (tr("无通路", "No path"), Tone::Bad),
        PathKind::Direct => (tr("直连", "Direct"), Tone::Good),
        PathKind::Relay => (tr("中转", "Relay"), Tone::Fair),
        PathKind::Public => (tr("公共节点", "Public relay"), Tone::Bad),
    };
    let rtt = (path != PathKind::None && path_rtt.is_finite()).then(|| {
        if path_rtt > 0.0 && path_rtt < 1.0 {
            "<1 ms".to_string()
        } else {
            format!("{path_rtt:.0} ms")
        }
    });
    let route = match &rtt {
        Some(ms) => format!("{path_ui} · {} {ms}", tr("往返", "RTT")),
        None => path_ui.to_string(),
    };
    let (tone, badge) = match (path, &rtt) {
        _ if paused => (Tone::Bad, tr("正在找直连…", "Finding direct path…").to_string()),
        (PathKind::Direct | PathKind::Relay, Some(ms)) => (tone, format!("{path_ui} · {ms}")),
        _ => (tone, path_ui.to_string()),
    };

    // 没有选中路径时底层返回零，这不代表实际测得零延迟。
    let net_ms = if rtt.is_some() { net_ms } else { f64::NAN };
    let ms = |v: f64| if v.is_finite() { format!("{v:.0} ms") } else { "—".to_string() };
    let part = |v: f64| if v.is_finite() { format!("{v:.1}") } else { "—".to_string() };
    let resolution = stream.map_or_else(|| "—".to_string(), |(w, h)| format!("{w}×{h}"));
    let mut rows = vec![
        (
            tr("画面", "Display").to_string(),
            format!("{resolution} · {fps} {} · {mbps:.1} Mbps", tr("帧/秒", "fps")),
        ),
        (tr("会话线路", "Session route").to_string(), route),
        (tr("画面延迟约", "Display latency").to_string(), ms(host_ms + net_ms + local_ms)),
        (
            tr("被控端 + 网络 + 本机", "Host + Net + Local").to_string(),
            format!("{} + {} + {} ms", part(host_ms), part(net_ms), part(local_ms)),
        ),
        (tr("键鼠往返", "Input RTT").to_string(), ms(input_ms)),
        (tr("跳帧", "Skipped frames").to_string(), format!("{skipped:.1}%")),
        (tr("打开会话到首帧", "Session to first frame").to_string(), format_first_frame(english, first_frame)),
    ];
    if let Some(tip) = degrade_hint {
        rows.push((tr("网络提示", "Network tip").to_string(), tip.to_string()));
    }
    StatsPanel { tone, badge, rows }
}

// 所有平台将统计写入 stderr，stdout 留给 Runtime 状态协议。
// 统计任务从启动参数复制的独立配置，无需长期借用 ViewerOptions。
pub(super) struct StatsOptions {
    // 启用时按周期追加采样行，已有文件不重复写列名。
    csv: Option<PathBuf>,
    // 自动关闭时限，未设置时由窗口生命周期控制退出。
    seconds: Option<u64>,
}

impl StatsOptions {
    // 仅提取统计文件和运行时限，其他连接参数留在启动对象内。
    pub(super) fn new(args: &ViewerOptions) -> Self {
        Self {
            csv: args.csv.clone(),
            seconds: args.seconds,
        }
    }
}

// 从 sh、wstate、counters 采集会话、窗口和接收信息，使用 encoder 标记数据来源。
// 按 options 更新工具栏、写入可选 CSV 并处理自动退出，文件操作错误返回给统计任务。
pub(super) async fn stats_loop(
    sh: Arc<Shared>,
    wstate: Arc<WindowState>,
    counters: Arc<Mutex<RxCounters>>,
    encoder: String,
    options: StatsOptions,
) -> Result<()> {
    use std::io::Write;
    let StatsOptions { csv, seconds } = options;
    // 文件按追加模式打开，同一路径多次运行时保留原有采样记录。
    let mut file = match &csv {
        Some(p) => {
            let new = !p.exists();
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
            if new {
                writeln!(f, "{CSV_HEADER}")?;
            }
            Some(f)
        }
        None => None,
    };
    let mut last_path = String::new();
    let mut last_reported_route: Option<(net::PathKind, Option<u64>)> = None;
    let mut direct_report = DirectReport::default();
    let mut session_epoch = 1u64;
    let mut last_conn_id = sh.connection.current().stable_id();
    let mut host_sample_seq = 0u64;
    let mut stalled_since = None;
    let mut no_present_ticks = 0u32;
    let mut last_tick = Instant::now();
    let mut degrade_hint: Option<String> = None;
    let mut degrade_hint_checked: Option<Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    // 定时器第一次 tick 会立即完成，先消费它，再采集第一个完整周期。
    tick.tick().await;
    for t in 1u64.. {
        tick.tick().await;
        let window_ms = last_tick.elapsed().as_millis() as u64;
        last_tick = Instant::now();
        if sh.lifecycle.is_stopping() || wstate.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        let picture_age = sh.metrics.last_picture.lock().unwrap().map(|p| p.elapsed().as_secs_f64() * 1000.0);
        let age_str = picture_age.map_or_else(String::new, |a| format!("{a:.1}"));
        // 每轮读取当前连接快照，避免重连之后继续向旧传输查询路径。
        let conn = sh.connection.current();
        let conn_id = conn.stable_id();
        if conn_id != last_conn_id {
            last_conn_id = conn_id;
            session_epoch += 1;
        }
        let reconnecting = sh.connection.reconnecting.load(Ordering::Relaxed) || match conn.close_reason() {
            Some(reason) if privacy_rebind(&reason) || rejoin_for(&reason, sh.connection.silent.load(Ordering::SeqCst)).is_some() => true,
            Some(_) => return Ok(()),
            None => false,
        };
        // 重连期间单独记录状态，不沿用旧帧率与延迟；自动关闭时限依然有效。
        if reconnecting {
            if let Some(f) = file.as_mut() {
                writeln!(
                    f,
                    "{t},0,0.00,,none,,,,,,,,,,,,,,,,,,,,,,,,,,{session_epoch},{window_ms},reconnecting,,0,0,0,{age_str}",
                )?;
            }
            if seconds.is_some_and(|s| t >= s) {
                window::close();
                return Ok(());
            }
            continue;
        }
        // 整批取出样本再计算百分位，缩短持锁时间，渲染和接收线程可以立即写入下一周期。
        let r = std::mem::take(&mut *sh.metrics.render.lock().unwrap());
        let host_opt = sh.metrics.host.lock().unwrap().take();
        let host_seq_str = if host_opt.is_some() {
            host_sample_seq += 1;
            host_sample_seq.to_string()
        } else {
            String::new()
        };
        let host = host_opt.unwrap_or_default();
        let has_host = !host_seq_str.is_empty();
        let inp = std::mem::take(&mut *sh.metrics.input_rtt.lock().unwrap());
        let k = std::mem::take(&mut *counters.lock().unwrap());
        let (path, path_addr, path_rtt) = net::selected_path(&conn);
        if path_addr != last_path {
            log!("path now {path_addr} ({path_rtt:.0} ms); open: {}", net::describe_paths(&conn));
            // path_addr 仅用于检测变化；日志通过选中路径重新提取脱敏后的地址。
            if let Some((previous, _)) = last_reported_route {
                sh.context.trace.record(|| tracing::info!(target: "route", previous = path_kind_code(previous),
                    current = path_kind_code(path), rtt_ms = %format_rtt_wire(path, path_rtt), "Connection route changed"));
                connect::log_selected_route(&sh.context.trace, &conn);
            }
            last_path = path_addr;
        }
        // 先把 RTT 归到稳定的显示区间，再判断是否需要发布新线路状态。
        let rtt_bucket = if path == net::PathKind::None || !path_rtt.is_finite() || path_rtt <= 0.0 {
            None
        } else if path_rtt < 1.0 {
            Some(0)
        } else {
            Some(path_rtt.round() as u64)
        };
        let route_key = (path, rtt_bucket);
        if last_reported_route != Some(route_key) {
            last_reported_route = Some(route_key);
            route_status(path, path_rtt);
        }
        direct_report.observe(&conn, &sh.context.node_request);
        let ms = |us: u32| us as f64 / 1000.0;
        let (host_ms, local_ms) = (percentile(&r.host_ms, 50.0), percentile(&r.local_ms, 50.0));
        // 从整帧往返时间减去估算的确认回程，结果至少取路径 RTT 的一半；这是估计值。
        let frame_rtt = ms(host.frame_rtt_p50_us);
        let net_ms = (frame_rtt - path_rtt / 2.0).max(path_rtt / 2.0);
        let total = host_ms + net_ms + local_ms;
        let (in50, in95) = (percentile(&inp, 50.0), percentile(&inp, 95.0));
        let skipped = host.skipped_pm as f64 / 10.0;
        let mbps = k.bytes as f64 * 8.0 / 1e6;
        let rate_mbps = host.rate_kbps as f64 / 1000.0;
        let decode_ms = percentile(&r.decode_ms, 50.0);
        #[cfg(windows)]
        let stream = wstate.stream_size();
        #[cfg(not(windows))]
        let stream = Some(*wstate.stream.lock().unwrap()).filter(|&(w, h)| w > 0 && h > 0);
        let paused = sh.presentation.paused.load(Ordering::Relaxed);
        let first_frame = *sh.metrics.startup.first_frame.lock().unwrap();
        // 公共路径或高延迟中转可能需要额外提示，限制诊断查询频率以减少本机 IPC。
        let degraded = paused
            || path == net::PathKind::Public
            || (path == net::PathKind::Relay && path_rtt.is_finite() && path_rtt >= 150.0);
        let active_degrade_hint = if degraded {
            if degrade_hint_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(15)) {
                let en = is_en();
                degrade_hint = tokio::task::spawn_blocking(move || crate::doctor::session_degrade_hint(en))
                    .await
                    .ok()
                    .flatten();
                degrade_hint_checked = Some(Instant::now());
            }
            degrade_hint.as_deref()
        } else {
            None
        };
        let StatsPanel { tone, badge, rows } = stats_panel(
            is_en(),
            paused,
            stream,
            (r.presented, mbps, skipped),
            (path, path_rtt),
            [host_ms, net_ms, local_ms],
            in50,
            first_frame,
            active_degrade_hint,
        );
        let raw_hint = sh.presentation.hint.load(Ordering::Relaxed);
        // 只复用每秒的统计快照。静态桌面没有新帧很常见，持续收到完整帧却不再呈现才报警。
        let interval = if sh.context.trace.enabled(tracing::Level::TRACE) { 5 } else { 30 };
        if t % interval == 0 {
            sh.context.trace.record(|| tracing::debug!(target: "performance", path = path_kind_code(path), rtt_ms = %format_rtt_wire(path, path_rtt),
                fps = r.presented, bitrate_mbps = %format_args!("{mbps:.2}"), lost = k.lost, ready_frames = k.ready_frames,
                decode_errors = r.errors, resolution = %stream.map_or_else(|| "unknown".into(), |(w, h)| format!("{w}x{h}")), paused, window_ms, "Session statistics"));
        }
        // 只有正常展示阶段且有可用帧却没有呈现时才累计停滞，暂停及重连不计入。
        let monitoring = first_frame.is_some() && !paused && raw_hint == crate::proto::HINT_NONE
            && !sh.presentation.waiting.load(Ordering::Relaxed) && !sh.connection.reconnecting.load(Ordering::Relaxed)
            && wstate.focused.load(Ordering::Relaxed);
        if !monitoring || r.presented > 0 || k.ready_frames == 0 {
            no_present_ticks = 0;
            if !monitoring { stalled_since = None; }
            if r.presented > 0 && let Some(start) = stalled_since.take() {
                sh.context.trace.record(|| tracing::info!(target: "performance", elapsed_ms = Instant::now().duration_since(start).as_millis(), "Presentation resumed"));
            }
        } else {
            no_present_ticks += 1;
            if no_present_ticks == 3 && stalled_since.is_none() {
                stalled_since = Some(Instant::now());
                sh.context.trace.record(|| tracing::warn!(target: "performance", ready_frames = k.ready_frames, decode_errors = r.errors, "Frames received without presentation"));
            }
        }
        let hint = hint_text(raw_hint);
        let no_sas = sh.presentation.no_sas.lock().unwrap().is_some_and(|t| t.elapsed() < NO_SAS_SHOWN);
        // 临时的安全注意序列失败提示不能覆盖锁屏、权限或屏幕不可用等主要状态。
        let shown = if no_sas && matches!(raw_hint, crate::proto::HINT_NONE | crate::proto::HINT_ELEVATED) {
            hint_text(crate::proto::HINT_NO_SAS)
        } else {
            hint
        };
        match shown {
            Some((text, lines)) => toolbar::update(toolbar::Tone::Bad, text.to_string(), [lines, rows].concat(), true),
            None => toolbar::update(tone, badge, rows, paused),
        }
        let my_window = net::path_congestion(&conn).map_or(0, |c| c.0 / 1000);
        let stats_line = format!(
            "{t:>4}s {:>3} fps {mbps:>5.1}/{rate_mbps:>4.1} Mbps {} {path_rtt:>5.1} ms | host {host_ms:>5.1} (enc {:>4.1}) net {net_ms:>5.1} local {local_ms:>5.1} = {total:>5.1} ms | decode {decode_ms:>4.1} ms | input {in50:>5.1}/{in95:>5.1} ms | skip {skipped:>4.1}% | size {:>3}/{:>4}% | lost {} keyreq {} resent {}/{} | fec {} rec {} fail {} gap {:.0} ms | own window {my_window} KB",
            r.presented,
            net::path_label(path),
            ms(host.encode_p50_us),
            host.size_p50_pct,
            host.size_max_pct,
            k.lost,
            k.key_requests,
            k.resend_saved,
            k.resend_asked,
            k.fec_pct,
            k.recovered,
            k.failed,
            r.max_gap_ms,
        );
        if !crate::session_log::write(&stats_line) {
            eprintln!("{stats_line}");
        }
        // 写入本周期快照。没有主机样本的列留空，避免把数据缺失误解为真实零值。
        if let Some(f) = file.as_mut() {
            let state = if paused {
                "paused"
            } else if !sh.metrics.first_present.is_completed() {
                "waiting_first"
            } else {
                "active"
            };
            let rate_str = if has_host { format!("{rate_mbps:.2}") } else { String::new() };
            let fr50_str = if has_host { format!("{frame_rtt:.2}") } else { String::new() };
            let fr95_str = if has_host { format!("{:.2}", ms(host.frame_rtt_p95_us)) } else { String::new() };
            let enc_str = if has_host { format!("{:.2}", ms(host.encode_p50_us)) } else { String::new() };
            let skip_str = if has_host { format!("{skipped:.1}") } else { String::new() };
            let sz50_str = if has_host { host.size_p50_pct.to_string() } else { String::new() };
            let szmax_str = if has_host { host.size_max_pct.to_string() } else { String::new() };
            writeln!(
                f,
                "{t},{},{mbps:.2},{rate_str},{},{path_rtt:.2},{fr50_str},{fr95_str},{host_ms:.2},{:.2},{enc_str},{decode_ms:.2},{local_ms:.2},{:.2},{total:.2},{in50:.2},{in95:.2},{skip_str},{sz50_str},{szmax_str},{},{},{},{},{},{},{},{:.1},{},{},{session_epoch},{window_ms},{state},{host_seq_str},{},{},{},{age_str}",
                r.presented,
                net::path_label(path),
                percentile(&r.host_ms, 95.0),
                percentile(&r.local_ms, 95.0),
                k.key_requests,
                k.lost,
                r.errors,
                k.recovered,
                k.failed,
                k.sim_dropped,
                k.fec_pct,
                r.max_gap_ms,
                k.resend_asked,
                k.resend_saved,
                k.rx_shard_bytes,
                k.frames,
                k.ready_frames,
            )?;
        }
        if t == 1 {
            log!("encoder on host: {encoder}");
        }
        // 达到启动参数指定的秒数时请求原生窗口关闭，由会话主线统一回收任务。
        if seconds.is_some_and(|s| t >= s) {
            window::close();
            return Ok(());
        }
    }
    bail!("unreachable")
}
