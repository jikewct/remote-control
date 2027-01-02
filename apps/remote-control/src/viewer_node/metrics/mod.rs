//! 窗口内的首帧计时和周期采样。统计任务读取样本并生成日志、面板与 CSV。

mod stats;
pub(super) use stats::{StatsOptions, stats_loop};

use crate::viewer_node::{AtomicBool, Connection, Duration, HostStats, Instant, Mutex, Once, Ordering, ViewerTrace, event, log, net};

// 周期性统计和一次性启动计时分开保存，取走周期样本不会重置首帧。
pub(super) struct SessionMetrics {
    // 渲染线程更新，统计线程按周期取走。
    pub render: Mutex<RenderSecond>,
    // 最新主机报告，消费后为空，避免重复统计旧数据。
    pub host: Mutex<Option<HostStats>>,
    // 控制 Ping 到 Pong 的往返时间样本。
    pub input_rtt: Mutex<Vec<f64>>,
    // 验证脚本收到的归一化指针坐标。
    pub probe: Mutex<Vec<(u16, u16)>>,
    // 限制每个窗口只触发一次首帧回调。
    pub first_present: Once,
    // 跨连接保留的启动时间轴。
    pub startup: StartupTiming,
    // 最近一次画面呈现时间，未呈现时为空。
    pub last_picture: Mutex<Option<Instant>>,
}

impl SessionMetrics {
    // 用首拨记录建立采样容器，启动时既没有主机样本，也没有可报告的首帧。
    pub(super) fn new(initial: InitialDial) -> Self {
        Self {
            render: Mutex::default(),
            host: Mutex::default(),
            input_rtt: Mutex::default(),
            probe: Mutex::default(),
            first_present: Once::new(),
            startup: StartupTiming::new(initial),
            last_picture: Mutex::default(),
        }
    }

    // 以 shown_at 为终点，结合 conn 当前路径及可选 idr 计算首帧指标，同时写入日志与 SDK 状态。
    pub(super) fn record_first_frame(&self, trace: &ViewerTrace, conn: &Connection, shown_at: Instant, idr: Option<Instant>) {
        // 建连时可能经中转，首帧时可能已迁移到直连。比较两个快照时不要直接推断发生了重拨。
        let (frame_path, _, frame_rtt_ms) = net::selected_path(conn);
        let conn_to_frame_ms = shown_at.duration_since(self.startup.initial.connected_at).as_millis() as u64;
        let viewer_total_ms = shown_at.duration_since(self.startup.initial.t_start).as_millis() as u64;
        let metrics = FirstFrameMetrics {
            dial_ms: self.startup.initial.dial_ms,
            conn_to_frame_ms,
            viewer_total_ms,
            init_path: self.startup.initial.init_path,
            init_rtt_ms: self.startup.initial.init_rtt_ms,
        };
        *self.startup.first_frame.lock().unwrap() = Some(metrics);
        // 人工确认或公共中转暂停会增加总耗时，保留标志便于解释不同启动样本的差异。
        let mut flags = Vec::new();
        if self.startup.saw_waiting.load(Ordering::Relaxed) {
            flags.push("waited_approval");
        }
        if self.startup.saw_paused.load(Ordering::Relaxed) {
            flags.push("paused_public");
        }
        let flags_str = flags.join(",");
        let flags_log = if flags_str.is_empty() {
            String::new()
        } else {
            format!(", flags={flags_str}")
        };
        let stamp = |a: Option<Instant>, b: Option<Instant>| match (a, b) {
            (Some(a), Some(b)) if b >= a => b.duration_since(a).as_millis().to_string(),
            (Some(a), Some(b)) => format!("-{}", a.duration_since(b).as_millis()),
            _ => "n/a".into(),
        };
        let start = &self.startup.initial;
        let hello = self.startup.hello.get().copied();
        let info = self.startup.info.get().copied();
        let click_to_dial = start.dial_at.duration_since(start.t_start).as_millis();
        let quic_to_hello = stamp(Some(start.connected_at), hello);
        let capability_wait = start.capability_wait.as_millis();
        let hello_to_info = stamp(hello, info);
        let info_to_idr = stamp(info, idr);
        let idr_to_present = stamp(idr, Some(shown_at));
        // 使用实际首次呈现时刻。解码器收到数据并不代表用户已经看到画面。
        trace.record(|| tracing::info!(target: "render", total_elapsed_ms = metrics.viewer_total_ms,
            path = path_kind_code(frame_path), rtt_ms = %format_rtt_wire(frame_path, frame_rtt_ms), "First frame displayed"));
        trace.record(|| tracing::debug!(target: "render", click_to_dial_ms = click_to_dial, dial_ms = metrics.dial_ms,
            quic_to_hello_ms = %quic_to_hello, capability_wait_ms = capability_wait, hello_to_info_ms = %hello_to_info,
            info_to_idr_ms = %info_to_idr, idr_to_present_ms = %idr_to_present, "First frame timing breakdown"));
        log!("first picture shown");
        log!(
            "startup summary: click_to_dial={click_to_dial} ms, dial_ms={}, quic_to_hello={quic_to_hello} ms, capability_wait={capability_wait} ms, hello_to_info={hello_to_info} ms, info_to_idr={info_to_idr} ms, idr_to_present={idr_to_present} ms, conn_to_frame={} ms, viewer_total={} ms, init={} ({}), frame={} ({}), funnel=[{}]{flags_log}",
            metrics.dial_ms,
            metrics.conn_to_frame_ms,
            metrics.viewer_total_ms,
            path_kind_code(metrics.init_path),
            format_rtt_log(metrics.init_path, metrics.init_rtt_ms),
            path_kind_code(frame_path),
            format_rtt_log(frame_path, frame_rtt_ms),
            format_dial_funnel(&self.startup.initial.funnel, self.startup.initial.retried),
        );
        event::first_frame_status(&metrics, frame_path, frame_rtt_ms, &flags_str);
    }
}

/// 渲染线程在采样周期内累加，统计线程整组取走并留下新的空计数器。
#[derive(Default)]
pub(super) struct RenderSecond {
    // 实际提交显示的画面数，不包括解码后被更新帧取代的画面。
    pub(super) presented: u64,
    // 成功产出图像的次数，可大于实际显示帧数。
    pub(super) decoded: u64,
    // 每次解码耗时样本，单位为毫秒。
    pub(super) decode_ms: Vec<f64>,
    /// 分片收齐到完成呈现的时间，包括排队及解码。
    pub(super) local_ms: Vec<f64>,
    // 已呈现画面携带的主机处理耗时，转换为毫秒后累计。
    pub(super) host_ms: Vec<f64>,
    // 本周期记录到的解码或呈现错误数。
    pub(super) errors: u64,
    /// 本周期内结束的相邻两次呈现之间的最大间隔，单位为毫秒。
    pub(super) max_gap_ms: f64,
}

#[derive(Clone, Debug)]
// 保存启动和首拨的单调时钟快照，后续路径迁移不改变这份历史记录。
pub(super) struct InitialDial {
    // Viewer 启动计时基准。
    pub(super) t_start: Instant,
    // 开始执行网络拨号的时刻。
    pub(super) dial_at: Instant,
    // 网络与能力探测汇合后额外等待的时长。
    pub(super) capability_wait: Duration,
    // 包含必要补拨的网络耗时，单位为毫秒。
    pub(super) dial_ms: u64,
    // 连接建立时刻，作为连接到首帧的计时起点。
    pub(super) connected_at: Instant,
    // 刚连通时传输层选择的路径。
    pub(super) init_path: net::PathKind,
    // 初始路径往返时间，单位为毫秒。
    pub(super) init_rtt_ms: f64,
    // 底层记录的候选数量、阶段耗时与回退原因。
    pub(super) funnel: net::DialFunnel,
    // 首拨失败后是否又执行过一次拨号。
    pub(super) retried: bool,
}

#[derive(Clone, Copy, Debug)]
// 首帧实际呈现后冻结的启动指标，供工具栏重复读取。
pub(super) struct FirstFrameMetrics {
    // 网络拨号总毫秒数。
    pub(super) dial_ms: u64,
    // 从 QUIC 连通到实际显示第一帧的毫秒数。
    pub(super) conn_to_frame_ms: u64,
    // 从启动计时起点到实际显示第一帧的毫秒数。
    pub(super) viewer_total_ms: u64,
    // 建连时的线路类型，可能与首帧所在路径不同。
    pub(super) init_path: net::PathKind,
    // 建连时测得的往返毫秒数。
    pub(super) init_rtt_ms: f64,
}

// 记录启动过程的里程碑，跨服务交接保留第一次成功的时间。
pub(super) struct StartupTiming {
    // 首拨完成时的只读快照。
    pub(super) initial: InitialDial,
    // 首次完整写入 Hello 的时刻。
    pub(super) hello: std::sync::OnceLock<Instant>,
    // 首次收到画面参数的时刻。
    pub(super) info: std::sync::OnceLock<Instant>,
    // 实际呈现前为空，呈现后供统计任务读取。
    pub(super) first_frame: Mutex<Option<FirstFrameMetrics>>,
    // 启动期间是否经历过远端人工确认。
    pub(super) saw_waiting: AtomicBool,
    // 启动期间是否因路径限制暂停过。
    pub(super) saw_paused: AtomicBool,
}

impl StartupTiming {
    // 保存 initial，其他里程碑留空，避免把未发生的阶段记作零耗时。
    pub(super) fn new(initial: InitialDial) -> Self {
        Self {
            initial,
            hello: Default::default(), info: Default::default(),
            first_frame: Mutex::new(None),
            saw_waiting: AtomicBool::new(false),
            saw_paused: AtomicBool::new(false),
        }
    }
}

// 返回 SDK 约定的稳定路径标识，界面语言变化不会改变字段值。
pub(super) fn path_kind_code(kind: net::PathKind) -> &'static str {
    match kind {
        net::PathKind::None => "none",
        net::PathKind::Direct => "direct",
        net::PathKind::Relay => "relay",
        net::PathKind::Public => "public",
    }
}

// 日志面向人阅读，未测得的往返时间标记为待定，亚毫秒样本保留量级。
pub(super) fn format_rtt_log(kind: net::PathKind, rtt_ms: f64) -> String {
    if kind == net::PathKind::None || !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        "pending".to_string()
    } else if rtt_ms < 1.0 {
        "<1 ms".to_string()
    } else {
        format!("{rtt_ms:.0} ms")
    }
}

// 将有效 RTT 格式化到十分之一毫秒；不可用时返回协议占位符，避免与零延迟混淆。
pub(super) fn format_rtt_wire(kind: net::PathKind, rtt_ms: f64) -> String {
    if kind == net::PathKind::None || !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        "-".to_string()
    } else {
        format!("{rtt_ms:.1}")
    }
}

// 汇总本次探路计数与耗时，并按需追加回退、清理超时和补拨标志。
pub(super) fn format_dial_funnel(f: &net::DialFunnel, retried: bool) -> String {
    let mut s = format!(
        "lan={} overlay={} wan={} v6={} relays={} warmup={}ms primary={}ms total={}ms",
        f.lan_v4,
        f.overlay_v4,
        f.wan_v4,
        f.ipv6,
        f.relay_count,
        f.warmup_wait_ms,
        f.primary_elapsed_ms,
        f.total_elapsed_ms,
    );
    if let Some(reason) = f.fallback_reason {
        s.push_str(&format!(" fallback={reason:?}"));
    }
    if f.clear_ip_addrs_timed_out {
        s.push_str(" clear_ip_timeout");
    }
    if retried {
        s.push_str(" retried");
    }
    s
}
