use super::*;

/// Filled by the render thread, emptied once a second.
#[derive(Default)]
pub(super) struct RenderSecond {
    pub(super) presented: u64,
    pub(super) decoded: u64,
    pub(super) decode_ms: Vec<f64>,
    /// Frame complete (all shards here) to Present returned.
    pub(super) local_ms: Vec<f64>,
    pub(super) host_ms: Vec<f64>,
    pub(super) errors: u64,
    /// Longest time between two shown pictures that ended in this second.
    pub(super) max_gap_ms: f64,
}

/// Keep pause reads lock-free, but serialize changes with the status line and
/// reconnect banner. An aborted reader may still be finishing a message.
#[derive(Default)]
pub(super) struct PauseStatus {
    on: AtomicBool,
    reader: Mutex<ReaderStatus>,
}

#[derive(Default)]
struct ReaderStatus {
    generation: u64,
    ready: bool,
}

impl PauseStatus {
    pub(super) fn load(&self, order: Ordering) -> bool {
        self.on.load(order)
    }

    pub(super) fn begin_reader(&self) -> u64 {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        reader.generation
    }

    pub(super) fn begin_reconnect(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        emit("connecting");
    }

    pub(super) fn set(&self, reader: u64, on: bool, emit: impl FnOnce(&'static str)) {
        let current = self.reader.lock().unwrap();
        if current.generation != reader || self.on.swap(on, Ordering::SeqCst) == on { return; }
        // 握手期间的恢复不能让 SDK 提前进入已连接状态，窗口就绪后统一上报。
        if !on && !current.ready { return; }
        emit(if on { "paused" } else { "resumed" });
    }

    pub(super) fn report_connected(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.ready = true;
        if !self.load(Ordering::SeqCst) {
            emit("connected");
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct InitialDial {
    pub(super) t_start: Instant,
    pub(super) dial_at: Instant,
    pub(super) capability_wait: Duration,
    pub(super) dial_ms: u64,
    pub(super) connected_at: Instant,
    pub(super) init_path: net::PathKind,
    pub(super) init_rtt_ms: f64,
    pub(super) funnel: net::DialFunnel,
    pub(super) retried: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct FirstFrameMetrics {
    pub(super) dial_ms: u64,
    pub(super) conn_to_frame_ms: u64,
    pub(super) viewer_total_ms: u64,
    pub(super) init_path: net::PathKind,
    pub(super) init_rtt_ms: f64,
}

pub(super) struct StartupTiming {
    pub(super) initial: InitialDial,
    pub(super) hello: std::sync::OnceLock<Instant>,
    pub(super) info: std::sync::OnceLock<Instant>,
    pub(super) first_frame: Mutex<Option<FirstFrameMetrics>>,
    pub(super) saw_waiting: AtomicBool,
    pub(super) saw_paused: AtomicBool,
}

impl StartupTiming {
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

pub(super) fn path_kind_code(kind: net::PathKind) -> &'static str {
    match kind {
        net::PathKind::None => "none",
        net::PathKind::Direct => "direct",
        net::PathKind::Relay => "relay",
        net::PathKind::Public => "public",
    }
}

pub(super) fn format_rtt_log(kind: net::PathKind, rtt_ms: f64) -> String {
    if kind == net::PathKind::None || !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        "pending".to_string()
    } else if rtt_ms < 1.0 {
        "<1 ms".to_string()
    } else {
        format!("{rtt_ms:.0} ms")
    }
}

pub(super) fn format_rtt_wire(kind: net::PathKind, rtt_ms: f64) -> String {
    if kind == net::PathKind::None || !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        "-".to_string()
    } else {
        format!("{rtt_ms:.1}")
    }
}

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

/// 每个窗口只分配一个 Arc<Shared>。各组按职责借用，跨重连保留。
pub(super) struct Shared {
    pub context: SessionContext,
    pub metrics: SessionMetrics,
    pub presentation: PresentationState,
    pub controls: ControlState,
    pub lifecycle: SessionLifecycle,
    pub connection: ConnectionStatus,
}

pub(super) struct SessionMetrics {
    pub render: Mutex<RenderSecond>,
    pub host: Mutex<Option<HostStats>>,
    pub input_rtt: Mutex<Vec<f64>>,
    pub probe: Mutex<Vec<(u16, u16)>>,
    pub first_present: Once,
    pub startup: StartupTiming,
    pub last_picture: Mutex<Option<Instant>>,
}

impl SessionMetrics {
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
}

/// 主机批准、暂停、画面提示及脚本截图均属于当前窗口。
#[derive(Default)]
pub(super) struct PresentationState {
    pub shot: Mutex<Option<PathBuf>>,
    pub waiting: AtomicBool,
    pub paused: PauseStatus,
    pub hint: AtomicU8,
    pub no_sas: Mutex<Option<Instant>>,
}

/// 会话级输入和能力协商通道。切换连接时只替换视频接收事件的发送端。
pub(super) struct ControlState {
    pub ctrl: CtrlTx,
    pub caps: watch::Sender<u8>,
    pub gamepad: Mutex<Option<crate::gamepad::GamepadViewer>>,
    pub gamepad_ready: Arc<AtomicBool>,
    pub rx_events: Mutex<Option<mpsc::UnboundedSender<rc_viewer::video_rx::RxEvent>>>,
}

impl ControlState {
    pub(super) fn new(ctrl: CtrlTx, caps: watch::Sender<u8>) -> Self {
        Self { ctrl, caps, gamepad: Mutex::default(), gamepad_ready: Arc::default(), rx_events: Mutex::default() }
    }
}

/// 线路由连接管理器独占。统计与首帧只读取已确认的连接快照。
pub(super) struct ConnectionStatus {
    current: watch::Receiver<Connection>,
    pub reconnecting: AtomicBool,
    last_heard: Mutex<Instant>,
    pub silent: AtomicBool,
}

impl ConnectionStatus {
    pub(super) fn new(current: watch::Receiver<Connection>) -> Self {
        Self {
            current,
            reconnecting: AtomicBool::new(false),
            last_heard: Mutex::new(Instant::now()),
            silent: AtomicBool::new(false),
        }
    }
    pub(super) fn current(&self) -> Connection {
        self.current.borrow().clone()
    }

    pub(super) fn note_activity(&self) {
        *self.last_heard.lock().unwrap() = Instant::now();
    }

    pub(super) fn quiet_for(&self) -> Duration {
        self.last_heard.lock().unwrap().elapsed()
    }

    pub(super) fn resume(&self) {
        self.note_activity();
        self.silent.store(false, Ordering::SeqCst);
        self.reconnecting.store(false, Ordering::SeqCst);
    }
}

impl Shared {
    pub(super) fn on_first_frame(&self, idr: Option<Instant>) {
        // 由各平台确认画面首次呈现后调用。先记录时间，再取锁读取当前连接，减少计时偏差。
        let shown_at = Instant::now();
        let conn = self.connection.current();
        self.metrics.record_first_frame(&self.context.trace, &conn, shown_at, idr);
    }
}

impl SessionMetrics {
    fn record_first_frame(&self, trace: &ViewerTrace, conn: &Connection, shown_at: Instant, idr: Option<Instant>) {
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
        println!(
            "@status first_frame\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            metrics.dial_ms,
            metrics.conn_to_frame_ms,
            metrics.viewer_total_ms,
            path_kind_code(metrics.init_path),
            format_rtt_wire(metrics.init_path, metrics.init_rtt_ms),
            path_kind_code(frame_path),
            format_rtt_wire(frame_path, frame_rtt_ms),
            flags_str,
        );
    }
}
