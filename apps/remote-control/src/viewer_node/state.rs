use super::*;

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

/// 快速读取只看原子值；改变暂停状态与发送 SDK 事件必须按同一顺序完成，防止刚被取消的旧读任务覆盖新状态。
#[derive(Default)]
pub(super) struct PauseStatus {
    // 窗口当前是否处于暂停中，渲染与统计路径均可读取。
    on: AtomicBool,
    // 串行校验控制流代次及窗口就绪状态。
    reader: Mutex<ReaderStatus>,
}

#[derive(Default)]
// 每次换控制读任务都分配新代次，防止旧任务迟到的消息改变新连接。
struct ReaderStatus {
    // 当前被允许更新暂停状态的读任务编号。
    generation: u64,
    // 本轮是否已允许对外报告连接可用。
    ready: bool,
}

impl PauseStatus {
    // 按调用方指定的内存顺序读取暂停标记，不获取读任务状态锁。
    pub(super) fn load(&self, order: Ordering) -> bool {
        self.on.load(order)
    }

    // 建立新的读取代次，清除就绪及暂停标志，返回后续调用 set 必须携带的编号。
    pub(super) fn begin_reader(&self) -> u64 {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        reader.generation
    }

    // 立即使旧编号失效，在同一临界区用 emit 上报正在连接，避免迟到的恢复覆盖重连提示。
    pub(super) fn begin_reconnect(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        emit("connecting");
    }

    // 只有当前 reader 首次切换到 on 指定的状态才通知；握手结束前不会提前上报恢复。
    pub(super) fn set(&self, reader: u64, on: bool, emit: impl FnOnce(&'static str)) {
        let current = self.reader.lock().unwrap();
        if current.generation != reader || self.on.swap(on, Ordering::SeqCst) == on { return; }
        // 握手期间的恢复不能让 SDK 提前进入已连接状态，窗口就绪后统一上报。
        if !on && !current.ready { return; }
        emit(if on { "paused" } else { "resumed" });
    }

    // 标记本轮已就绪，若正暂停则保留暂停提示，待主机恢复画面后再通知。
    pub(super) fn report_connected(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.ready = true;
        if !self.load(Ordering::SeqCst) {
            emit("connected");
        }
    }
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

/// 每个窗口只分配一个 Arc<Shared>。各组按职责借用，跨重连保留。
// 同一窗口的跨线程共享数据。连接管理器独占线路替换权，其他任务只获得必要的快照与通道。
pub(super) struct Shared {
    // 重连不变的设备身份和权限。
    pub context: SessionContext,
    // 供接收、渲染和统计任务交换的采样数据。
    pub metrics: SessionMetrics,
    // 等待批准、暂停、远端提示和截图请求。
    pub presentation: PresentationState,
    // 面向窗口的控制入口和能力更新通道。
    pub controls: ControlState,
    // 整个会话的停止意图，不能与单条连接结束混淆。
    pub lifecycle: SessionLifecycle,
    // 观察当前连接及最近的主机活动。
    pub connection: ConnectionStatus,
}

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
}

/// 主机批准、暂停、画面提示及脚本截图均属于当前窗口。
#[derive(Default)]
// 画面相关的异步通知。控制读任务写入，窗口、渲染与统计任务按需读取。
pub(super) struct PresentationState {
    // 下一次保存画面时使用的本机路径，由渲染端消费。
    pub shot: Mutex<Option<PathBuf>>,
    // 远端是否正在等待用户确认，影响握手等待上限。
    pub waiting: AtomicBool,
    // 带读任务代次校验的暂停状态。
    pub paused: PauseStatus,
    // 主机当前提示码，用来判断是否可以等待真实视频。
    pub hint: AtomicU8,
    // 最近一次安全注意序列失败的时刻，提示可自动过期。
    pub no_sas: Mutex<Option<Instant>>,
}

/// 会话级输入和能力协商通道。切换连接时只替换视频接收事件的发送端。
// 长期控制发送端与单轮接收器的通知入口具有不同生命周期。
pub(super) struct ControlState {
    // 跨重连复用的窗口控制发送端。
    pub ctrl: CtrlTx,
    // 解码器通过此通道缩减能力，管理器接收变化并通知主机。
    pub caps: watch::Sender<u8>,
    // 可选手柄实例，退出时取出并释放。
    pub gamepad: Mutex<Option<crate::gamepad::GamepadViewer>>,
    // 手柄服务与控制任务共享的可用标志。
    pub gamepad_ready: Arc<AtomicBool>,
    // 当前接收器的事件入口，连接替换时一并更新。
    pub rx_events: Mutex<Option<mpsc::UnboundedSender<rc_viewer::video_rx::RxEvent>>>,
}

impl ControlState {
    // 保存 ctrl 与初始 caps，手柄及视频接收器由后续阶段按需安装。
    pub(super) fn new(ctrl: CtrlTx, caps: watch::Sender<u8>) -> Self {
        Self { ctrl, caps, gamepad: Mutex::default(), gamepad_ready: Arc::default(), rx_events: Mutex::default() }
    }
}

/// 线路由连接管理器独占。统计与首帧只读取已确认的连接快照。
// 观察已发布的传输和心跳，不持有可更换的网络端点。
pub(super) struct ConnectionStatus {
    // 只读观察端，读取者不能借此替换管理器的活动连接。
    current: watch::Receiver<Connection>,
    // 恢复期间抑制正常心跳及部分统计。
    pub reconnecting: AtomicBool,
    // 最近一次收到主机活动的本地时间。
    last_heard: Mutex<Instant>,
    // 本地因静默主动关流时置位，用于决定能否重拨。
    pub silent: AtomicBool,
}

impl ConnectionStatus {
    // 用首个连接的观察端创建状态，从当前时刻开始计算主机静默时间。
    pub(super) fn new(current: watch::Receiver<Connection>) -> Self {
        Self {
            current,
            reconnecting: AtomicBool::new(false),
            last_heard: Mutex::new(Instant::now()),
            silent: AtomicBool::new(false),
        }
    }
    // 复制最近一次发布的连接句柄，返回前释放 watch 借用，不阻塞后续发布。
    pub(super) fn current(&self) -> Connection {
        self.current.borrow().clone()
    }

    // 收到主机消息时刷新本地活动时间，发出 Ping 本身不代表对端存活。
    pub(super) fn note_activity(&self) {
        *self.last_heard.lock().unwrap() = Instant::now();
    }

    // 返回距上次活动的单调时长，供连接管理器与静默上限比较。
    pub(super) fn quiet_for(&self) -> Duration {
        self.last_heard.lock().unwrap().elapsed()
    }

    // 先重置活动时间和静默原因，再解除重连标志，避免刚接入就触发超时。
    pub(super) fn resume(&self) {
        self.note_activity();
        self.silent.store(false, Ordering::SeqCst);
        self.reconnecting.store(false, Ordering::SeqCst);
    }
}

impl Shared {
    // 渲染端确认首次显示后调用；idr 可选，用来细分关键帧到显示之间的开销。
    pub(super) fn on_first_frame(&self, idr: Option<Instant>) {
        // 由各平台确认画面首次呈现后调用。先记录时间，再取锁读取当前连接，减少计时偏差。
        let shown_at = Instant::now();
        let conn = self.connection.current();
        self.metrics.record_first_frame(&self.context.trace, &conn, shown_at, idr);
    }
}

impl SessionMetrics {
    // 以 shown_at 为终点，结合 conn 当前路径及可选 idr 计算首帧指标，同时写入日志与 SDK 状态。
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
