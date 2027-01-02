//! AIDesk 专用 Viewer。Runtime 负责解析设备码和监听托管父进程。

use std::{
    collections::HashSet,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};

use iroh::{
    Endpoint, EndpointId, RelayUrl, SecretKey,
    endpoint::{Connection, ConnectionError, RecvStream, SendStream},
};
pub use rc_viewer::control::StampedMsg;
use tokio::{
    sync::{mpsc, watch},
};
#[cfg(windows)]
use windows::Win32::Foundation::HWND;

#[cfg(windows)]
use crate::mf::{self, Codec};
#[cfg(windows)]
use crate::{
    decode::{Decoder, Picture},
    gpu::Gpu,
    present::{Presenter, is_minimized},
};
#[cfg_attr(not(windows), allow(unused_imports))]
use crate::{
    i18n::{is_en, tr},
    log, net,
    proto::{CAN_HEVC, CAN_HEVC444, HostStats, MonitorDesc, Msg, read_msg},
    stats::{now_us, percentile},
    toolbar,
    video_rx::{self, Delivered, FrameQueue, RxCounters},
    window::{self, WindowState},
};

/// macOS 和 Linux 在主线程创建窗口后启动各自的渲染后端。
#[cfg(target_os = "macos")]
#[path = "../mac/render.rs"]
mod render;
#[cfg(target_os = "linux")]
#[path = "../linux/render.rs"]
pub(crate) mod render;

mod connect;
mod context;
use context::{SessionContext, ViewerContext};
mod control;
#[cfg(windows)]
mod decode;
#[cfg(windows)]
pub(crate) use decode::{ViewerGpuCache, warm_gpu_cache};
mod script;
mod session;
mod session_trace;
pub(crate) use session_trace::{ViewerTrace, source_at};
mod display;
mod options;
mod prepare;
mod stats;
use crate::NodeRequest;
use anyhow::ensure;
#[cfg(target_os = "macos")]
pub(crate) use display::with_present_epoch;
use display::*;
pub(crate) use display::{ViewLocal, can_detach_display, detach_display, local, pending_popouts, popout_picture_wait, private_target};
pub use options::ViewerOptions;
pub use prepare::DialPlan;
use std::path::Path;

mod lifecycle;
use lifecycle::SessionLifecycle;
mod state;
use state::*;


// 根据分屏参数生成子进程命令；这里只构造命令，启动和回收由分屏模块负责。
type ViewerCommand = fn(&[String]) -> Result<std::process::Command>;

/// 由调用方选择桌面程序及终端入口。Viewer 只负责会话和子进程生命周期。
// 由入口注入平台操作，Viewer 不需要知道当前进程来自 CLI 还是 Desktop。
pub struct ViewerDesktop {
    // 父进程发出的停止信号，首拨、握手和窗口运行阶段共用。
    pub stop: watch::Receiver<bool>,
    // 由 Runtime 选择分屏子进程使用的可执行文件。
    pub viewer_command: ViewerCommand,
    // 根据身份文件和目标端点打开终端，错误交由调用方展示。
    pub open_terminal: fn(&Path, EndpointId) -> Result<()>,
}

#[derive(Debug)]
// 主动取消用独立错误类型向上传递，最外层据此区分正常关闭和连接失败。
struct ViewerClosed;

impl std::fmt::Display for ViewerClosed {
    // 将取消原因写入格式化器，返回写入结果。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("viewer closed")
    }
}

impl std::error::Error for ViewerClosed {}

// 单次查看请求的入口。创建时仅持有启动配置，运行后才逐步取得端点、窗口和会话。
pub struct Viewer {
    // 经 Runtime 解析的目标、权限、显示与诊断参数。
    options: ViewerOptions,
    // 本机 Host 的请求入口，重拨仍通过同一个来源刷新地址。
    node_request: NodeRequest,
}

impl Viewer {
    /// 先核对 Runtime 身份，再绑定后续首拨和候选刷新使用的唯一请求入口。
    // options.key 必须与本机 identity_key 一致；成功后保存 node_request，不在此处建立网络连接。
    pub fn before_run(options: ViewerOptions, identity_key: &Path, node_request: NodeRequest) -> Result<Self> {
        ensure!(options.key == identity_key, "viewer key does not match the local node identity");
        Ok(Self { options, node_request })
    }

    /// 每次从原始启动限制和最新 Host 回复生成计划，不累积过期候选。
    // 用目标端点查询本机 Host。返回本轮可用的地址与中转策略，IPC 或解析错误原样上抛。
    pub fn request_dial_plan(&self) -> Result<DialPlan> {
        let reply = (self.node_request)(&format!("dial\t{}", self.options.endpoint_id))?;
        DialPlan::from_reply(&reply, &self.options)
    }

    /// 日志覆盖首次 Host 请求和退出清理。每个进程只拥有一个窗口运行时。
    // 消费 Viewer 和桌面回调；主动取消返回成功，其他错误既通知 SDK 也返回给调用方。
    pub fn run_with_log(self, desktop: ViewerDesktop) -> Result<()> {
        let log = session_trace::ViewerLog::start(&self.options);
        let result = self.run(log.trace.clone(), desktop);
        // 先按原始结果结束日志，再把主动关闭转换成调用方理解的正常退出。
        log.finish(&result);
        if result.as_ref().is_err_and(|error| error.is::<ViewerClosed>()) {
            closed_status("viewer closed".to_owned());
            return Ok(());
        }
        if let Err(error) = &result {
            println!("@status failed\t{}", status_detail(&format!("{error:#}")));
        }
        result
    }

    // 启动主线。trace 贯穿各阶段，desktop 提供停止信号和平台入口，返回最终会话结果。
    fn run(&self, trace: ViewerTrace, desktop: ViewerDesktop) -> Result<()> {
        // 准备设备证明及候选地址。此时没有可发送 Hello 的连接。
        let prepared = self.before_connect(trace, desktop)?;
        // 后台打开端点并拨号，调用线程同时准备输入、窗口和解码能力。
        let connecting = prepared.start_connect()?;
        // 汇合网络与展示准备结果；只有这里成功后才能进入桌面握手。
        let connected = connecting.wait_for_connect()?;
        // 为当前窗口建立跨重连复用的控制通道和服务。
        let handshaking = connected.before_handshake()?;
        // 完成 Hello 交换并接入渲染，失败时不进入窗口循环。
        let session = handshaking.handshake()?;
        // 当前线程等待窗口结束，清理完成后将结果交回日志层。
        session.run()
    }

    // 返回持有启动上下文和 Link 的准备对象。各阶段失败时记录阶段名，便于区分路由与身份问题。
    fn before_connect(&self, trace: ViewerTrace, desktop: ViewerDesktop) -> Result<connect::PreparedViewer<'_>> {
        let plan = self.request_dial_plan().inspect_err(|e| trace.failure("dial_plan", e))?;
        crate::setup_process();
        let primary = prepare::initialize_viewer(&self.options).inspect_err(|e| trace.failure("settings", e))?;
        let context = ViewerContext { options: &self.options, desktop, trace, started_at: Instant::now() };
        let link = connect::Link::initialize_session_identity(&self.options, plan, primary, self.node_request.clone())
            .inspect_err(|e| context.trace.failure("credentials", e))?;
        Ok(connect::PreparedViewer { context, link })
    }
}

// 从当前画质会话取日志句柄；没有启用文件日志时返回空句柄。
pub(crate) fn session_trace() -> ViewerTrace {
    crate::quality::current().trace.get().cloned().unwrap_or_default()
}

// 仅判断本次会话是否有日志路径，不打开文件。
pub(crate) fn has_session_log() -> bool {
    session_trace().path().is_some()
}

// 只打开当前窗口创建的文件。不能按设备名查找最新文件，同设备的多个分屏可能同时写日志。
// 在后台调用本机查看器打开当前日志；无法启动时记警告，不中断远程会话。
pub(crate) fn open_session_log() {
    let trace = session_trace();
    let Some(path) = trace.path().map(PathBuf::from) else { return };
    std::thread::spawn(move || {
        #[cfg(target_os = "macos")]
        let result = std::process::Command::new("/usr/bin/open").arg("-t").arg(path).status();
        #[cfg(windows)]
        let result = std::process::Command::new("notepad.exe")
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        #[cfg(target_os = "linux")]
        let result = std::process::Command::new("xdg-open").arg(path).status();
        // Windows 记事本可以在会话结束后继续运行，不能等待它退出或继承查看器的管道。
        #[cfg(windows)]
        let failed = result.is_err();
        #[cfg(not(windows))]
        let failed = !result.is_ok_and(|status| status.success());
        if failed {
            trace.record(|| tracing::warn!(target: "ui", "Failed to open session log"));
        }
    });
}
// 使用查看器本机的剪贴板。Windows 写入剪贴板时需要指定所属窗口。
// 把日志路径交给平台剪贴板，Windows 的 owner 是剪贴板所有者窗口。
pub(crate) fn copy_session_log_path(#[cfg(windows)] owner: HWND) {
    #[cfg(windows)]
    session_trace().copy_path_with(|text| crate::clipboard::set_text(owner, text));
    #[cfg(not(windows))]
    session_trace().copy_path_with(crate::clipboard::set_text);
}

/// 主机的 InputGuard 使用同一类输入边界。锁定键状态与普通键鼠输入采用相同的时间戳策略。
pub fn is_input_msg(m: &Msg) -> bool {
    rc_viewer::control::is_common_input(m) || matches!(m, Msg::LockKeys { .. })
}

/// 所有副本共用发送队列和计时起点。输入在入队时打时间戳，避免网络写入阻塞掩盖事件的实际年龄。
#[derive(Clone)]
pub struct CtrlTx {
    // 携带可选输入时间戳的控制队列发送端。
    tx: mpsc::UnboundedSender<StampedMsg>,
    // 本地单调时钟起点，不依赖主机与查看器的系统时间同步。
    epoch: Instant,
    // 滚动方向可在运行中改变，所有发送端都读取最新值。
    invert_scroll: Arc<AtomicBool>,
    // 只读权限在公共入队出口统一执行。
    view_only: bool,
}

impl CtrlTx {
    #[cfg(test)]
    // 测试用构造函数。使用给定队列和时钟，默认允许输入且不反转滚轮。
    pub fn new(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant) -> Self {
        Self::with_scroll(tx, epoch, Arc::new(AtomicBool::new(false)), false)
    }

    // 将队列、时钟、滚动偏好及权限绑定到同一发送端；不启动写任务。
    fn with_scroll(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant, invert_scroll: Arc<AtomicBool>, view_only: bool) -> Self {
        Self { tx, epoch, invert_scroll, view_only }
    }

    // 返回自输入队列初始化以来经过的毫秒数。
    pub fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    // 接收一条窗口消息，应用滚动方向并为输入打时间戳；队列断开时返回未发送的消息。
    pub fn send(&self, mut msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        if let Msg::Wheel { delta, .. } = &mut msg
            && self.invert_scroll.load(Ordering::Relaxed)
        {
            // 饱和取负避免最小有符号整数取反时溢出。
            *delta = delta.saturating_neg();
        }
        let tick_ms = is_input_msg(&msg).then(|| self.epoch.elapsed().as_millis() as u32);
        self.enqueue(StampedMsg { msg, tick_ms })
    }

    /// 发送不带采集时间的工具栏消息，仍然经过只读检查。
    pub fn send_plain(&self, msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        self.enqueue(StampedMsg::plain(msg))
    }

    // 窗口、工具栏和脚本共享此出口。只读会话只放行观看所需的消息，
    // 丢弃越权消息时保持转发任务运行，后续画质、选屏和关键帧请求仍能送达。
    // 返回成功表示已完成本地处理，包括按权限忽略；不表示对端已收到。
    fn enqueue(&self, stamped: StampedMsg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        if self.view_only && !matches!(stamped.msg,
            Msg::Ping { .. } | Msg::Pong { .. } | Msg::NeedKey { .. } | Msg::SetCodec { .. }
            | Msg::Quality(_) | Msg::Throttle { .. } | Msg::Audio(_) | Msg::SelectMonitor { .. }
        ) {
            return Ok(());
        }
        self.tx.send(stamped)
    }
}

// 将类型化事件编码为 SDK 的单行状态。诊断信息另走日志，不能插入这条输出流。
pub(super) fn emit_event(event: ViewEvent) {
    match event {
        ViewEvent::Connecting => println!("@status connecting"),
        ViewEvent::Waiting => println!("@status waiting"),
        ViewEvent::Connected => println!("@status connected"),
        ViewEvent::Paused => println!("@status paused"),
        ViewEvent::Closed(why) => println!("@status closed\t{}", status_detail(&why)),
        ViewEvent::Route(kind, rtt) => {
            // 内部整数往返时间以十分之一毫秒计，输出前恢复为毫秒。
            let rtt_f = rtt.map_or(0.0, |t| t as f64 / 10.0);
            println!("@status route\t{}\t{}", path_kind_code(kind), format_rtt_wire(kind, rtt_f));
        }
    }
}

// SDK 按行解析状态，主机返回的原因只能占一个字段。
// 将换行和制表符替换为空格，避免关闭原因被解析成多条事件或多个字段。
fn status_detail(detail: &str) -> String {
    detail.replace(['\r', '\n', '\t'], " ")
}

// 输出调用方已准备好的状态负载，不再改写字段。
fn status(s: &str) {
    println!("@status {s}");
}

// 将关闭原因封装为事件，复用统一的字段清洗规则。
fn closed_status(why: String) {
    emit_event(ViewEvent::Closed(why));
}

// 将路径类型和毫秒往返时间编码成两个制表符分隔的字段。
fn route_status(kind: net::PathKind, rtt: f64) {
    println!("@status route\t{}\t{}", path_kind_code(kind), format_rtt_wire(kind, rtt));
}

/// 根据设备记忆和只读权限生成显示请求；重连标志由调用方决定，分屏固定目标优先。
fn hello_vdisplay(device: &str, read_only: bool, rejoin: bool) -> crate::proto::VdisplayHello {
    let mut hello = crate::quality::build_vdisp_hello(device, read_only);
    hello.rejoin = rejoin;
    if let Some(display) = window::pinned_display() {
        hello.last_display_id = display;
    }
    hello
}

#[cfg(windows)]
// 返回 Windows 可声明的 HEVC 能力位；没有基础 HEVC 能力时也不能单独声明 4:4:4。
fn normalize_hevc_caps(raw: u8) -> u8 {
    if raw & CAN_HEVC == 0 { 0 } else { raw & (CAN_HEVC | CAN_HEVC444) }
}

// 清除两种 HEVC 能力，保留其他协议位；仅在值发生变化时唤醒连接管理器。
fn require_h264(caps: &watch::Sender<u8>) {
    caps.send_if_modified(|bits| {
        let before = *bits;
        *bits &= !(CAN_HEVC | CAN_HEVC444);
        *bits != before
    });
}

// 组合能力位、设备证明、画质、目标屏幕和待恢复屏幕，返回尚未写入网络的握手消息。
fn desktop_hello(
    caps: u8,
    proof: String,
    quality: crate::proto::Quality,
    vdisplay: crate::proto::VdisplayHello,
    restore_vdisplays: Vec<crate::proto::VdisplaySpec>,
) -> Msg {
    // 私有分屏优先携带授权。普通窗口只有声明虚拟屏记忆能力时才发送恢复列表。
    match local().child_grant.lock().unwrap().as_ref() {
        Some(grant) => Msg::PrivateHello { caps, proof, quality, vdisplay, grant: grant.clone() },
        None if caps & crate::proto::CAN_VDISPLAY_MEMORY != 0 => {
            Msg::HelloWithVdisplayMemory { caps, proof, quality, vdisplay, restore_vdisplays }
        }
        None => Msg::Hello { caps, proof, quality, vdisplay },
    }
}

// SDK 可观察的连接事件；握手完成和首帧真正呈现是两个不同的时刻。
pub(crate) enum ViewEvent {
    // 正在首拨、重拨或切换线路。
    Connecting,
    // 主机尚未批准当前请求。
    Waiting,
    // 已进入可用状态，也用于表示暂停后恢复。
    Connected,
    // 当前画面暂停，连接仍可能存活。
    Paused,
    // 会话结束，字符串为可展示的原因。
    Closed(String),
    // 当前路径与可选 RTT，整数单位为十分之一毫秒。
    Route(net::PathKind, Option<u32>),
}

impl ViewEvent {
    /// word 是事件名，text 是其余字段；无法识别的事件或线路类型返回 None。
    #[cfg_attr(all(windows, not(test)), allow(dead_code))]
    pub(crate) fn parse_status(word: &str, text: &str) -> Option<Self> {
        match word {
            "connecting" => Some(Self::Connecting),
            "waiting" => Some(Self::Waiting),
            "connected" | "resumed" => Some(Self::Connected),
            "paused" => Some(Self::Paused),
            "closed" => Some(Self::Closed(text.to_string())),
            "route" => {
                let (kind_str, rtt_str) = text.split_once('\t')?;
                let kind = match kind_str {
                    "none" => net::PathKind::None,
                    "direct" => net::PathKind::Direct,
                    "relay" => net::PathKind::Relay,
                    "public" => net::PathKind::Public,
                    _ => return None,
                };
                // 无路径或缺少测量时不伪造延迟；仅把有限的正数转换为内部单位。
                let rtt = if kind == net::PathKind::None || rtt_str == "-" {
                    None
                } else {
                    rtt_str.trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0).map(|v| (v * 10.0).round().max(1.0) as u32)
                };
                Some(Self::Route(kind, rtt))
            }
            _ => None,
        }
    }
}

// 托管进程在建窗前也能取消拨号和握手。Windows 还需要监听当前占位窗口。
// 在停止信号与操作 f 之间等待。正常时保留 f 的原始输出，取消时按需关闭 conn 并返回 ViewerClosed。
async fn while_open<F: std::future::Future>(stop: &watch::Receiver<bool>, conn: Option<&Connection>, f: F) -> Result<F::Output> {
    let mut stop = stop.clone();
    let cancelled = async {
        #[cfg(windows)]
        if let Some(view) = window::bound_handle() {
            tokio::select! {
                _ = view.cancelled() => return !view.failed(),
                _ = stop.wait_for(|v| *v) => return true,
            }
        }
        let _ = stop.wait_for(|v| *v).await;
        true
    };
    // 两边同时就绪时优先处理取消，防止父进程退出后仍然进入下一阶段。
    tokio::select! {
        biased;
        voluntary = cancelled => {
            if let Some(conn) = conn {
                let (code, why) = session::viewer_close(voluntary);
                conn.close(code.into(), why);
            }
            bail!(ViewerClosed)
        }
        value = f => Ok(value),
    }
}

/// 关闭原因在窗口内的展示时长，结束后再请求销毁窗口。
const CLOSED_NOTICE: Duration = Duration::from_secs(2);

pub use crate::net::close_text;

// 返回当前语言下无法开始采集的提示，供私有分屏失败路径使用。
fn capture_unavailable_text() -> &'static str {
    tr(
        "已找到指定的虚拟屏，但被控端未能开始抓取这块屏的画面",
        "The requested virtual display was found, but the host could not start capturing it",
    )
}

// 返回采集已开始但随后中断的提示，与首次不可用分开处理。
fn capture_interrupted_text() -> &'static str {
    tr("被控端对这块虚拟屏的画面采集已中断", "The host stopped capturing the requested virtual display")
}

/// 延迟重绘可能是第一次真正显示画面，即使不再收包也应触发回调。跳帧时保留后续机会。
fn note_first_present(shown: bool, first: &Once, on_first: impl FnOnce()) {
    if shown {
        first.call_once(on_first);
    }
}

// 尝试通知当前视频接收任务；尚未绑定或通道关闭时返回 false。
fn send_rx_event(sh: &Shared, ev: rc_viewer::video_rx::RxEvent) -> bool {
    sh.controls.rx_events.lock().unwrap().as_ref().is_some_and(|tx| tx.send(ev).is_ok())
}

// 用上次请求时间限制关键帧请求频率，更新记录后优先让接收器重启视频代次。
fn maybe_request_key(sh: &Shared, last_key_req: &mut Option<Instant>, now: Instant) {
    if last_key_req.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(300)) {
        *last_key_req = Some(now);
        if !send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(None)) {
            // 接收器尚未就绪时直接走控制流，避免一直等不到可独立解码的画面。
            let _ = sh.controls.ctrl.send(Msg::NeedKey { epoch: 0 });
        }
    }
}
