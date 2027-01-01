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
    task::AbortHandle,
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

mod state;
use state::*;


type ViewerCommand = fn(&[String]) -> Result<std::process::Command>;

/// 由调用方选择桌面程序及终端入口。Viewer 只负责会话和子进程生命周期。
pub struct ViewerDesktop {
    pub stop: watch::Receiver<bool>,
    pub viewer_command: ViewerCommand,
    pub open_terminal: fn(&Path, EndpointId) -> Result<()>,
}

#[derive(Debug)]
struct ViewerClosed;

impl std::fmt::Display for ViewerClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("viewer closed")
    }
}

impl std::error::Error for ViewerClosed {}

pub struct Viewer {
    options: ViewerOptions,
    node_request: NodeRequest,
}

impl Viewer {
    /// 先核对 Runtime 身份，再绑定后续首拨和候选刷新使用的唯一请求入口。
    pub fn before_run(options: ViewerOptions, identity_key: &Path, node_request: NodeRequest) -> Result<Self> {
        ensure!(options.key == identity_key, "viewer key does not match the local node identity");
        Ok(Self { options, node_request })
    }

    /// 每次从原始启动限制和最新 Host 回复生成计划，不累积过期候选。
    pub fn before_connect(&self) -> Result<DialPlan> {
        let reply = (self.node_request)(&format!("dial\t{}", self.options.endpoint_id))?;
        DialPlan::from_reply(&reply, &self.options)
    }

    /// 日志覆盖首次 Host 请求和退出清理。每个进程只拥有一个窗口运行时。
    pub fn run(self, desktop: ViewerDesktop) -> Result<()> {
        let options = &self.options;
        let source = if options.popout_pipe { "popout" } else { "runtime" };
        // SDK 只从 stdout 读取状态，平台线程的普通诊断也必须走 stderr。
        let previous = crate::stats::LOG_STDERR.swap(true, Ordering::Relaxed);
        let result = ViewerTrace::run(
            &options.key,
            options.name.as_deref().unwrap_or_default(),
            options.device_code.as_deref(),
            options.endpoint_id,
            source,
            options.viewer_log,
            |trace| self.run_viewer(trace, desktop),
        );
        crate::stats::LOG_STDERR.store(previous, Ordering::Relaxed);
        if result.as_ref().is_err_and(|error| error.is::<ViewerClosed>()) {
            closed_status("viewer closed".to_owned());
            return Ok(());
        }
        if let Err(error) = &result {
            println!("@status failed\t{}", status_detail(&format!("{error:#}")));
        }
        result
    }

    fn run_viewer(&self, trace: ViewerTrace, desktop: ViewerDesktop) -> Result<()> {
        let options = &self.options;
        let plan = self.before_connect().inspect_err(|e| trace.failure("dial_plan", e))?;
        crate::setup_process();
        let primary = prepare::initialize_viewer(options).inspect_err(|e| trace.failure("settings", e))?;
        let started_at = Instant::now();
        let link = connect::Link::initialize_session_identity(options, plan, primary, self.node_request.clone()).inspect_err(|e| trace.failure("credentials", e))?;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let dial = connect::start_connect(&runtime, options, link, trace.clone(), desktop.stop.clone());
        // 窗口在主线程准备并运行，拨号任务与解码探测并行。回收端点之后再停运行时。
        let result = connect::prepare_presentation(options, dial, trace, started_at, desktop);
        runtime.shutdown_timeout(Duration::from_secs(2));
        result
    }
}

pub(crate) fn session_trace() -> ViewerTrace {
    crate::quality::current().trace.get().cloned().unwrap_or_default()
}

pub(crate) fn has_session_log() -> bool {
    session_trace().path().is_some()
}

// 只打开当前窗口创建的文件。不能按设备名查找最新文件，同设备的多个分屏可能同时写日志。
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
pub(crate) fn copy_session_log_path(#[cfg(windows)] owner: HWND) {
    #[cfg(windows)]
    session_trace().copy_path_with(|text| crate::clipboard::set_text(owner, text));
    #[cfg(not(windows))]
    session_trace().copy_path_with(crate::clipboard::set_text);
}

/// Input events gated by the host's `InputGuard` (`host.rs`).
pub fn is_input_msg(m: &Msg) -> bool {
    rc_viewer::control::is_common_input(m) || matches!(m, Msg::LockKeys { .. })
}

/// Cloneable control-stream sender that stamps input events at enqueue time so
/// QUIC write backpressure during stalls cannot disguise stale buffered input.
#[derive(Clone)]
pub struct CtrlTx {
    tx: mpsc::UnboundedSender<StampedMsg>,
    epoch: Instant,
    invert_scroll: Arc<AtomicBool>,
    view_only: bool,
}

impl CtrlTx {
    #[cfg(test)]
    pub fn new(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant) -> Self {
        Self::with_scroll(tx, epoch, Arc::new(AtomicBool::new(false)), false)
    }

    fn with_scroll(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant, invert_scroll: Arc<AtomicBool>, view_only: bool) -> Self {
        Self { tx, epoch, invert_scroll, view_only }
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn send(&self, mut msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        if let Msg::Wheel { delta, .. } = &mut msg
            && self.invert_scroll.load(Ordering::Relaxed)
        {
            *delta = delta.saturating_neg();
        }
        let tick_ms = is_input_msg(&msg).then(|| self.epoch.elapsed().as_millis() as u32);
        self.enqueue(StampedMsg { msg, tick_ms })
    }

    /// Preserve the timestamp policy of the toolbar's plain control channel.
    pub fn send_plain(&self, msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        self.enqueue(StampedMsg::plain(msg))
    }

    // 窗口、工具栏和脚本共享此出口。只读会话只放行观看所需的消息，
    // 丢弃越权消息时保持转发任务运行，后续画质、选屏和关键帧请求仍能送达。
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

pub(super) fn emit_event(event: ViewEvent) {
    match event {
        ViewEvent::Connecting => println!("@status connecting"),
        ViewEvent::Waiting => println!("@status waiting"),
        ViewEvent::Connected => println!("@status connected"),
        ViewEvent::Paused => println!("@status paused"),
        ViewEvent::Closed(why) => println!("@status closed\t{}", status_detail(&why)),
        ViewEvent::Route(kind, rtt) => {
            let rtt_f = rtt.map_or(0.0, |t| t as f64 / 10.0);
            println!("@status route\t{}\t{}", path_kind_code(kind), format_rtt_wire(kind, rtt_f));
        }
    }
}

// SDK 按行解析状态，主机返回的原因只能占一个字段。
fn status_detail(detail: &str) -> String {
    detail.replace(['\r', '\n', '\t'], " ")
}

fn status(s: &str) {
    println!("@status {s}");
}

fn closed_status(why: String) {
    emit_event(ViewEvent::Closed(why));
}

fn route_status(kind: net::PathKind, rtt: f64) {
    println!("@status route\t{}\t{}", path_kind_code(kind), format_rtt_wire(kind, rtt));
}

/// The hello's virtual display part, asking for the display this window was
/// popped out for (if any) instead of the last one this device watched.
fn hello_vdisplay(device: &str, read_only: bool, rejoin: bool) -> crate::proto::VdisplayHello {
    let mut hello = crate::quality::build_vdisp_hello(device, read_only);
    hello.rejoin = rejoin;
    if let Some(display) = window::pinned_display() {
        hello.last_display_id = display;
    }
    hello
}

#[cfg(windows)]
fn normalize_hevc_caps(raw: u8) -> u8 {
    if raw & CAN_HEVC == 0 { 0 } else { raw & (CAN_HEVC | CAN_HEVC444) }
}

fn require_h264(caps: &watch::Sender<u8>) {
    caps.send_if_modified(|bits| {
        let before = *bits;
        *bits &= !(CAN_HEVC | CAN_HEVC444);
        *bits != before
    });
}

fn desktop_hello(
    caps: u8,
    proof: String,
    quality: crate::proto::Quality,
    vdisplay: crate::proto::VdisplayHello,
    restore_vdisplays: Vec<crate::proto::VdisplaySpec>,
) -> Msg {
    match local().child_grant.lock().unwrap().as_ref() {
        Some(grant) => Msg::PrivateHello { caps, proof, quality, vdisplay, grant: grant.clone() },
        None if caps & crate::proto::CAN_VDISPLAY_MEMORY != 0 => {
            Msg::HelloWithVdisplayMemory { caps, proof, quality, vdisplay, restore_vdisplays }
        }
        None => Msg::Hello { caps, proof, quality, vdisplay },
    }
}

pub(crate) enum ViewEvent {
    Connecting,
    Waiting,
    Connected,
    Paused,
    Closed(String),
    Route(net::PathKind, Option<u32>),
}

impl ViewEvent {
    /// Decodes a `@status` payload (`word` and optional tab-delimited `text`) into a typed event.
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

/// How long the window stays open to show why the connection ended.
const CLOSED_NOTICE: Duration = Duration::from_secs(2);

pub use crate::net::close_text;

fn capture_unavailable_text() -> &'static str {
    tr(
        "已找到指定的虚拟屏，但被控端未能开始抓取这块屏的画面",
        "The requested virtual display was found, but the host could not start capturing it",
    )
}

fn capture_interrupted_text() -> &'static str {
    tr("被控端对这块虚拟屏的画面采集已中断", "The host stopped capturing the requested virtual display")
}

/// A deferred paint can be the first visible picture, even if no more packets arrive.
fn note_first_present(shown: bool, first: &Once, on_first: impl FnOnce()) {
    if shown {
        first.call_once(on_first);
    }
}

fn send_rx_event(sh: &Shared, ev: rc_viewer::video_rx::RxEvent) -> bool {
    sh.rx_events.lock().unwrap().as_ref().is_some_and(|tx| tx.send(ev).is_ok())
}

fn maybe_request_key(sh: &Shared, last_key_req: &mut Option<Instant>, now: Instant) {
    if last_key_req.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(300)) {
        *last_key_req = Some(now);
        if !send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(None)) {
            let _ = sh.ctrl.send(Msg::NeedKey { epoch: 0 });
        }
    }
}
