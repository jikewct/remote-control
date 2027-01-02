//! AIDesk 专用 Viewer。Runtime 负责解析设备码和监听托管父进程。

use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail, ensure};

use iroh::{
    Endpoint, EndpointId, RelayUrl, SecretKey,
    endpoint::{Connection, ConnectionError, RecvStream, SendStream},
};
pub use rc_viewer::control::StampedMsg;
use tokio::sync::{mpsc, watch};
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

mod control;
mod event;
mod hello;
mod metrics;
mod network;
mod options;
mod runtime;
mod session;
mod startup;
mod trace;
mod video;
mod viewer;

// 对外入口和平台窗口回调。
pub use crate::net::close_text;
pub use control::CtrlTx;
pub(crate) use event::{ViewEvent, emit_event};
pub use network::DialPlan;
pub use options::ViewerOptions;
pub(crate) use trace::{ViewerTrace, copy_session_log_path, has_session_log, open_session_log, session_trace, source_at};
#[cfg(windows)]
pub(crate) use video::{ViewerGpuCache, warm_gpu_cache};
#[cfg(target_os = "macos")]
pub(crate) use video::with_present_epoch;
pub(crate) use video::{ViewLocal, can_detach_display, detach_display, local, pending_popouts, popout_picture_wait, private_target};
pub use viewer::{Viewer, ViewerDesktop};

// 各阶段共用的类型和操作。平台渲染后端通过父模块使用相同的帧回调。
use crate::NodeRequest;
use event::{closed_status, route_status, status};
use hello::{desktop_hello, hello_vdisplay, send_hello};
use metrics::{FirstFrameMetrics, InitialDial, SessionMetrics, format_dial_funnel, format_rtt_log, format_rtt_wire, path_kind_code};
use runtime::{InitialEndpointGuard, ViewerRuntime, close_endpoint};
use session::{CLOSED_NOTICE, Shared, ViewerClosed, while_open};
use video::{DetachSpec, capture_interrupted_text, capture_unavailable_text, clear_private_popout, publish_popout_scope};
#[cfg(not(windows))]
use video::{maybe_request_key, note_first_present, require_h264, send_rx_event};
#[cfg(target_os = "macos")]
use video::with_current_picture;
use viewer::ViewerCommand;
