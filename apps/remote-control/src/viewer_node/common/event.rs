//! Viewer 与 SDK 之间的单行状态协议。诊断日志不写入状态流。

use crate::net;

#[derive(Clone, Copy, Debug)]
// 首帧实际呈现后冻结的启动指标，供工具栏重复读取。
pub(in crate::viewer_node) struct FirstFrameMetrics {
    // 网络拨号总毫秒数。
    pub(in crate::viewer_node) dial_ms: u64,
    // 从 QUIC 连通到实际显示第一帧的毫秒数。
    pub(in crate::viewer_node) conn_to_frame_ms: u64,
    // 从启动计时起点到实际显示第一帧的毫秒数。
    pub(in crate::viewer_node) viewer_total_ms: u64,
    // 建连时的线路类型，可能与首帧所在路径不同。
    pub(in crate::viewer_node) init_path: net::PathKind,
    // 建连时测得的往返毫秒数。
    pub(in crate::viewer_node) init_rtt_ms: f64,
}

// 返回 SDK 约定的稳定路径标识，界面语言变化不会改变字段值。
pub(in crate::viewer_node) fn path_kind_code(kind: net::PathKind) -> &'static str {
    match kind {
        net::PathKind::None => "none",
        net::PathKind::Direct => "direct",
        net::PathKind::Relay => "relay",
        net::PathKind::Public => "public",
    }
}

// 将有效 RTT 格式化到十分之一毫秒；不可用时返回协议占位符，避免与零延迟混淆。
pub(in crate::viewer_node) fn format_rtt_wire(kind: net::PathKind, rtt_ms: f64) -> String {
    if kind == net::PathKind::None || !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        "-".to_string()
    } else {
        format!("{rtt_ms:.1}")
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

// 将类型化事件编码为 SDK 的单行状态。诊断信息另走日志，不能插入这条输出流。
pub(crate) fn emit_event(event: ViewEvent) {
    match event {
        ViewEvent::Connecting => println!("@status connecting"),
        ViewEvent::Waiting => println!("@status waiting"),
        ViewEvent::Connected => println!("@status connected"),
        ViewEvent::Paused => println!("@status paused"),
        ViewEvent::Closed(why) => println!("@status closed\t{}", status_detail(&why)),
        ViewEvent::Route(kind, rtt) => {
            // 内部整数往返时间以十分之一毫秒计，输出前恢复为毫秒。
            let rtt_f = rtt.map_or(0.0, |t| t as f64 / 10.0);
            route_status(kind, rtt_f);
        }
    }
}

// SDK 按行解析状态，主机返回的原因只能占一个字段。
// 将换行和制表符替换为空格，避免关闭原因被解析成多条事件或多个字段。
fn status_detail(detail: &str) -> String {
    detail.replace(['\r', '\n', '\t'], " ")
}

// 输出调用方已准备好的状态负载，不再改写字段。
pub(in crate::viewer_node) fn status(s: &str) {
    println!("@status {s}");
}

// 将关闭原因封装为事件，复用统一的字段清洗规则。
pub(in crate::viewer_node) fn closed_status(why: String) {
    emit_event(ViewEvent::Closed(why));
}

// 将路径类型和毫秒往返时间编码成两个制表符分隔的字段。
pub(in crate::viewer_node) fn route_status(kind: net::PathKind, rtt: f64) {
    println!("@status route\t{}\t{}", path_kind_code(kind), format_rtt_wire(kind, rtt));
}

// 启动错误可能包含多行上下文，输出前统一清洗字段。
pub(in crate::viewer_node) fn failed_status(detail: &str) {
    println!("@status failed\t{}", status_detail(detail));
}

// 首帧事件同时携带首拨和首次呈现时的线路，两者可能已经不同。
pub(in crate::viewer_node) fn first_frame_status(metrics: &FirstFrameMetrics, frame_path: net::PathKind, frame_rtt_ms: f64, flags_str: &str) {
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
