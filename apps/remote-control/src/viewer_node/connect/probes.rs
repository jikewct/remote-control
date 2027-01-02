use super::*;

const MAX_LIVE_WAN_PROBES: usize = 6;

// 只接受专用本机 IPC 返回的实时地址，不能从旧拨号计划或设备名中提取候选。
// 从本机回复补充非零端口且未探测过的地址，返回借自 seen 的新增部分，不重复探测旧项。
fn new_live_wan<'a>(reply: &str, seen: &'a mut Vec<SocketAddr>) -> &'a [SocketAddr] {
    let first = seen.len();
    if let Some(csv) = reply.strip_prefix("ok\t").filter(|s| !s.contains('\t')) {
        for addr in csv.trim().split(',').take(MAX_LIVE_WAN_PROBES).filter_map(|s| s.parse::<SocketAddr>().ok()) {
            if seen.len() == MAX_LIVE_WAN_PROBES {
                break;
            }
            if addr.port() != 0 && !seen.contains(&addr) {
                seen.push(addr);
            }
        }
    }
    &seen[first..]
}

/// 每个控制流独立监听公共中转暂停事件。每轮最多查询本机四次，
/// 仅在查看器自己的端点上探测最多六个不同地址。
// 监听暂停轮次，借助 request 查询实时公网候选并在 ep 上探测；恢复、换轮或断线时停止本轮探测。
pub(in crate::viewer_node) async fn watch_public_pause(ep: Endpoint, conn: Connection, mut paused: tokio::sync::watch::Receiver<(bool, u64)>, request: NodeRequest, trace: ViewerTrace) {
    let id = conn.remote_id();
    let mut next_lookup = tokio::time::Instant::now();
    let mut episode = 0;
    // watch 可能合并短时间内的恢复和再次暂停。用轮次识别新事件，
    // 即便没有读到中间的恢复状态，也能为下一次暂停重新分配探测预算。
    loop {
        episode = tokio::select! {
            _ = conn.closed() => return,
            state = paused.wait_for(|&(on, n)| on && n != episode) => match state {
                Ok(state) => state.1,
                Err(_) => return,
            },
        };
        trace.record(|| tracing::debug!(target: "task", episode, "Public relay pause probe started"));
        let probe = async {
            use futures_util::StreamExt;
            let mut paths = conn.paths_stream();
            let mut seen = Vec::new();
            let started = tokio::time::Instant::now();
            for delay in [0, 2, 5, 8] {
                tokio::time::sleep_until(next_lookup.max(started + Duration::from_secs(delay))).await;
                // 主机报告暂停时本地选路可能尚未同步。
                // 在本轮期限内等待路径更新，期间不消耗查询次数。
                while net::selected_path_kind_rtt(&conn).0 != net::PathKind::Public {
                    if paths.next().await.is_none() {
                        return;
                    }
                }
                if conn.close_reason().is_some() {
                    return;
                }
                next_lookup = tokio::time::Instant::now() + Duration::from_secs(1);
                let Some(reply) = local_node_reply(&request, format!("dial-live-wan\t{id}")).await else { continue };
                if conn.close_reason().is_some() || net::selected_path_kind_rtt(&conn).0 != net::PathKind::Public {
                    continue;
                }
                for &addr in new_live_wan(&reply, &mut seen) {
                    trace.record(|| tracing::debug!(target: "route", episode, address = %addr, "Probing live WAN candidate"));
                    ep.try_direct_addr(id, addr);
                }
                if seen.len() >= MAX_LIVE_WAN_PROBES {
                    break;
                }
            }
        };
        // 恢复、读流退出或连接关闭都会取消尚未完成的探测。
        // 控制读任务只发布状态，不等待本机 IPC 返回。
        tokio::select! {
            biased;
            _ = conn.closed() => return,
            changed = paused.wait_for(|&(on, n)| !on || n != episode) => if changed.is_err() { return },
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = probe => {}
        }
    }
}

// 解析物理网卡和 EasyTier 两列；格式不符返回 None，单个不合规地址只清空对应槽位。
fn parse_live_direct(reply: &str, is_physical: impl FnOnce(SocketAddr) -> bool) -> Option<[Option<SocketAddr>; 2]> {
    let fields = reply.trim_end_matches(['\r', '\n']).strip_prefix("ok\t")?;
    let (physical, easytier) = fields.split_once('\t')?;
    if easytier.contains('\t') {
        return None;
    }
    let addr = |raw: &str| raw.parse::<SocketAddr>().ok().filter(|a| a.port() != 0);
    Some([addr(physical).filter(|a| is_physical(*a)), addr(easytier).filter(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST)])
}

// 输入两类候选、已打开路径、上次探测记录及当前网络代次；按原槽位返回本轮仍需探测的地址。
fn due_direct_probes(
    [mut physical, mut easytier]: [Option<SocketAddr>; 2],
    open_ips: impl IntoIterator<Item = (SocketAddr, bool)>,
    last: &[Option<(SocketAddr, u64, Instant)>; 2],
    net_gen: u64,
    now: Instant,
) -> [Option<SocketAddr>; 2] {
    const PROBE_COOLDOWN: Duration = Duration::from_secs(60);
    for (open, selected_physical) in open_ips {
        if physical == Some(open) {
            physical = None;
        }
        if selected_physical || easytier == Some(open) {
            easytier = None;
        }
    }
    let candidates = [physical, easytier];
    std::array::from_fn(|i| {
        candidates[i].filter(|addr| {
            last[i].is_none_or(|(prev, gen_at_probe, at)| prev != *addr || gen_at_probe != net_gen || now.duration_since(at) >= PROBE_COOLDOWN)
        })
    })
}

// 等待本机命令回复，同时监听连接关闭；断线后不再使用迟到的候选。
async fn local_node_reply_or_closed(request: &NodeRequest, conn: &Connection, cmd: String) -> Option<String> {
    tokio::select! {
        biased;
        _ = conn.closed() => None,
        r = local_node_reply(request, cmd) => r,
    }
}

/// 在连接存活期间按周期或地址变化查找更优直连路径；只提交候选，实际选路由传输层决定。
pub(in crate::viewer_node) async fn watch_lan_upgrade(ep: Endpoint, conn: Connection, request: NodeRequest, trace: ViewerTrace) {
    trace.record(|| tracing::debug!(target: "task", "Direct route monitor started"));
    use iroh::Watcher;
    const POLL_INTERVAL: Duration = Duration::from_secs(10);

    let id = conn.remote_id();
    let mut addr_watch = ep.watch_addr();
    let mut net_gen: u64 = 0;
    let mut last_probes = [None; 2];

    loop {
        if conn.close_reason().is_some() {
            return;
        }
        if let Some(reply) = local_node_reply_or_closed(&request, &conn, format!("dial-live-direct\t{id}")).await
            && let Some(candidates) = parse_live_direct(&reply, rc_net::select::is_physical_on_link)
        {
            let paths = conn.paths();
            let mut open = [false; 2];
            let mut physical_selected = false;
            let open_ips = paths.iter().filter_map(|p| match p.remote_addr() {
                // 记录已打开的候选，区分无需探测和仍在冷却两种情况。
                iroh::TransportAddr::Ip(a) => {
                    let selected = p.is_selected() && rc_net::select::is_physical_on_link(*a);
                    physical_selected |= selected;
                    for i in 0..2 { open[i] |= candidates[i] == Some(*a); }
                    Some((*a, selected))
                }
                _ => None,
            });
            let probes = due_direct_probes(candidates, open_ips, &last_probes, net_gen, Instant::now());
            for (index, (candidate, last)) in probes.into_iter().zip(&mut last_probes).enumerate() {
                if let Some(addr) = candidates[index] {
                    let action = if candidate.is_some() { "probe" }
                        else if open[index] { "already_open" }
                        else if index == 1 && physical_selected { "physical_selected" }
                        else { "cooldown" };
                    trace.record(|| tracing::debug!(target: "route", kind = if index == 0 { "lan" } else { "easytier" },
                        address = %addr, action, network_generation = net_gen, "Live direct candidate"));
                }
                if let Some(addr) = candidate {
                    if conn.close_reason().is_some() {
                        return;
                    }
                    ep.try_direct_addr(id, addr);
                    *last = Some((addr, net_gen, Instant::now()));
                }
            }
        }
        tokio::select! {
            _ = conn.closed() => return,
            r = addr_watch.updated() => {
                if r.is_err() { return; }
                // 网络环境已经变化，旧出口缓存和上一代的探测冷却都不再适用。
                net::invalidate_egress_cache();
                net_gen = net_gen.wrapping_add(1);
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}
