use super::*;

// 会话的拨号材料。重建网络端点时沿用临时身份，地址和中转可以按 Host 的最新回复替换。
pub(in crate::viewer_node) struct Link {
    // 调用本机 Host，不把 IPC 实现带进网络模块。
    pub(in crate::viewer_node) node_request: NodeRequest,
    // 要连接的远端设备身份。
    pub(super) id: EndpointId,
    // 本次会话临时密钥，证明由长期设备密钥签发。
    secret: SecretKey,
    // 用户指定的首选中转组，非空时还影响失败回退策略。
    primary: Vec<RelayUrl>,
    // 打开本地端点所需的中转策略和会话证明。
    pub(super) relays: net::Relays,
    // 本轮合并后的可拨直连地址。
    pub(super) addrs: Vec<SocketAddr>,
    // 对端提供的中转候选，用于挑选可达线路。
    pub(super) via: Vec<RelayUrl>,
    // 启动时的公共中转限制，刷新计划时继续执行。
    pub(super) no_public: bool,
    // 调用方明确指定的地址，不能随着过期 Host 地址一起清除。
    pub(super) explicit: Vec<SocketAddr>,
}

impl Link {
    // 消费拨号计划和首选中转，读取 options 指定的身份并保存本机回调；密钥读取或长度校验失败则终止启动。
    pub(in crate::viewer_node) fn initialize_session_identity(options: &ViewerOptions, plan: DialPlan, primary: Vec<RelayUrl>, node_request: NodeRequest) -> Result<Self> {
        // 父管道的第一行是私有屏幕授权。普通托管窗口不能占用 stdin。
        if options.private_display {
            let grant = std::io::stdin().lines().next().transpose()?.ok_or_else(|| anyhow!("missing private display grant"))?;
            ensure!(grant.parse::<EndpointId>().is_ok(), "invalid private display grant");
            *local().child_grant.lock().unwrap() = Some(grant);
        }
        // Runtime 已有设备身份。密钥丢失时直接失败，禁止在 Viewer 中另建身份。
        let mut bytes = std::fs::read(&options.key)?;
        let device = SecretKey::from_bytes(bytes.as_slice().try_into().map_err(|_| anyhow!("invalid device key length"))?);
        bytes.fill(0);
        let secret = SecretKey::generate();
        let proof = crate::ident::issue(&device, secret.public());
        let relays = net::Relays { own: plan.own, theirs: plan.via.clone(), public: plan.public, token: Some(proof), keep: false };
        Ok(Self {
            node_request,
            id: options.endpoint_id,
            secret,
            primary,
            relays,
            addrs: plan.addrs,
            via: plan.via,
            no_public: options.no_public,
            explicit: options.addr.clone(),
        })
    }
    // 从对端候选排除公共中转；若与 primary 有交集则仅保留交集，否则返回所有自建候选。
    fn own_with_primary(&self, primary: &[RelayUrl]) -> Vec<RelayUrl> {
        let own: Vec<RelayUrl> = self.via.iter().filter(|u| net::public_index(u).is_none()).cloned().collect();
        let only: Vec<RelayUrl> = own.iter().filter(|u| primary.iter().any(|p| rc_net::select::same_relay(p, u))).cloned().collect();
        if only.is_empty() { own } else { only }
    }

    /// 仅中转模式只使用对端提供的自建线路，排除公共节点并优先选择双方都支持的首选中转。
    pub(in crate::viewer_node) fn own(&self) -> Vec<RelayUrl> {
        self.own_with_primary(&self.primary)
    }

    // 返回直连地址与中转两个列表；仅中转模式必须把直连列表置空。
    fn dial_parts(&self, relay_only: bool) -> (Vec<SocketAddr>, Vec<RelayUrl>) {
        if relay_only { (Vec::new(), self.own()) } else { (self.addrs.clone(), self.via.clone()) }
    }

    // 从当前策略派生本次端点配置，不修改原计划，以便后续切回自动模式。
    fn endpoint_relays(&self, relay_only: bool) -> net::Relays {
        if relay_only { net::Relays { public: false, theirs: self.own(), ..self.relays.clone() } } else { self.relays.clone() }
    }

    // 用当前会话密钥绑定本地端点；仅中转模式同时禁用直连能力，绑定失败返回错误。
    pub(in crate::viewer_node) async fn open(&self, relay_only: bool) -> Result<Endpoint> {
        net::viewer_endpoint(self.secret.clone(), &self.endpoint_relays(relay_only), !relay_only, Some(self.primary.clone())).await
    }

    // 复制 Hello 需要的会话证明。初始化时已写入 token，不应在此生成新身份。
    pub(in crate::viewer_node) fn proof(&self) -> String {
        self.relays.token.clone().expect("session proof")
    }
    // 返回是否指定了首选中转，调用方据此决定能否自动回退。
    pub(in crate::viewer_node) fn testing_relay(&self) -> bool {
        !self.primary.is_empty()
    }
}

// 在 ep 上按 link 和 relay_only 拨号，limit 限制单次等待；phase、attempt 只为日志标记轮次。
// 返回拨号结果和同轮探路统计；网络失败也保留统计，供外层决定是否再试。
pub(in crate::viewer_node) async fn dial_link(
    ep: &Endpoint,
    link: &mut Link,
    relay_only: bool,
    limit: Duration,
    trace: &ViewerTrace,
    phase: &str,
    attempt: u32,
) -> (net::DialResult, net::DialFunnel) {
    // 候选地址和中转由同一份 Link 生成。返回值同时包含连接结果和本次各阶段的计时。
    let (addrs, relays) = link.dial_parts(relay_only);
    log_effective_plan(trace, link, relay_only, &addrs, &relays);
    trace.record(|| {
        tracing::debug!(target: "dial", phase, attempt, timeout_ms = limit.as_millis(),
        direct_count = addrs.len(), relay_count = relays.len(), "Dial candidates")
    });
    let outcome = net::connect_with_fallback(ep, link.id, &addrs, &relays, &[], crate::proto::ALPN, limit, || None).await;
    let funnel = &outcome.funnel;
    // 建连成功后才有实际路径，候选列表本身不能说明最后走了哪条线路。
    let result = match &outcome.result {
        net::DialResult::Connected(conn) => {
            log_selected_route(trace, conn);
            "connected"
        }
        net::DialResult::TimedOut => "timed_out",
        net::DialResult::Failed(_) => "failed",
    };
    trace.record(|| {
        tracing::debug!(target: "dial", phase, attempt, result,
        lan = funnel.lan_v4, overlay = funnel.overlay_v4, wan = funnel.wan_v4, ipv6 = funnel.ipv6,
        relays = funnel.relay_count, warmup_ms = funnel.warmup_wait_ms, primary_ms = funnel.primary_elapsed_ms,
        total_ms = funnel.total_elapsed_ms, fallback = %funnel.fallback_reason.as_ref().map_or_else(|| "none".into(), |r| format!("{r:?}")),
        clear_timeout = funnel.clear_ip_addrs_timed_out, stale_addresses = outcome.poisoned_addrs, "Dial timing breakdown")
    });
    // 遇到失效地址只清理本次查看器的候选，避免覆盖节点并发学到的新地址。
    if outcome.poisoned_addrs {
        // 查看器持有独立的 UDP 套接字。若让本机节点仅按设备 ID 清空地址，
        // 可能同时删除本次拨号过程中由更新的 Meet 交换学到的地址。
        log!("stale direct address caused handshake abort; cleared this viewer's cached addresses");
        trace.record(|| tracing::debug!(target: "dial", removed = %socket_addresses(&link.addrs), "Cleared stale direct candidates"));
        link.addrs.clear();
    }
    (outcome.result, outcome.funnel)
}

// 只记录中转主机和端口。URL 可能包含凭据、证书参数及路径，不能直接格式化。
// 将中转 URL 缩减为可记录的主机和端口，缺少主机时使用占位名称。
fn relay_address(url: &RelayUrl) -> String {
    let host = url.host_str().unwrap_or("unknown");
    match url.port_or_known_default() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

// 把直连地址按原次序格式化为诊断列表，不发起探测。
fn socket_addresses(addrs: &[SocketAddr]) -> String {
    format!("[{}]", addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

// 对每个中转先去掉敏感字段，再拼成用于日志的列表。
fn relay_addresses(relays: &[RelayUrl]) -> String {
    format!("[{}]", relays.iter().map(relay_address).collect::<Vec<_>>().join(", "))
}

// 这里记录的是交给底层拨号器的候选。QUIC 会并行探路，不能把未选中的地址一概当作失败。
// 按本轮实际传入的 direct 和 relays 记录策略与候选，供首拨和重拨对比。
fn log_effective_plan(trace: &ViewerTrace, link: &Link, relay_only: bool, direct: &[SocketAddr], relays: &[RelayUrl]) {
    if !trace.enabled(tracing::Level::DEBUG) {
        return;
    }
    trace.record(|| {
        tracing::debug!(target: "dial", plan_source = "runtime",
            relay_only, no_public = link.no_public, public_allowed = link.endpoint_relays(relay_only).public,
            direct = %socket_addresses(direct), relays = %relay_addresses(relays),
            own = %relay_addresses(&link.relays.own), primary = %relay_addresses(&link.primary), "Effective connection plan");
        for (index, addr) in link.addrs.iter().enumerate() {
            let action = if relay_only { "skip_relay_only" } else { "submit" };
            tracing::debug!(target: "dial", index, address = %addr, action, "Direct candidate");
        }
        for (index, relay) in link.via.iter().enumerate() {
            let public = net::public_index(relay).is_some();
            let action = if relays.contains(relay) {
                "submit"
            } else if public {
                "skip_public"
            } else {
                "skip_non_primary"
            };
            tracing::debug!(target: "dial", index, address = %relay_address(relay), public, action, "Relay candidate");
        }
    });
}

// 选路只读取已选路径的类型和脱敏地址，不把底层路径描述或完整 URL 写入会话文件。
// 读取 conn 当前选中路径及往返时间，作为连接建立时的快照写入 trace。
pub(in crate::viewer_node) fn log_selected_route(trace: &ViewerTrace, conn: &Connection) {
    if !trace.enabled(tracing::Level::DEBUG) {
        return;
    }
    for path in conn.paths().iter().filter(|p| p.is_selected()) {
        trace.record(|| match path.remote_addr() {
            iroh::TransportAddr::Ip(addr) => {
                tracing::debug!(target: "route", transport = "direct", address = %addr, "Selected connection route")
            }
            iroh::TransportAddr::Relay(url) => {
                tracing::debug!(target: "route", transport = "relay", address = %relay_address(url), "Selected connection route")
            }
            _ => (),
        });
    }
}

// 管道请求会阻塞。运行中的会话在阻塞线程池中查询，避免占用控制流和媒体读取线程。
// 把 req 交给本机请求回调；超时、阻塞任务异常或 IPC 错误都折叠成 None，由上层决定是否重试。
pub(super) async fn local_node_reply(request: &NodeRequest, req: String) -> Option<String> {
    let request = request.clone();
    // 外层超时限制异步调用者的等待时间。已经开始的阻塞调用仍由自身的 IPC 超时结束。
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(crate::session_log::worker(move || request(&req))),
    )
    .await
    .ok()?
    .ok()?
    .ok()
}
