// 阅读顺序：入口准备 ViewerEnvironment → 并行首拨和本地初始化 → run_core → run_connected。
use super::session::run_connected;
use super::*;

/// The session's own key and its device proof (see `ident`).
fn session_key(a: &ViewArgs) -> Result<(SecretKey, String)> {
    // Stdin::lines locks stdin immediately. A managed viewer reserves that lock
    // for parent EOF, so only acquire it when a grant or proof is actually read.
    // 延迟获取标准输入锁，让托管进程在无需读取凭据时仍能通过 EOF 感知父进程退出。
    let mut lines = std::iter::once_with(|| std::io::stdin().lines()).flatten();
    if a.private_display {
        // 私有分屏的授权排在会话密钥之前。先核对格式，再保存在当前窗口，留给桌面握手。
        let grant = lines.next().transpose()?.ok_or_else(|| anyhow!("missing private display grant"))?;
        if grant.parse::<EndpointId>().is_err() {
            bail!("invalid private display grant");
        }
        *local().child_grant.lock().unwrap() = Some(grant);
    }
    if a.proof_stdin {
        // 父进程依次写入十六进制会话密钥和签名证明。不要把这两行放进命令行或调试日志。
        let mut next = || lines.next().transpose().ok().flatten().unwrap_or_default();
        let (hex, proof) = (next(), next());
        let bytes: Vec<u8> = (0..hex.trim().len() / 2).filter_map(|i| u8::from_str_radix(hex.trim().get(i * 2..i * 2 + 2)?, 16).ok()).collect();
        let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow!("--proof-stdin: bad session key"))?;
        return Ok((SecretKey::from_bytes(&arr), proof.trim().to_string()));
    }
    // 没有父进程提供的证明时，用设备身份签发临时公钥。网络端点使用临时私钥。
    let device = net::load_key(&a.key.clone().unwrap_or_else(net::default_key_path))?;
    let session = SecretKey::generate();
    let proof = crate::ident::issue(&device, session.public());
    Ok((session, proof))
}

/// Parsed `"ok\t{addrs}\t{via}\t{own}\t{public}[\t{name}]"` reply from the local node's `dial` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DialPlan {
    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) via: Vec<RelayUrl>,
    pub(crate) own: Vec<RelayUrl>,
    pub(crate) public: bool,
}

impl DialPlan {
    pub(crate) fn from_node(body: &str) -> Result<Self> {
        // 这里接收去掉状态前缀的正文。保留空列，最多切成五段，末尾可选名称不参与线路选择。
        let mut fields = body.splitn(5, '\t');
        let addrs = fields
            .next()
            .ok_or_else(|| anyhow!("missing addresses"))?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        // via 指向对端可达的中转；own 描述本端可使用的中转。不能把两列互换。
        let via = fields
            .next()
            .ok_or_else(|| anyhow!("missing relay routes"))?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        let own = fields
            .next()
            .ok_or_else(|| anyhow!("missing own relays"))?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        let public = match fields.next() {
            Some("1") => true,
            Some("0") => false,
            _ => bail!("invalid public relay policy"),
        };
        Ok(Self { addrs, via, own, public })
    }

    // 只取解析后的线路字段，不能记录原始 IPC 响应、会话证明或中转 URL 中的认证参数。
    #[track_caller]
    pub(crate) fn log_received(&self, trace: &ViewerTrace, source: &str, reason: &str, elapsed: Duration) {
        let caller = std::panic::Location::caller();
        trace.record(|| {
            tracing::info!(target: "node", viewer_caller = %source_at(caller.file(), caller.line()),
                source, reason, elapsed_ms = elapsed.as_millis(), direct_count = self.addrs.len(),
                via_count = self.via.len(), own_count = self.own.len(), public = self.public, "Received connection plan from local node");
            tracing::debug!(target: "node", viewer_caller = %source_at(caller.file(), caller.line()),
                source, reason, addrs = %socket_addresses(&self.addrs), via = %relay_addresses(&self.via),
                own = %relay_addresses(&self.own), public = self.public, "Connection plan received");
        });
    }

    pub(crate) fn policy(&self) -> net::Relays {
        net::Relays {
            own: self.own.clone(),
            theirs: self.via.iter().filter(|u| net::public_index(u).is_none()).cloned().collect(),
            public: self.public,
            keep: false,
            token: None,
        }
    }

    pub(crate) fn cacheable(&self) -> bool {
        if self.via.is_empty() {
            return !self.public;
        }
        let offers_public = self.via.iter().any(|u| net::public_index(u).is_some());
        !offers_public || (self.public && net::public_relays().iter().all(|u| self.via.iter().any(|v| rc_net::select::same_relay(v, u))))
    }
}

pub(crate) fn primary_snapshot(key: &std::path::Path) -> Result<Vec<RelayUrl>> {
    // 以当前设备密钥定位配置，取本次连接使用的首选中转快照。
    let settings = crate::store::Settings::load_read_only(&crate::store::settings_path(key))?;
    Ok(if settings.primary { settings.relays.into_iter().next().unwrap_or_default() } else { Vec::new() })
}

pub(super) fn parse_dial_reply(reply: &str) -> Option<DialPlan> {
    // 普通 dial 要求成功前缀；dial-proof 还需先由大厅代码验证签名及其对应的会话公钥。
    DialPlan::from_node(reply.strip_prefix("ok\t")?).ok()
}

// 线路是否由节点维护，与运行时是谁创建的、是否有大厅窗口无关。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialPlanSource {
    Static,
    Node,
}

// 节点提供线路并不代表它也托管端点。独立进程用自己的会话密钥创建端点，
// 同进程窗口由节点按策略分配端点。两者互斥，避免出现既没有密钥也没有节点的状态。
enum EndpointProvider {
    Session(SecretKey),
    #[cfg(windows)]
    Shared { source: crate::lobby::ViewerSource, confirmed: bool },
}

// Link 随拨号结果交给恢复流程。它保留策略和凭据来源，端点的释放责任单独由租约记录。
pub(super) struct Link {
    id: EndpointId,
    provider: EndpointProvider,
    primary: Vec<RelayUrl>,
    relays: net::Relays,
    addrs: Vec<SocketAddr>,
    via: Vec<RelayUrl>,
    /// Initial `--no-public` flag; node refreshes may never re-enable public relays.
    no_public: bool,
    plan_source: DialPlanSource,
}

impl Link {
    pub(super) fn uses_node(&self) -> bool {
        self.plan_source == DialPlanSource::Node
    }

    fn new(a: &ViewArgs, provider: EndpointProvider, proof: String, plan_source: DialPlanSource, trace: &ViewerTrace) -> Result<Link> {
        // 先复制参数，过滤公共中转时不改动 ViewArgs，分离窗口仍能读取原始选项。
        let mut own = a.relay.clone();
        let mut theirs = a.via.clone();
        if a.no_public {
            for (role, urls) in [("own", &mut own), ("via", &mut theirs)] {
                urls.retain(|url| {
                    let keep = net::public_index(url).is_none();
                    if !keep { log_skipped_relay(trace, role, url, true); }
                    keep
                });
            }
        }
        let mut via = theirs.clone();
        // 节点返回空中转列表可能表示仅允许局域网连接。只有静态线路才补全默认中转。
        if via.is_empty() && plan_source == DialPlanSource::Static {
            via = own.clone();
            if !a.no_public && via.is_empty() {
                via = net::public_relays();
            }
        }
        // 保存证明供端点和 Hello 使用。共享端点实际分配后会用对应的证明覆盖这里的初值。
        let relays = net::Relays { own, public: !a.no_public, theirs, token: Some(proof), keep: false };
        // 独立端点从本地配置取首选中转，进程内大厅则直接提供同一节点的配置快照。
        let primary = match &provider {
            EndpointProvider::Session(_) => primary_snapshot(&a.key.clone().unwrap_or_else(net::default_key_path))?,
            #[cfg(windows)]
            EndpointProvider::Shared { source, .. } => source.primary_relays(),
        };
        Ok(Link {
            primary,
            id: a.id,
            provider,
            relays,
            addrs: a.addr.clone(),
            via,
            no_public: a.no_public,
            plan_source,
        })
    }

    fn own_with_primary(&self, primary: &[RelayUrl]) -> Vec<RelayUrl> {
        let own: Vec<RelayUrl> = self.via.iter().filter(|u| net::public_index(u).is_none()).cloned().collect();
        let only: Vec<RelayUrl> = own.iter().filter(|u| primary.iter().any(|p| rc_net::select::same_relay(p, u))).cloned().collect();
        if only.is_empty() { own } else { only }
    }

    /// The self-hosted relays to the host: what 只走中转 goes through (a
    /// public relay carries no session, see `rc_net::select`). With a
    /// primary relay set and offered by the host, only that one.
    pub(super) fn own(&self) -> Vec<RelayUrl> {
        self.own_with_primary(&self.primary)
    }

    fn dial_parts_with_primary(&self, relay_only: bool, primary: &[RelayUrl]) -> (Vec<SocketAddr>, Vec<RelayUrl>) {
        let own = self.own_with_primary(primary);
        match (relay_only, own.is_empty()) {
            (false, _) => (self.addrs.clone(), self.via.clone()),
            (true, true) if self.uses_node() || !self.relays.public => (Vec::new(), Vec::new()),
            // --relay-only without a self-hosted relay (tests): the relays it has.
            (true, true) => (Vec::new(), self.via.clone()),
            (true, false) => (Vec::new(), own),
        }
    }

    fn dial_parts(&self, relay_only: bool) -> (Vec<SocketAddr>, Vec<RelayUrl>) {
        self.dial_parts_with_primary(relay_only, &self.primary)
    }

    fn dial_target_with_primary(&self, relay_only: bool, primary: &[RelayUrl]) -> EndpointAddr {
        let (ips, via) = self.dial_parts_with_primary(relay_only, primary);
        net::dial_addr(self.id, &ips, &via)
    }

    /// Merges a refreshed local-node dial plan into this `Link` while honoring
    /// `--no-public` and keeping fallback addresses if the node momentarily has
    /// none (e.g. during a host restart). Callers replace the endpoint rather
    /// than editing its live relay map.
    fn merge_dial(&mut self, plan: DialPlan, trace: &ViewerTrace) {
        // 节点能收紧公共中转策略，但不能放宽用户在启动时明确禁止的选项。
        let allow_public = plan.public && !self.no_public;
        self.relays.public = allow_public;

        // A previous plugin generation's local port is never a fallback.
        #[cfg(feature = "desktop")]
        self.addrs.retain(|a| !a.ip().to_canonical().is_loopback());
        #[cfg(feature = "desktop")]
        let (ephemeral, ordinary): (Vec<_>, Vec<_>) = plan.addrs.into_iter().partition(|a| a.ip().to_canonical().is_loopback());
        #[cfg(not(feature = "desktop"))]
        let (ephemeral, ordinary) = (Vec::<SocketAddr>::new(), plan.addrs);
        if !ordinary.is_empty() {
            let max_addrs = 8usize.max(ordinary.len());
            // 先按节点返回顺序加入新地址，再用旧候选补足；本轮给出的新地址不能因上限被截断。
            let mut merged = Vec::with_capacity(ordinary.len() + self.addrs.len());
            for a in ordinary {
                if !merged.contains(&a) {
                    merged.push(a);
                } else {
                    trace.record(|| tracing::debug!(target: "dial", address = %a, action = "skip_duplicate", "Direct candidate"));
                }
            }
            for &old in &self.addrs {
                if merged.len() >= max_addrs {
                    break;
                }
                if !merged.contains(&old) {
                    merged.push(old);
                }
            }
            self.addrs = merged;
        }

        for a in ephemeral {
            if !self.addrs.contains(&a) {
                self.addrs.push(a);
            } else {
                trace.record(|| tracing::debug!(target: "dial", address = %a, action = "skip_duplicate", "Direct candidate"));
            }
        }

        let mut new_own: Vec<RelayUrl> = Vec::new();
        for u in plan.own {
            if net::public_index(&u).is_some() || new_own.contains(&u) {
                log_skipped_relay(trace, "own", &u, true);
            } else {
                new_own.push(u);
            }
        }
        self.relays.own = new_own;

        let mut new_via: Vec<RelayUrl> = Vec::new();
        for u in plan.via {
            if (!allow_public && net::public_index(&u).is_some()) || new_via.contains(&u) {
                log_skipped_relay(trace, "via", &u, !allow_public);
                continue;
            }
            new_via.push(u);
        }
        self.via = new_via.clone();
        self.relays.theirs = new_via;
    }

    fn endpoint_relays(&self, relay_only: bool) -> net::Relays {
        let own = self.own();
        match (relay_only, own.is_empty()) {
            (false, _) => self.relays.clone(),
            (true, true) if self.uses_node() || !self.relays.public => net::Relays { public: false, theirs: Vec::new(), ..self.relays.clone() },
            // --relay-only without a self-hosted relay (tests): the relays it has.
            (true, true) => self.relays.clone(),
            (true, false) => net::Relays { public: false, theirs: own, ..self.relays.clone() },
        }
    }

    /// A new endpoint and the host's address. An endpoint with IP transports
    /// always finds the direct paths and one without never does, so another
    /// 线路 is another endpoint.
    async fn open(&mut self, relay_only: bool) -> Result<crate::lobby::OutboundEndpoint> {
        // 按本次线路模式计算绑定策略。切线可能改变是否启用直连，需要重新申请端点。
        let policy = self.endpoint_relays(relay_only);
        match &self.provider {
            EndpointProvider::Session(secret) => {
                // 独立进程持有自己的会话密钥，关闭时必须负责回收该端点。
                let endpoint = net::viewer_endpoint(secret.clone(), &policy, !relay_only, Some(self.primary.clone())).await?;
                Ok(crate::lobby::OutboundEndpoint { endpoint, proof: self.proof(), borrowed: false, reused: false })
            }
            #[cfg(windows)]
            EndpointProvider::Shared { source, confirmed } => {
                // 节点按实际分配的端点签发证明，不能沿用切换线路前的令牌。
                let mut policy = policy;
                policy.token = None;
                policy.theirs.retain(|url| net::public_index(url).is_none());
                let endpoint = source.open(policy, self.primary.clone(), relay_only, *confirmed).await?;
                self.relays.token = Some(endpoint.proof.clone());
                Ok(endpoint)
            }
        }
    }

    pub(super) fn proof(&self) -> String {
        self.relays.token.clone().unwrap_or_default()
    }
    pub(super) fn testing_relay(&self) -> bool {
        !self.primary.is_empty()
    }
}

/// How long 只走中转 tries the relay before it goes 自动 again; never with a
/// primary relay set: 只走中转 then tests that relay (see [`testing_relay`]).
pub(super) const RELAY_TRY: Duration = Duration::from_secs(10);

async fn dial_link(
    ep: &Endpoint, link: &mut Link, relay_only: bool, limit: Duration, trace: &ViewerTrace, phase: &str, attempt: u32,
) -> (net::DialResult, net::DialFunnel) {
    // 候选地址和中转由同一份 Link 生成。返回值同时包含连接结果和本次各阶段的计时。
    let (addrs, relays) = link.dial_parts(relay_only);
    log_effective_plan(trace, link, relay_only, &addrs, &relays);
    trace.record(|| tracing::debug!(target: "dial", phase, attempt, timeout_ms = limit.as_millis(),
        direct_count = addrs.len(), relay_count = relays.len(), "Dial candidates"));
    let outcome = net::connect_with_fallback(ep, link.id, &addrs, &relays, &[], crate::proto::ALPN, limit, || None).await;
    let funnel = &outcome.funnel;
    let result = match &outcome.result {
        net::DialResult::Connected(conn) => {
            log_selected_route(trace, conn);
            "connected"
        }
        net::DialResult::TimedOut => "timed_out",
        net::DialResult::Failed(_) => "failed",
    };
    trace.record(|| tracing::debug!(target: "dial", phase, attempt, result,
        lan = funnel.lan_v4, overlay = funnel.overlay_v4, wan = funnel.wan_v4, ipv6 = funnel.ipv6,
        relays = funnel.relay_count, warmup_ms = funnel.warmup_wait_ms, primary_ms = funnel.primary_elapsed_ms,
        total_ms = funnel.total_elapsed_ms, fallback = %funnel.fallback_reason.as_ref().map_or_else(|| "none".into(), |r| format!("{r:?}")),
        clear_timeout = funnel.clear_ip_addrs_timed_out, stale_addresses = outcome.poisoned_addrs, "Dial timing breakdown"));
    // 遇到失效地址只清理本次查看器的候选，避免覆盖节点并发学到的新地址。
    if outcome.poisoned_addrs {
        // This viewer has its own UDP socket. The node's id-only clear would
        // discard addresses learned by a newer Meet while our dial was in flight.
        log!("stale direct address caused handshake abort; cleared this viewer's cached addresses");
        trace.record(|| tracing::debug!(target: "dial", removed = %socket_addresses(&link.addrs), "Cleared stale direct candidates"));
        link.addrs.clear();
    }
    (outcome.result, outcome.funnel)
}

// 初次查询、重连刷新、直连上报和分屏授权统一使用当前窗口的节点。
// 嵌入式回调和进程内节点都不可用时，再通过本机 IPC 请求。
pub(super) fn request_local_node(request: &str, wait: Duration) -> Result<String> {
    // 嵌入回调一旦接管请求，其错误也原样返回，避免误向其他身份的本机节点重发。
    #[cfg(feature = "embedded")]
    if let Some(reply) = crate::embedded::viewer_reply(request) {
        return reply;
    }
    #[cfg(windows)]
    if let Some(source) = local().node.get() {
        return source.local_reply(request);
    }
    // 独立 CLI 最后走系统 IPC；调用者分别控制启动查询和运行期查询的等待时间。
    crate::node::call_here_with_wait(request, wait)
}

// 管道请求会阻塞。运行中的会话在阻塞线程池中查询，避免占用控制流和媒体读取线程。
async fn local_node_reply(req: String) -> Option<String> {
    // 外层超时限制异步调用者的等待时间。已经开始的阻塞调用仍由自身的 IPC 超时结束。
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(crate::session_log::worker(move || request_local_node(&req, Duration::from_millis(250)))),
    )
    .await
    .ok()?
    .ok()?
    .ok()
}

/// Read fresh candidates without changing the current endpoint's relay or pin map.
async fn refresh_link_from_node(link: &mut Link, trace: &ViewerTrace, reason: &str) -> Result<bool> {
    // 静态配置没有可查询的计划，直接返回未变更，让调用者沿用原端点。
    if !link.uses_node() {
        return Ok(false);
    }
    let started = Instant::now();
    trace.record(|| tracing::debug!(target: "node", reason, "Refreshing connection plan"));
    let plan = match &mut link.provider {
        #[cfg(windows)]
        EndpointProvider::Shared { source, confirmed } => {
            let plan = source.plan(link.id).await?;
            // 计划更新只能撤销已有的复用资格，不能把未经确认的会话升级为已确认。
            *confirmed &= source.confirms(&plan);
            plan
        }
        EndpointProvider::Session(_) => {
            let Some(raw) = local_node_reply(format!("dial\t{}", link.id)).await else {
                trace.record(|| tracing::debug!(target: "node", reason, "No node reply, keeping previous routes"));
                return Ok(false);
            };
            parse_dial_reply(&raw).ok_or_else(|| anyhow!("invalid refreshed dial plan"))?
        }
    };
    // 返回值与当前计划完全相同时只写摘要，仍执行原合并流程（包括临时地址处理）。
    if plan.addrs != link.addrs || plan.via != link.via || plan.own != link.relays.own || plan.public != link.relays.public {
        plan.log_received(trace, "local_node", reason, started.elapsed());
    } else {
        trace.record(|| tracing::debug!(target: "node", reason, elapsed_ms = started.elapsed().as_millis(), "Node returned current routes"));
    }
    // 先合并地址再比较中转配置。返回 false 也可能已经获得新的直连地址。
    let before = link.relays.clone();
    let old = trace.enabled(tracing::Level::DEBUG).then(|| (link.addrs.clone(), link.via.clone()));
    link.merge_dial(plan, trace);
    if let Some((old_addrs, old_via)) = old {
        log_plan_changes(trace, &old_addrs, &old_via, &before, link);
    }
    Ok(before != link.relays)
}

// 先比较合并后的真实状态，避免把旧地址回退误报为删除；绝不格式化携带 token 的 Relays。
fn log_plan_changes(trace: &ViewerTrace, old: &[SocketAddr], via: &[RelayUrl], before: &net::Relays, link: &Link) {
    trace.record(|| {
        if old == link.addrs && via == link.via && before == &link.relays {
            tracing::debug!(target: "dial", direct_count = old.len(), relay_count = via.len(), "Connection plan unchanged");
            return;
        }
        let (retained, added): (Vec<_>, Vec<_>) = link.addrs.iter().copied().partition(|a| old.contains(a));
        let removed: Vec<_> = old.iter().copied().filter(|a| !link.addrs.contains(a)).collect();
        tracing::debug!(target: "dial", added = %socket_addresses(&added), retained = %socket_addresses(&retained),
            removed = %socket_addresses(&removed), previous_via = %relay_addresses(via), via = %relay_addresses(&link.via),
            previous_own = %relay_addresses(&before.own), own = %relay_addresses(&link.relays.own),
            public_changed = before.public != link.relays.public, "Connection plan changes");
    });
}

// merge_dial keeps fallbacks. Only a new port on the same WAN IP supersedes
// a failed candidate; a reordering of previously tried ports does not.
fn prune_replaced_wan(addrs: &mut Vec<SocketAddr>, tried: &[SocketAddr]) {
    let fresh: Vec<_> = addrs.iter().copied().filter(|a| a.port() != 0 && !tried.contains(a)).collect();
    addrs.retain(|a| net::is_lan(a.ip()) || !tried.contains(a) || !fresh.iter().any(|b| b.ip() == a.ip() && b.port() != a.port()));
}

// 启动入口只负责提供运行时、可拨号的身份和窗口宿主。运行时由调用者持有，
// 因此独立进程会在整个会话结束后释放它，大厅则继续为其他窗口提供服务。
struct ViewerEnvironment<'a> {
    trace: ViewerTrace,
    runtime: &'a tokio::runtime::Runtime,
    started_at: Instant,
    link: Link,
    issuer: Option<EndpointId>,
    #[cfg(windows)]
    launch: Option<LobbyLaunch>,
}

#[cfg(windows)]
pub(super) fn run_lobby_viewer(args: &ViewArgs, launch: LobbyLaunch, trace: ViewerTrace) -> Result<()> {
    // 大厅已查过线路。仅在计划和实际使用的策略一致时才允许复用预热端点。
    let source = launch.source.clone();
    let plan = &launch.plan;
    // 节点确认原计划后还要复核实际生效的中转策略，避免把受 CLI 限制的窗口接到错误的共享端点。
    let provider = EndpointProvider::Shared { source: source.clone(), confirmed: source.confirms(plan) };
    let mut link = Link::new(args, provider, String::new(), DialPlanSource::Node, &trace)?;
    if let EndpointProvider::Shared { confirmed, .. } = &mut link.provider {
        *confirmed &= plan.own == link.relays.own && plan.via == link.via && plan.public == link.relays.public;
        trace.record(|| tracing::info!(target: "runtime", owner = "lobby", plan_confirmed = *confirmed, "Using lobby runtime and connection plan"));
    }
    // 运行时由大厅持有。保留点击时间，使首帧总耗时包含大厅查询和窗口准备。
    let environment = ViewerEnvironment {
        trace,
        runtime: source.runtime(),
        started_at: launch.click_at,
        link,
        issuer: Some(source.device()),
        launch: Some(launch),
    };
    prepare_and_run_viewer(args, environment)
}

// 嵌入式入口和标准输入启动的子窗口已经带有节点计划，不能再次申请凭据或覆盖线路。
// 原生 CLI 只有未明确指定密钥、地址和中转时才尝试自动发现本地节点。
fn needs_node_discovery(args: &ViewArgs) -> bool {
    !args.standalone
        && !args.proof_stdin
        && !args.private_display
        && args.key.is_none()
        && args.addr.is_empty()
        && args.via.is_empty()
        && args.relay.is_empty()
}

// 使用与大厅相同的 dial-proof 请求。私钥只留在本进程，本机节点仅签发临时公钥并返回线路。
// 返回 None 表示没有可用的 IPC 服务，此时才允许回到本地密钥和静态配置。
fn discover_node_link(args: &mut ViewArgs, trace: &ViewerTrace, request: impl FnOnce(&str) -> Result<String>) -> Result<Option<(Link, EndpointId)>> {
    // 手动指定线路、独立模式或父进程已给凭据时不再查找节点。
    if !needs_node_discovery(args) {
        return Ok(None);
    }
    // 只把临时公钥送往节点。请求失败和成功返回后校验失败采用不同处理方式。
    let secret = SecretKey::generate();
    let started = Instant::now();
    let reply = match request(&format!("dial-proof\t{}\t{}", args.id, secret.public())) {
        Ok(reply) => reply,
        #[cfg(windows)]
        Err(error) if error.is::<crate::pipe::Connected>() => return Err(error),
        Err(_) => return Ok(None),
    };
    // 不能把拒绝、损坏的计划或签给别的会话的证明当成节点离线。
    let body = reply.strip_prefix("ok\t").ok_or_else(|| anyhow!("local node did not issue a dial plan"))?;
    let (proof, plan, issuer) = crate::lobby::dial_proof_reply(body, secret.public())?;
    // 只有通过校验的候选才合入启动参数，分屏再用签发者身份验证后续证明。
    let plan = DialPlan::from_node(plan)?;
    plan.log_received(trace, "local_ipc", "initial", started.elapsed());
    args.apply_dial_plan(plan);
    let link = Link::new(args, EndpointProvider::Session(secret), proof.to_owned(), DialPlanSource::Node, trace)?;
    Ok(Some((link, issuer)))
}

fn prepare_process_link(args: &mut ViewArgs, trace: &ViewerTrace) -> Result<(Link, Option<EndpointId>)> {
    // 计划来源和凭据来源分开判断。例如嵌入入口已有节点计划，但仍由本机设备签发证明。
    trace.record(|| tracing::debug!(target: "node", stdin_proof = args.proof_stdin, explicit_key = args.key.is_some(),
        discover = needs_node_discovery(args), "Selecting credential source"));
    // 大厅子进程和分屏接到的是父进程已筛选的参数，不能把它们误标为节点原始回复。
    #[cfg(feature = "embedded")]
    let from_runtime = crate::embedded::viewer_key().is_some();
    #[cfg(not(feature = "embedded"))]
    let from_runtime = false;
    if !from_runtime && (args.proof_stdin || !needs_node_discovery(args)) {
        trace.record(|| tracing::debug!(target: "node", source = if args.proof_stdin { "parent" } else { "arguments" },
            addrs = %socket_addresses(&args.addr), via = %relay_addresses(&args.via), own = %relay_addresses(&args.relay),
            no_public = args.no_public, "Supplied connection routes"));
    }
    let supplied_plan = args.proof_stdin || from_runtime;
    if !supplied_plan && needs_node_discovery(args) {
        trace.record(|| tracing::debug!(target: "node", "Requesting routes and session proof over local IPC"));
        let request = |request: &str| request_local_node(request, Duration::from_millis(250));
        if let Some((link, issuer)) = discover_node_link(args, trace, request)? {
            trace.record(|| tracing::info!(target: "node", "Local node issued session proof"));
            return Ok((link, Some(issuer)));
        }
        trace.record(|| tracing::warn!(target: "node", "Local node unavailable, using local key and static routes"));
    }
    // 分离窗口还可能从标准输入取得私有授权，必须先读授权再读会话凭据。
    let (secret, proof) = session_key(args)?;
    // 主窗口记住签发者以备派生分屏；分屏本身不再继续派生窗口。
    let issuer = if args.proof_stdin && args.display.is_none() {
        anyhow::ensure!(!proof.is_empty(), "missing lobby session proof");
        Some(crate::ident::identify(secret.public(), &proof)?)
    } else {
        None
    };
    // 保留计划来源供首拨失败和断线恢复使用，不能仅凭是否带 --key 推断。
    let plan_source = if supplied_plan { DialPlanSource::Node } else { DialPlanSource::Static };
    Ok((Link::new(args, EndpointProvider::Session(secret), proof, plan_source, trace)?, issuer))
}

pub(super) fn run_process_viewer(mut args: ViewArgs, trace: ViewerTrace) -> Result<()> {
    // 独立入口的首帧计时从这里开始，不含上层设备码解析和嵌入入口预取计划的时间。
    let started_at = Instant::now();
    // 同步入口拥有运行时，直到 prepare_and_run_viewer 返回才释放，后台拨号和会话共用它。
    trace.record(|| tracing::debug!(target: "runtime", owner = "viewer", worker_threads = 2, "Creating viewer runtime"));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
        .inspect_err(|e| trace.record(|| tracing::error!(target: "runtime", kind = ?e.kind(), "Failed to create runtime")))?;
    trace.record(|| tracing::info!(target: "runtime", workers = 2, elapsed_ms = started_at.elapsed().as_millis(), "Standalone runtime initialized"));
    let preparing = Instant::now();
    let (link, issuer) = prepare_process_link(&mut args, &trace).inspect_err(|e| trace.failure("credentials_or_plan", e))?;
    trace.record(|| tracing::info!(target: "node", plan = ?link.plan_source, elapsed_ms = preparing.elapsed().as_millis(), "Session credentials and routes ready"));
    // 把借用范围限定在下面的同步调用中，Windows 独立窗口无需大厅注册回调。
    let environment = ViewerEnvironment {
        trace,
        runtime: &runtime,
        started_at,
        link,
        issuer,
        #[cfg(windows)]
        launch: None,
    };
    prepare_and_run_viewer(&args, environment)
}

// 窗口和控制写任务必须使用同一队列和时钟。即使握手前已经有输入，
// 建连后仍能按原时间戳判断消息是否过期，重连时也无需换队列。
pub(super) struct ViewerInput {
    pub control: CtrlTx,
    pub receiver: mpsc::UnboundedReceiver<StampedMsg>,
    pub epoch: Instant,
}

// Windows 的窗口和渲染线程在拨号时启动。其他平台先保存标题，
// 等握手返回真实尺寸后，由运行事件循环的主线程创建原生窗口。
pub(super) struct ViewerPresentation {
    #[cfg(windows)]
    pub viewer: window::ViewerWindowHandle,
    #[cfg(windows)]
    pub state: Arc<WindowState>,
    #[cfg(windows)]
    pub renderer: super::decode::PreparedRenderer,
    #[cfg(not(windows))]
    pub title: String,
}

// 汇入 run_core 的是一组已开始准备的资源，解码能力仍可能在后台探测。
struct ViewerResources {
    trace: ViewerTrace,
    started_at: Instant,
    settings: InitialDisplaySettings,
    input: ViewerInput,
    display: PreparedDisplay,
}

struct PreparedDisplay {
    presentation: ViewerPresentation,
    #[cfg(not(windows))]
    decoder: std::thread::JoinHandle<Result<u8>>,
}

impl PreparedDisplay {
    // 只在组装 Hello 时等待能力。Windows 直接向将要显示画面的渲染线程取结果。
    fn resolve_decoder(self, timing: &mut InitialDial) -> (ViewerPresentation, Result<u8>) {
        #[cfg(windows)]
        {
            let mut presentation = self.presentation;
            let (caps, waited) = presentation.renderer.caps();
            timing.capability_wait = waited;
            (presentation, caps)
        }
        #[cfg(not(windows))]
        {
            // 只统计到达同步点之后仍需等待的时间，线程此前与网络并行的耗时不重复计算。
            let wait_at = Instant::now();
            let waiting = !self.decoder.is_finished();
            let caps = self.decoder.join().unwrap_or_else(|_| Err(anyhow!("HEVC probe panicked")));
            if waiting {
                timing.capability_wait = wait_at.elapsed();
            }
            (self.presentation, caps)
        }
    }
}

fn prepare_and_run_viewer(args: &ViewArgs, environment: ViewerEnvironment<'_>) -> Result<()> {
    // 启动首拨后立即准备本地资源。窗口注册失败、创建失败或用户提前关闭都会撤销这一次拨号。
    let runtime = environment.runtime;
    let started_at = environment.started_at;
    let trace = environment.trace;
    trace.record(|| tracing::debug!(target: "session", view_only = args.view_only, detached = args.display.is_some(), "Preparing input queue and display resources"));
    // 先把 Link 移入任务。后续只能从任务结果取得带有最新候选和凭据的 Link。
    let dial = start_initial_dial(runtime, args, environment.link, trace.clone());
    let title = args.name.clone().unwrap_or_else(|| args.id.fmt_short().to_string());
    #[cfg(windows)]
    let quality = crate::quality::QualitySession::new(&args.id.to_string(), args.fps, args.mbps);
    #[cfg(not(windows))]
    let quality = crate::quality::current();
    // 窗口与写任务共用这个时间原点，握手完成后仍可判断早期输入的年龄。
    // 窗口与后台配置同步线程共用同一 QualitySession，不依赖线程当前绑定的设备。
    let _ = quality.trace.set(trace.clone());
    trace.record(|| tracing::debug!(target: "session", standalone = args.standalone, relay_only = args.relay_only,
        no_public = args.no_public, private_display = args.private_display, fps = %args.fps.map_or_else(|| "auto".into(), |v| v.to_string()),
        mbps = %args.mbps.map_or_else(|| "auto".into(), |v| v.to_string()),
        "Viewer options"));
    let epoch = Instant::now();
    let (sender, receiver) = mpsc::unbounded_channel();
    let control = CtrlTx::with_scroll(sender, epoch, quality.invert_scroll_flag());
    // Windows 窗口先持有发送端，唯一的接收端随 ViewerInput 交给控制写任务。
    #[cfg(windows)]
    let window_control = control.clone();
    let input = ViewerInput { control, receiver, epoch };

    // 以下操作都要在对应窗口的上下文中执行，确保配置、日志和派生任务归属同一会话。
    let run = |presentation: ViewerPresentation| {
        // 在窗口上下文内设置终端目标，确保多窗口操作落到正确设备。
        crate::term::set_session(args.id, &title);
        emit_event(ViewEvent::Connecting);
        configure_viewer_window(args, environment.issuer).inspect_err(|e| trace.failure("window_config", e))?;
        // 先应用父窗口和分屏约束，再计算首次 Hello 的显示配置。
        let settings = prepare_initial_display_settings(args);
        let display = PreparedDisplay {
            presentation,
            #[cfg(not(windows))]
            decoder: std::thread::spawn(crate::session_log::worker(|| {
                let _ = CAN_HEVC444;
                render::hevc_caps()
            })),
        };
        // 此时网络任务可能已完成，也可能仍在绑定。统一在 run_core 中等待，避免分平台重复拨号。
        trace.record(|| tracing::info!(target: "window", window_thread = cfg!(windows), "Input queue ready, decoder probe started"));
        run_core(args, dial, ViewerResources { trace: trace.clone(), started_at, settings, input, display })
    };
    #[cfg(windows)]
    {
        // Windows 先建立窗口上下文，再由其中的回调进入共同流程。
        run_with_viewer_window(args, environment.launch, &title, quality, window_control, &trace, run)
    }
    #[cfg(not(windows))]
    // 其他平台此时只传标题，收到画面参数后才在主线程创建窗口。
    run(ViewerPresentation { title: title.clone() })
}

#[cfg(windows)]
fn run_with_viewer_window(
    args: &ViewArgs,
    launch: Option<LobbyLaunch>,
    title: &str,
    quality: Arc<crate::quality::QualitySession>,
    control: CtrlTx,
    trace: &ViewerTrace,
    run: impl FnOnce(ViewerPresentation) -> Result<()>,
) -> Result<()> {
    // 远端尺寸尚未返回，先以零尺寸初始化输入状态；只读窗口不开放控制。
    let state = WindowState::new(control, (0, 0), !args.view_only, args.hook_test);
    let key = args.key.clone().unwrap_or_else(net::default_key_path);
    // 大厅窗口彼此隔离。独立进程沿用父进程退出监听器所操作的默认窗口。
    let instance = if launch.is_some() { window::new_instance() } else { window::current_instance() };
    let audio = crate::audio::config::AudioSession::new(&args.id.to_string());
    // 960×540 是启动占位尺寸。初始化回调在该窗口实例中绑定快捷键和父子关系。
    let viewer = window::create_instance(instance, state.clone(), quality, audio, title, (960, 540), false, || {
        window::init_hotkeys(&key);
        bind_window_display(args);
        if let Some(launch) = &launch {
            // 把节点访问和状态上报绑定到当前窗口，避免并发会话共用错误的回调。
            let _ = local().node.set(launch.source.clone());
            let _ = local().report.set(launch.report.clone());
        }
    }).inspect_err(|e| trace.failure("window_create", e))?;
    // 从创建成功开始兜底关闭窗口，包括注册被拒、GPU 初始化失败和握手中断。
    struct CloseWindow(window::ViewerWindowHandle);
    impl Drop for CloseWindow {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _guard = CloseWindow(viewer.clone());
    let gpu_cache = if let Some(launch) = launch {
        // 等待建窗期间用户可能已经取消。注册被拒时正常返回，未消费的首拨由 Drop 撤销。
        if !(launch.register)(viewer.clone()) {
            trace.record(|| tracing::info!(target: "window", "Lobby cancelled window registration, stopping connection"));
            return Ok(());
        }
        launch.gpu_cache
    } else {
        None
    };
    // 在同一实例中启动渲染线程并执行后续流程，保证读取的画质、音频和窗口状态一致。
    viewer.with(|| {
        let renderer = super::decode::PreparedRenderer::start(viewer.clone(), args.hevc_caps, gpu_cache)
            .inspect_err(|e| trace.failure("renderer_start", e))?;
        run(ViewerPresentation { viewer: viewer.clone(), state, renderer })
    })
}

// 连接核心只消费已启动的首拨和窗口资源。所有入口共用重试、Hello、会话运行及释放顺序。
fn run_core(args: &ViewArgs, dial: InitialDialTask<'_>, resources: ViewerResources) -> Result<()> {
    // 沿用启动首拨的运行时，避免在连接阶段创建第二套线程池。
    let runtime = dial.runtime;
    // 资源包将移入会话，保留日志句柄用于会话返回后的租约清理。
    let trace = resources.trace.clone();
    // 此处处理关窗取消、任务或端点准备错误。网络超时在 attempt.outcome 中，交给后续逻辑决定是否重试。
    let (mut lease, attempt) = dial.wait().inspect_err(|e| trace.failure("initial_dial_task", e))?;
    // 先保存结果，保证恢复拨号、握手或会话失败时也能释放自建端点。借用的端点留给其他窗口。
    // 同步调用覆盖整个窗口生命周期。此处若直接使用问号返回，失败路径会跳过下面的显式清理。
    let result = finish_dial_and_run_session(runtime, args, &mut lease, attempt, resources);
    // 单独计量关闭端点的耗时，避免把用户使用远程桌面的时间算进清理阶段。
    let cleanup = Instant::now();
    // 租约只关闭自建端点。重连时可能已换端点，最终活动端点另由 shutdown_session 处理。
    runtime.block_on(lease.close_owned());
    trace.record(|| tracing::info!(target: "shutdown", borrowed = lease.borrowed, elapsed_ms = cleanup.elapsed().as_millis(), "Endpoint lease cleanup complete"));
    // 向上层保留原始会话结果，供 CLI 输出状态或由大厅上报。
    result
}

fn bind_window_display(args: &ViewArgs) {
    window::set_parent(args.parent.unwrap_or_default());
    if let Some(display) = &args.display {
        window::set_detached(display);
    }
}

// 区分当前窗口要绑定的屏幕和主窗口要保存的分离参数，确保后续窗口沿用相同的连接策略。
fn configure_viewer_window(args: &ViewArgs, issuer: Option<EndpointId>) -> Result<()> {
    // 分离窗口接收主窗口传来的状态并绑定指定屏幕。主窗口保存 DetachSpec，
    // 供后续创建分离窗口时沿用设备、线路、权限和大厅签发者信息。
    if args.popout_pipe {
        crate::popout_link::start_reader()?;
    }
    // Windows 必须在原生窗口创建前完成绑定，其他平台在此绑定即可。
    #[cfg(not(windows))]
    bind_window_display(args);
    if args.display.is_none() {
        // 只在首次设置时保存参数。这里记录的是启动配置，实际端点和连接由每次拨号单独管理。
        let _ = local().spec.set(Arc::new(DetachSpec {
            #[cfg(windows)]
            caps: Default::default(),
            device: args.id.to_string(),
            viewer_log: args.viewer_log,
            device_code: args.device_code.clone(),
            key: args.key.clone().unwrap_or_else(net::default_key_path),
            // 保留直连地址、对端和本端中转列表，以及禁用公共中转、强制中转等限制。
            addr: args.addr.clone(),
            via: args.via.clone(),
            relay: args.relay.clone(),
            no_public: args.no_public,
            relay_only: args.relay_only,
            read_only: args.view_only,
            // 进程内大厅直接提供签发者。通过标准输入启动时，需用会话公钥和证明识别签发者。
            lobby_issuer: issuer,
        }));
    }
    Ok(())
}

// 首次 Hello 的显示参数快照。display 描述本窗口希望使用的屏幕，restore 是设备要恢复的虚拟屏幕列表。
struct InitialDisplaySettings {
    quality: crate::proto::Quality,
    display: crate::proto::VdisplayHello,
    restore: Vec<crate::proto::VdisplaySpec>,
}

// 按设备初始化共享配置，再读取首次握手所需的画质和屏幕。
fn prepare_initial_display_settings(args: &ViewArgs) -> InitialDisplaySettings {
    // 每个窗口都跟随同一设备的画质选择。
    let id = args.id.to_string();
    // Windows 创建窗口时已绑定独立的音频会话。其他平台由主窗口加载音频设置。
    #[cfg(not(windows))]
    if args.display.is_none() {
        crate::audio::config::start(&id);
    }
    // 主窗口和分离窗口都监听同一设备的配置变化，避免各窗口独立维护画质。
    crate::quality::follow_shared(id.clone());
    // 首拨在后台进行时准备首次 Hello 的画质和显示配置。只有主窗口负责恢复设备的虚拟屏幕列表。
    let primary = args.display.is_none();
    let quality = crate::quality::choice().quality(crate::quality::screen());
    // 最后一个参数 rejoin 为 false，表示首次加入。若窗口已固定屏幕，优先使用该屏幕。
    let display = hello_vdisplay(&id, args.view_only, false);
    let restore = if primary { crate::quality::restore_vdisplays(&id, args.view_only) } else { Vec::new() };
    InitialDisplaySettings { quality, display, restore }
}

// 首拨和恢复拨号共用的状态。重试会更新线路、结果和统计，但保留首拨时间和原始地址用于比较。
struct DialAttempt {
    link: Link,
    relay_only: bool,
    // 必须在拨号前保存快照，因为 dial_link 可能在握手失败后清空 Link 中失效的地址。
    tried_addrs: Vec<SocketAddr>,
    started_at: Instant,
    // outcome 表示是否连通，funnel 记录同一次拨号的各阶段统计，两者在重试后一起替换。
    outcome: net::DialResult,
    funnel: net::DialFunnel,
}

type InitialDialResult = Result<(crate::lobby::OutboundEndpoint, DialAttempt)>;

// 同步窗口线程持有首拨任务。正常接管结果后由 run_core 释放租约，
// 窗口提前退出则由 Drop 通知任务停止，并回收可能已完成的结果。
struct InitialDialTask<'a> {
    runtime: &'a tokio::runtime::Runtime,
    task: tokio::task::JoinHandle<InitialDialResult>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl InitialDialTask<'_> {
    fn wait(mut self) -> InitialDialResult {
        // while_open 返回取消错误时保留 cancel。任务已返回时必须先解除清理，避免重复等待。
        let result = self.runtime.block_on(while_open(None, &mut self.task))?;
        // 任务已经被等待过，取走取消发送端让析构函数跳过二次等待，包括任务返回错误的情况。
        self.cancel.take();
        result.map_err(|e| anyhow!("initial dial task failed: {e}"))?
    }
}

impl Drop for InitialDialTask<'_> {
    fn drop(&mut self) {
        let Some(cancel) = self.cancel.take() else { return };
        // 析构时先通知取消，再等待任务交还资源。不能仅丢弃 JoinHandle，否则任务仍可能继续运行。
        let _ = cancel.send(());
        // 如果拨号恰好先完成，任务已交出租约，由当前线程补做清理。
        if let Ok(Ok((lease, _))) = self.runtime.block_on(&mut self.task) {
            self.runtime.block_on(lease.close_owned());
        }
    }
}

// 只记录中转主机和端口。URL 可能包含凭据、证书参数及路径，不能直接格式化。
fn relay_address(url: &RelayUrl) -> String {
    let host = url.host_str().unwrap_or("unknown");
    match url.port_or_known_default() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

fn log_skipped_relay(trace: &ViewerTrace, role: &str, relay: &RelayUrl, exclude_public: bool) {
    trace.record(|| {
        let action = if exclude_public && net::public_index(relay).is_some() { "skip_public" } else { "skip_duplicate" };
        tracing::debug!(target: "dial", role, address = %relay_address(relay), action, "Relay candidate");
    });
}

fn socket_addresses(addrs: &[SocketAddr]) -> String {
    format!("[{}]", addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

fn relay_addresses(relays: &[RelayUrl]) -> String {
    format!("[{}]", relays.iter().map(relay_address).collect::<Vec<_>>().join(", "))
}

// 这里记录的是交给底层拨号器的候选。QUIC 会并行探路，不能把未选中的地址一概当作失败。
fn log_effective_plan(trace: &ViewerTrace, link: &Link, relay_only: bool, direct: &[SocketAddr], relays: &[RelayUrl]) {
    if !trace.enabled(tracing::Level::DEBUG) { return; }
    trace.record(|| {
        tracing::debug!(target: "dial", plan_source = if link.uses_node() { "node" } else { "static" },
            relay_only, no_public = link.no_public, public_allowed = link.endpoint_relays(relay_only).public,
            direct = %socket_addresses(direct), relays = %relay_addresses(relays),
            own = %relay_addresses(&link.relays.own), primary = %relay_addresses(&link.primary), "Effective connection plan");
        for (index, addr) in link.addrs.iter().enumerate() {
            let action = if relay_only { "skip_relay_only" } else { "submit" };
            tracing::debug!(target: "dial", index, address = %addr, action, "Direct candidate");
        }
        for (index, relay) in link.via.iter().enumerate() {
            let public = net::public_index(relay).is_some();
            let action = if relays.contains(relay) { "submit" } else if public { "skip_public" } else { "skip_non_primary" };
            tracing::debug!(target: "dial", index, address = %relay_address(relay), public, action, "Relay candidate");
        }
    });
}

// 选路只读取已选路径的类型和脱敏地址，不把底层路径描述或完整 URL 写入会话文件。
pub(super) fn log_selected_route(trace: &ViewerTrace, conn: &Connection) {
    if !trace.enabled(tracing::Level::DEBUG) { return; }
    for path in conn.paths().iter().filter(|p| p.is_selected()) {
        trace.record(|| match path.remote_addr() {
            iroh::TransportAddr::Ip(addr) => tracing::debug!(target: "route", transport = "direct", address = %addr, "Selected connection route"),
            iroh::TransportAddr::Relay(url) => tracing::debug!(target: "route", transport = "relay", address = %relay_address(url), "Selected connection route"),
            _ => (),
        });
    }
}

fn start_initial_dial<'a>(runtime: &'a tokio::runtime::Runtime, args: &ViewArgs, mut link: Link, trace: ViewerTrace) -> InitialDialTask<'a> {
    // 显式强制中转优先。只有来自保存偏好的中转模式允许在短超时后退回自动线路。
    let relay_only = args.relay_only || (!link.own().is_empty() && crate::quality::saved(&args.id.to_string()).relay_only);
    let limit = if relay_only && !args.relay_only && !link.testing_relay() { RELAY_TRY } else { Duration::from_secs(15) };
    // 一个取消信号同时覆盖端点绑定和实际拨号，发送端由 InitialDialTask 持有。
    let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
    let task = runtime.spawn(crate::session_log::task(async move {
        // 绑定和拨号都可取消。获得租约之后，取消路径也必须区分自建端点和借用端点。
        trace.record(|| tracing::debug!(target: "task", "Initial dial task started"));
        trace.record(|| tracing::debug!(target: "endpoint", plan = ?link.plan_source, provider = if matches!(&link.provider, EndpointProvider::Session(_)) {"session"} else {"shared"},
            public_allowed = link.relays.public, own_relays = link.relays.own.len(), "Endpoint policy"));
        let bind_start = Instant::now();
        trace.record(|| tracing::debug!(target: "dial", relay_only, "Preparing dial endpoint"));
        // 第一次选择借用接收端，以便绑定成功之后仍能在第二次选择中监听同一信号。
        let lease = tokio::select! {
            _ = &mut cancelled => bail!("viewer closed"),
            lease = link.open(relay_only) => lease?,
        };
        trace.record(|| tracing::info!(target: "dial", reused = lease.reused, borrowed = lease.borrowed,
            elapsed_ms = bind_start.elapsed().as_millis(), "Endpoint ready"));
        log!("viewer startup: endpoint creation {} ms", bind_start.elapsed().as_millis());
        // 先保存地址快照，拨号内部可能移除失败的候选，恢复时仍需比较新旧端口。
        trace.record(|| tracing::debug!(target: "endpoint", "Endpoint lease acquired"));
        let (tried_addrs, relays) = link.dial_parts(relay_only);
        trace.record(|| tracing::info!(target: "dial", relay_only, direct_count = tried_addrs.len(), relay_count = relays.len(),
            timeout_ms = limit.as_millis(), "Starting initial dial"));
        log!("initial dial ({}): {} direct addr(s), {} relay(s)", if relay_only { "relay-only" } else { "auto" }, tried_addrs.len(), relays.len());
        // 首拨计时从发起网络连接开始，端点创建耗时已单独记录。
        let started_at = Instant::now();
        let (outcome, funnel) = tokio::select! {
            _ = cancelled => {
                // 此时任务已经拿到租约但尚未交给 run_core，必须在任务内完成回收。
                lease.close_owned().await;
                bail!("viewer closed")
            }
            result = dial_link(&lease.endpoint, &mut link, relay_only, limit, &trace, "initial", 1) => result,
        };
        // 超时和网络错误仍是有效的首拨结果，交给统一恢复逻辑判断能否重试。
        trace.record(|| tracing::debug!(target: "task", "Initial dial task completed"));
        Ok((lease, DialAttempt { link, relay_only, tried_addrs, started_at, outcome, funnel }))
    }));
    InitialDialTask { runtime, task, cancel: Some(cancel) }
}

// 首拨失败后最多恢复一次。显式指定中转或正在测试中转时，不回退到自动线路。
fn retry_failed_initial_dial(
    runtime: &tokio::runtime::Runtime,
    args: &ViewArgs,
    lease: &mut crate::lobby::OutboundEndpoint,
    attempt: &mut DialAttempt,
    trace: &ViewerTrace,
) -> Result<bool> {
    // 返回值表示是否实际重试过。连接是否成功仍由 attempt.outcome 判断，首拨成功时直接沿用连接。
    if matches!(attempt.outcome, net::DialResult::Connected(_)) {
        return Ok(false);
    }

    trace.record(|| tracing::warn!(target: "dial", timeout = matches!(attempt.outcome, net::DialResult::TimedOut),
        elapsed_ms = attempt.started_at.elapsed().as_millis(), "Initial dial failed"));
    let link = &mut attempt.link;
    if attempt.relay_only {
        // 强制中转和指定中转测试都要求保持原线路约束，切换到自动线路会违背用户选择。
        if args.relay_only || link.testing_relay() {
            trace.record(|| tracing::debug!(target: "dial", forced = args.relay_only, primary = link.testing_relay(),
                "Automatic retry disabled by relay policy"));
            return Ok(false);
        }
        trace.record(|| tracing::info!(target: "dial", "Retrying with automatic route selection"));
        log!("no connection through the relay in {} s: 自动 instead", RELAY_TRY.as_secs());
        // 自动线路需要允许直连的端点。先释放原租约拥有的端点，再把新租约写回调用方。
        runtime.block_on(lease.close_owned());
        attempt.relay_only = false;
        *lease = runtime.block_on(while_open(None, link.open(false)))??;
        // 沿用首拨的计时起点，仅替换本次拨号的结果和统计。此分支结束后不再刷新地址重试。
        (attempt.outcome, attempt.funnel) = runtime.block_on(while_open(None, dial_link(&lease.endpoint, link, false, Duration::from_secs(15), trace, "retry", 2)))?;
    } else if link.uses_node() {
        // 自动线路可能碰到节点尚未上线或旧地址失效。把刷新、等待上线和重拨一起纳入窗口关闭监听。
        trace.record(|| tracing::info!(target: "dial", "Refreshing candidate addresses before retry"));
        log!("initial dial did not connect; refreshing candidates from local node and retrying once");
        (attempt.outcome, attempt.funnel) =
            runtime.block_on(while_open(None, refresh_candidates_and_redial(lease, link, &attempt.tried_addrs, trace)))??;
    } else {
        // 手动提供的自动线路没有大厅候选地址来源，保留原始失败原因。
        trace.record(|| tracing::debug!(target: "dial", "Static routes have no node refresh"));
        return Ok(false);
    }
    Ok(true)
}

// 冷启动恢复只进行一轮。tried_addrs 是首拨快照，link.addrs 则会随节点返回的拨号计划更新。
async fn refresh_candidates_and_redial(
    lease: &mut crate::lobby::OutboundEndpoint,
    link: &mut Link,
    tried_addrs: &[SocketAddr],
    trace: &ViewerTrace,
) -> Result<(net::DialResult, net::DialFunnel)> {
    // 清除端点记住的旧 IP 路径，只有中转配置变化才重建端点。
    lease.endpoint.clear_ip_addrs(link.id).await;
    // 刷新函数先合并候选地址，返回值只表示中转配置是否改变。仅地址变化时可以沿用端点。
    let changed = refresh_link_from_node(link, trace, "retry").await?;
    trace.record(|| tracing::debug!(target: "dial", previous_direct_count = tried_addrs.len(), updated_direct_count = link.addrs.len(),
        endpoint_rebuild = changed, "Connection plan refreshed"));
    if changed {
        lease.close_owned().await;
        *lease = link.open(false).await?;
    }
    let (_, relays) = link.dial_parts(false);
    // 地址未变且有中转时跳过刚失败的公网地址，否则只移除已被替换的端口。
    let before_prune = trace.enabled(tracing::Level::DEBUG).then(|| link.addrs.clone());
    let skip_failed_wan = link.addrs == tried_addrs && !relays.is_empty();
    if skip_failed_wan {
        link.addrs.retain(|addr| net::is_lan(addr.ip()));
    } else {
        // 同一公网 IP 出现新端口时才淘汰已试过的旧端口，端口顺序变化不会触发淘汰。
        prune_replaced_wan(&mut link.addrs, tried_addrs);
    }
    if let Some(previous) = before_prune {
        for addr in previous.iter().filter(|a| !link.addrs.contains(a)) {
            trace.record(|| tracing::debug!(target: "dial", address = %addr,
                reason = if skip_failed_wan { "failed_wan" } else { "replaced_port" }, "Removed retry candidate"));
        }
    }
    // 有新的物理局域网地址就立即尝试直连。否则若有中转，先短暂等待端点上线，
    // 即使等待超时也继续拨号。
    // 新候选必须有有效端口、未出现在首拨快照中，并且位于本机物理网卡直连的网段。
    let has_fresh_physical_lan =
        link.addrs.iter().any(|addr| addr.port() != 0 && !tried_addrs.contains(addr) && rc_net::select::is_physical_on_link(*addr));
    if !relays.is_empty() && !has_fresh_physical_lan {
        let online = tokio::time::timeout(Duration::from_millis(1200), lease.endpoint.online()).await.is_ok();
        trace.record(|| tracing::debug!(target: "dial", online, timeout_ms = 1200, "Retry endpoint wait completed"));
    }
    // 自动线路重拨另有 10 秒预算，上面的上线等待不占用这段时间。
    Ok(dial_link(&lease.endpoint, link, false, Duration::from_secs(10), trace, "retry", 2).await)
}

// 恢复机会用完后再生成面向用户的错误，避免把可恢复的首拨失败提前报告给界面。
fn connection_from_dial_result(outcome: net::DialResult) -> Result<Connection> {
    let no_answer = tr(
        "连不上对方：没有回应（对方没开机、没联网、睡着了，或者找不到通路）",
        "Cannot connect: no response (remote PC is off, offline, asleep, or unreachable)",
    );
    // 把底层握手超时和外层拨号超时统一显示为无回应，其他错误保留具体原因。
    match outcome {
        net::DialResult::Connected(conn) => Ok(conn),
        // 底层握手超时可能包在多层错误中，用完整错误链识别；外层超时则有独立的 TimedOut 分支。
        net::DialResult::Failed(e) if format!("{e:#}").contains("timed out") => Err(anyhow!(no_answer)),
        net::DialResult::Failed(e) => Err(anyhow!("{}{e:#}", tr("连不上对方：", "Cannot connect: "))),
        net::DialResult::TimedOut => Err(anyhow!(no_answer)),
    }
}

// 把解码、输入和窗口能力合并为协议位掩码。某项能力不可用时只去掉对应的位。
fn initial_hello_capabilities(args: &ViewArgs, hevc_caps: Result<u8>) -> u8 {
    // 探测失败只回退到 H.264。其余能力按只读权限、主窗口或分离窗口角色分别声明。
    // CAN_NO_WINDOWS 告知主机无需发送应用窗口列表和缩略图。只读会话不请求相对鼠标和锁定键同步。
    // 分离窗口只声明分屏角色。主窗口支持私有分离窗口，且仅在可控制时声明虚拟屏幕记忆能力。
    let caps = match hevc_caps {
        Ok(caps) => caps,
        Err(e) => {
            log!("no HEVC decoding here ({e:#}); asking for H.264");
            0
        }
    } | crate::proto::CAN_NO_WINDOWS
        | if args.view_only { 0 } else { crate::proto::CAN_RELATIVE_MOUSE | crate::proto::CAN_LOCK_KEYS }
        | if args.display.is_some() {
            crate::proto::CAN_DETACHED_DISPLAY
        } else {
            crate::proto::CAN_PRIVATE_POPOUT | if args.view_only { 0 } else { crate::proto::CAN_VDISPLAY_MEMORY }
        };
    // Linux 仅在原生 X11 且支持 XKB 时同步锁定键，其他环境清除这一位并保留其余能力。
    #[cfg(target_os = "linux")]
    let caps = if crate::x11::viewer_lock_keys_supported() != 0 { caps } else { caps & !crate::proto::CAN_LOCK_KEYS };
    caps
}

// 在 run_core 保留租约的期间完成重试、首次握手和会话运行。任一步返回错误都会回到统一清理处。
fn finish_dial_and_run_session(
    runtime: &tokio::runtime::Runtime,
    args: &ViewArgs,
    lease: &mut crate::lobby::OutboundEndpoint,
    mut attempt: DialAttempt,
    resources: ViewerResources,
) -> Result<()> {
    let ViewerResources { trace, started_at, settings, input, display } = resources;
    // 先让恢复流程更新租约与拨号状态，再取出最终线路，确保连接、端点和统计来自同一次拨号。
    let retried = retry_failed_initial_dial(runtime, args, lease, &mut attempt, &trace)
        .inspect_err(|e| trace.failure("dial_retry", e))?;
    // 恢复后从同一次尝试取出线路、结果和统计，避免重试成功却沿用首拨失败的线路信息。
    let DialAttempt { link, relay_only, started_at: dial_start, outcome, funnel, .. } = attempt;
    // 最终仍未连通时直接返回，不再等待解码线程或发送 Hello。
    let conn = connection_from_dial_result(outcome).inspect_err(|e| trace.failure("quic_connect", e))?;
    // dial_ms 从首拨开始算，包含中途的恢复耗时。路径、RTT 和 funnel 取最终成功的那次拨号。
    let connected_at = Instant::now();
    let dial_ms = connected_at.duration_since(dial_start).as_millis() as u64;
    // 记录握手前的路径快照；首帧显示时会再次取样，两者可能因 QUIC 路径迁移而不同。
    let (init_path, _, init_rtt_ms) = net::selected_path(&conn);
    trace.record(|| tracing::info!(target: "dial", path = path_kind_code(init_path), rtt_ms = %format_rtt_wire(init_path, init_rtt_ms),
        elapsed_ms = dial_ms, retried, "QUIC connection established"));
    // t_start 是窗口启动时间，dial_at 是首拨起点。warm_ep 表示最终使用的端点是否复用。
    let mut initial_dial = InitialDial {
        dial_at: dial_start,
        capability_wait: Duration::ZERO,
        warm_ep: lease.reused,
        t_start: started_at,
        dial_ms,
        connected_at,
        init_path,
        init_rtt_ms,
        funnel,
        retried,
    };

    // 现在才等待解码能力，探测与网络并行的部分不计入额外等待时间。
    let (presentation, hevc_caps) = display.resolve_decoder(&mut initial_dial);
    if hevc_caps.is_err() {
        trace.record(|| tracing::warn!(target: "render", "Decoder probe failed, falling back to H.264"));
    }
    let caps = initial_hello_capabilities(args, hevc_caps);
    trace.record(|| tracing::debug!(target: "handshake", caps, wait_ms = initial_dial.capability_wait.as_millis(), "Handshake capabilities ready"));
    // desktop_hello 从 watch 接收端读取当前能力。首次握手只需要快照，因此无需保留发送端。
    let (_, mut initial_caps) = watch::channel(caps);
    // 从最终线路取证明，因为重建端点可能更新证明。根据分离授权和能力位选择对应的 Hello 消息。
    trace.record(|| tracing::debug!(target: "handshake", primary = args.display.is_none(), view_only = args.view_only,
        fps = settings.quality.fps, auto_fps = settings.quality.auto_fps, max_kbps = settings.quality.kbps, short_side = settings.quality.short,
        yuv444 = settings.quality.yuv444, hevc = caps & CAN_HEVC != 0, hevc444 = caps & CAN_HEVC444 != 0, "Preparing Desktop Hello"));
    let hello = desktop_hello(&mut initial_caps, link.proof(), settings.quality, settings.display, settings.restore);
    let primary = args.display.is_none();
    // 这里只等待控制流打开和请求写入。first_stream 连同可能的发送错误一起交给 run_connected，
    // 由它结合主机关闭原因判断是否需要在服务交接后重新握手。
    // 窗口关闭时 while_open 会关闭已建立的连接。这里的 ? 只传播外层取消错误，保留内部发送结果。
    let hello_started = Instant::now();
    let first_stream = runtime.block_on(while_open(Some(&conn), super::session::send_hello(&conn, hello, primary)))?;
    trace.record(|| {
        if first_stream.is_ok() {
            tracing::info!(target: "handshake", elapsed_ms = hello_started.elapsed().as_millis(), "Desktop Hello sent");
        } else {
            tracing::warn!(target: "handshake", "Initial Hello failed, checking for host handoff");
        }
    });
    // 日志记录的是 QUIC 建连时刻的路径和往返延迟，此时尚未确认主机接受了桌面请求。
    log!(
        "viewer startup: QUIC connected in {dial_ms} ms via {} (rtt {}), funnel: [{}]",
        net::path_label(init_path),
        format_rtt_log(init_path, init_rtt_ms),
        format_dial_funnel(&initial_dial.funnel, retried)
    );
    // 连接、首个控制流和统计必须来自同一次拨号。会话接管它们以及已准备好的输入和渲染资源。
    // Route 持有同一端点的句柄，克隆不会再绑定 UDP 端口。后续切线只更新活动线路。
    let route = Route { link, ep: lease.endpoint.clone(), lease: lease.clone(), relay_only };
    // 将首个控制流的结果原样传给握手阶段，主机交接引起的写失败仍有恢复机会。
    let connected = super::session::ConnectedViewer { trace, route, conn, initial_dial, first_stream, caps, input, presentation };
    run_connected(runtime, args, connected)
}

/// The connection's endpoint and 线路, replaced when 线路 changes.
pub(super) struct Route {
    pub(super) link: Link,
    pub(super) ep: Endpoint,
    pub(super) lease: crate::lobby::OutboundEndpoint,
    pub(super) relay_only: bool,
}

impl Route {
    /// Manual CLI and an explicitly relay-only route must not initiate direct probes.
    pub(super) fn public_pause_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (self.link.uses_node() && !self.relay_only && self.link.relays.public).then(|| (self.ep.clone(), conn.clone()))
    }

    /// Eligible for seamless physical-LAN hot migration (node-managed routes that allow direct IP).
    pub(super) fn lan_upgrade_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (self.link.uses_node() && !self.relay_only).then(|| (self.ep.clone(), conn.clone()))
    }

    /// Over to `relay_only`: the old endpoint goes first, so the relays never
    /// see this session key twice.
    pub(super) async fn switch(&mut self, relay_only: bool) -> Result<()> {
        self.lease.close_owned().await;
        self.lease = self.link.open(relay_only).await?;
        self.ep = self.lease.endpoint.clone();
        self.relay_only = relay_only;
        Ok(())
    }

    pub(super) async fn dial(&mut self, limit: Duration, trace: &ViewerTrace, phase: &str, attempt: u32) -> net::DialResult {
        // 重连继续使用 Route 保存的当前线路，首拨统计不会被后续尝试覆盖。
        let (res, _) = dial_link(&self.ep, &mut self.link, self.relay_only, limit, trace, phase, attempt).await;
        res
    }

    /// Queries the local node for fresh candidate addresses and relays before
    /// reconnecting. No-op for static routes and
    /// bounded so a stalled/absent pipe never blocks reconnect.
    pub(super) async fn refresh_from_node(&mut self, trace: &ViewerTrace, reason: &str) -> Result<()> {
        let changed = refresh_link_from_node(&mut self.link, trace, reason).await?;
        // 借用的端点每次恢复都要重新向节点申请，即使中转列表没有变化。
        trace.record(|| tracing::debug!(target: "reconnect", reason, policy_changed = changed,
            borrowed = self.lease.borrowed, rebuild = changed || self.lease.borrowed, "Endpoint refresh decision"));
        if changed || self.lease.borrowed {
            self.switch(self.relay_only).await?;
        }
        Ok(())
    }
}

const MAX_LIVE_WAN_PROBES: usize = 6;

// Only the dedicated local IPC reply is eligible, never the old dial plan or device name.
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

/// Per control stream: idle until the host reports public-only, then at most
/// four local lookups and six distinct probes, all on this viewer's own endpoint.
pub(super) async fn watch_public_pause(ep: Endpoint, conn: Connection, mut paused: tokio::sync::watch::Receiver<(bool, u64)>, trace: ViewerTrace) {
    let id = conn.remote_id();
    let mut next_lookup = tokio::time::Instant::now();
    let mut episode = 0;
    // A rapid resume -> pause can coalesce in a watch channel. Keep an episode ID
    // so the second pause still gets a fresh budget even when we never saw false.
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
                // The host can notice the pause before our selected path catches up.
                // Wait within the episode deadline without spending a lookup slot.
                while net::selected_path_kind_rtt(&conn).0 != net::PathKind::Public {
                    if paths.next().await.is_none() {
                        return;
                    }
                }
                if conn.close_reason().is_some() {
                    return;
                }
                next_lookup = tokio::time::Instant::now() + Duration::from_secs(1);
                let Some(reply) = local_node_reply(format!("dial-live-wan\t{id}")).await else { continue };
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
        // A resume, stream abort (sender dropped), or closed connection cancels
        // outstanding work. The control reader never waits for a local IPC reply.
        tokio::select! {
            biased;
            _ = conn.closed() => return,
            changed = paused.wait_for(|&(on, n)| !on || n != episode) => if changed.is_err() { return },
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = probe => {}
        }
    }
}

fn parse_live_direct(reply: &str, is_physical: impl FnOnce(SocketAddr) -> bool) -> Option<[Option<SocketAddr>; 2]> {
    let fields = reply.trim_end_matches(['\r', '\n']).strip_prefix("ok\t")?;
    let (physical, easytier) = fields.split_once('\t')?;
    if easytier.contains('\t') {
        return None;
    }
    let addr = |raw: &str| raw.parse::<SocketAddr>().ok().filter(|a| a.port() != 0);
    Some([addr(physical).filter(|a| is_physical(*a)), addr(easytier).filter(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST)])
}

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

async fn local_node_reply_or_closed(conn: &Connection, cmd: String) -> Option<String> {
    tokio::select! {
        biased;
        _ = conn.closed() => None,
        r = local_node_reply(cmd) => r,
    }
}

/// Discover fresh physical LAN and EasyTier paths on an active node-managed session.
pub(super) async fn watch_lan_upgrade(ep: Endpoint, conn: Connection, trace: ViewerTrace) {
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
        if let Some(reply) = local_node_reply_or_closed(&conn, format!("dial-live-direct\t{id}")).await
            && let Some(candidates) = parse_live_direct(&reply, rc_net::select::is_physical_on_link)
        {
            let paths = conn.paths();
            let mut open = [false; 2];
            let mut physical_selected = false;
            let open_ips = paths.iter().filter_map(|p| match p.remote_addr() {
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
                net::invalidate_egress_cache();
                net_gen = net_gen.wrapping_add(1);
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_logs_keep_addresses_ordered_and_redact_relay_secrets() {
        use tracing::level_filters::LevelFilter;
        let id = SecretKey::generate().public();
        let dir = std::env::temp_dir().join(format!("viewer-plan-{id}"));
        let plan = DialPlan::from_node("192.168.1.7:80,127.0.0.1:45\thttps://user:secret@relay.example:7843/private?token=sensitive\t\t0").unwrap();
        for level in [LevelFilter::INFO, LevelFilter::DEBUG] {
            let mut file = PathBuf::new();
            ViewerTrace::run(&dir.join("device.key"), "peer", None, id, "cli", Some(level), |trace| {
                file = trace.path().unwrap().to_owned();
                plan.log_received(&trace, "local_ipc", "initial", Duration::from_millis(6));
                let mut link = cli_link(&["--proof-stdin"]);
                let old = (link.addrs.clone(), link.via.clone(), link.relays.clone());
                let mut refreshed = plan.clone();
                refreshed.via.push(plan.via[0].clone());
                refreshed.via.push(net::PUBLIC_RELAYS[0].parse().unwrap());
                link.merge_dial(refreshed, &trace);
                log_plan_changes(&trace, &old.0, &old.1, &old.2, &link);
                log_plan_changes(&trace, &link.addrs, &link.via, &link.relays, &link);
                let (direct, relays) = link.dial_parts(true);
                log_effective_plan(&trace, &link, true, &direct, &relays);
                Ok(())
            }).unwrap();
            let log = std::fs::read_to_string(file).unwrap();
            assert!(log.contains("elapsed_ms=6 direct_count=2 via_count=1 own_count=0 public=false"), "{log}");
            for sensitive in ["user:secret", "sensitive", "/private", "token="] {
                assert!(!log.contains(sensitive));
            }
            if level == LevelFilter::DEBUG {
                assert!(log.lines().any(|line| line.contains("addrs=[192.168.1.7:80, 127.0.0.1:45] via=[relay.example")
                    && line.contains(":7843] own=[] public=false")), "{log}");
                assert!(log.contains("action=skip_duplicate") && log.contains("action=skip_public"));
                assert!(log.contains("action=skip_relay_only") && log.contains("action=submit"));
                assert!(log.contains("Connection plan changes") && log.contains("Connection plan unchanged"));
            } else {
                assert!(!log.contains("192.168.") && !log.contains("relay.example"));
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn relay_log_excludes_credentials_and_query() {
        let url = "https://user:secret@relay.example:7843/private?token=sensitive#frag".parse().unwrap();
        assert_eq!(relay_address(&url).replace(".:", ":"), "relay.example:7843");
    }

    #[test]
    fn live_direct_reply_preserves_empty_slots_and_requires_exact_framing() {
        let lan: SocketAddr = "192.168.1.8:47820".parse().unwrap();
        let et: SocketAddr = "127.0.0.1:45001".parse().unwrap();
        let parse = |line: &str| parse_live_direct(line, |a| a == lan);
        assert_eq!(parse(&format!("ok\t{lan}\t{et}")), Some([Some(lan), Some(et)]));
        assert_eq!(parse(&format!("ok\t{lan}\t\r\n")), Some([Some(lan), None]));
        assert_eq!(parse(&format!("ok\t\t{et}\n")), Some([None, Some(et)]));
        assert_eq!(parse("ok\t\t"), Some([None, None]));
        for malformed in ["ok", "ok\t", "ok\t192.168.1.8:47820", "err\t\t", "ok\t\t\t", "ok\t\t127.0.0.1:45001\textra"] {
            assert_eq!(parse(malformed), None, "{malformed:?}");
        }
    }

    #[test]
    fn live_direct_discards_only_the_invalid_slot() {
        let lan: SocketAddr = "192.168.1.8:47820".parse().unwrap();
        let et: SocketAddr = "127.0.0.1:45001".parse().unwrap();
        for bad in ["bad", "192.168.1.8:0", "100.64.0.5:47820"] {
            assert_eq!(parse_live_direct(&format!("ok\t{bad}\t{et}"), |a| a.ip() == lan.ip()), Some([None, Some(et)]));
        }
        for bad in ["bad", "127.0.0.1:0", "127.0.0.2:45001", "[::1]:45001", "192.168.1.8:47820"] {
            assert_eq!(parse_live_direct(&format!("ok\t{lan}\t{bad}"), |a| a == lan), Some([Some(lan), None]));
        }
    }

    #[test]
    fn live_direct_cooldowns_are_independent_per_address_and_network_generation() {
        let lan = "192.168.1.8:47820".parse().unwrap();
        let et = "127.0.0.1:45001".parse().unwrap();
        let both = [Some(lan), Some(et)];
        let now = Instant::now();
        assert_eq!(due_direct_probes(both, [], &[None; 2], 7, now), both);
        let last = [Some((lan, 7, now)), Some((et, 7, now + Duration::from_secs(1)))];
        assert_eq!(due_direct_probes(both, [], &last, 7, now + Duration::from_secs(59)), [None, None]);
        assert_eq!(due_direct_probes(both, [], &last, 7, now + Duration::from_secs(60)), [Some(lan), None]);
        assert_eq!(due_direct_probes(both, [], &last, 7, now + Duration::from_secs(61)), both);
        let shortly_after = now + Duration::from_secs(2);
        for slot in 0..2 {
            let mut changed = both;
            let mut addr = changed[slot].unwrap();
            addr.set_port(addr.port() + 1);
            changed[slot] = Some(addr);
            let mut expected = [None; 2];
            expected[slot] = Some(addr);
            assert_eq!(due_direct_probes(changed, [], &last, 7, shortly_after), expected);
        }
        assert_eq!(due_direct_probes(both, [], &last, 8, shortly_after), both);
    }

    #[test]
    fn live_direct_skips_open_backups_and_selected_physical_suppresses_only_easytier() {
        let lan = "192.168.1.8:47820".parse().unwrap();
        let et = "127.0.0.1:45001".parse().unwrap();
        let other_lan = "192.168.1.9:47820".parse().unwrap();
        let both = [Some(lan), Some(et)];
        let now = Instant::now();
        let due = |paths: &[(SocketAddr, bool)]| due_direct_probes(both, paths.iter().copied(), &[None; 2], 1, now);
        assert_eq!(due(&[(lan, false)]), [None, Some(et)]);
        assert_eq!(due(&[(et, false)]), [Some(lan), None]);
        assert_eq!(due(&[(lan, false), (et, false)]), [None, None]);
        assert_eq!(due(&[(lan, true)]), [None, None]);
        assert_eq!(due(&[(other_lan, true)]), [Some(lan), None]);
        assert_eq!(due(&[]), both);
    }

    #[test]
    fn public_pause_only_probes_new_live_wan_candidates_within_budget() {
        let mut seen = Vec::new();
        for raw in ["err\tunknown command", "ok\t", "ok\tbad", "ok\t8.8.8.8:0", "ok\t8.8.8.8:1,8.8.8.8:2\tvia\town\t1\tname"] {
            assert!(new_live_wan(raw, &mut seen).is_empty());
        }
        let a: SocketAddr = "8.8.8.8:1".parse().unwrap();
        let b: SocketAddr = "9.9.9.9:2".parse().unwrap();
        assert_eq!(new_live_wan("ok\t8.8.8.8:1,8.8.8.8:1", &mut seen), &[a]);
        assert_eq!(new_live_wan("ok\t8.8.8.8:1,9.9.9.9:2", &mut seen), &[b]);
        assert!(new_live_wan("ok\t8.8.8.8:1", &mut seen).is_empty());
        assert_eq!(new_live_wan("ok\t8.8.8.8:3,8.8.8.8:4,8.8.8.8:5,8.8.8.8:6,8.8.8.8:7", &mut seen).len(), 4);
        assert!(new_live_wan("ok\t8.8.8.8:8", &mut seen).is_empty());
    }

    fn viewer_args(flags: &[&str]) -> ViewArgs {
        use clap::Parser;
        let id = SecretKey::from_bytes(&[9; 32]).public().to_string();
        let cli = crate::Cli::try_parse_from(["remote-control", "view", &id].into_iter().chain(flags.iter().copied())).unwrap();
        let Some(crate::Cmd::View(args)) = cli.cmd else { unreachable!() };
        args
    }

    #[test]
    fn cli_discovers_signed_plan_and_preserves_no_public() {
        let mut args = viewer_args(&["--no-public"]);
        let peer = args.id;
        let device = SecretKey::from_bytes(&[3; 32]);
        // 只替换 IPC 传输，使用真实签名和解析逻辑。地址是计划中的测试数据，无需连接该端口。
        let (link, issuer) = discover_node_link(&mut args, &ViewerTrace::default(), |request| {
            let session = request.strip_prefix(&format!("dial-proof\t{peer}\t")).unwrap().parse()?;
            let proof = crate::ident::issue(&device, session);
            Ok(format!("ok\t{proof}\t127.0.0.1:45001\t\t\t1\tpeer"))
        }).unwrap().unwrap();
        assert_eq!(issuer, device.public());
        let session = match &link.provider {
            EndpointProvider::Session(secret) => secret.public(),
            #[cfg(windows)]
            EndpointProvider::Shared { .. } => panic!("CLI must own its session key"),
        };
        assert_eq!(crate::ident::identify(session, &link.proof()).unwrap(), issuer);
        assert!(link.uses_node());
        assert_eq!(link.addrs, vec!["127.0.0.1:45001".parse::<SocketAddr>().unwrap()]);
        assert!(!link.relays.public);
        assert!(link.via.is_empty());
    }

    #[test]
    fn manual_cli_routes_never_request_node_credentials() {
        for flags in [
            &["--standalone"][..],
            &["--proof-stdin"],
            &["--key", "custom.key"],
            &["--addr", "127.0.0.1:45001"],
            &["--via", "https://relay.example/"],
            &["--relay", "https://relay.example/"],
        ] {
            let mut args = viewer_args(flags);
            assert!(discover_node_link(&mut args, &ViewerTrace::default(), |_| panic!("unexpected IPC for {flags:?}")).unwrap().is_none());
        }
    }

    #[test]
    fn cli_distinguishes_unavailable_node_from_invalid_reply() {
        let mut args = viewer_args(&[]);
        assert!(discover_node_link(&mut args, &ViewerTrace::default(), |_| Err(anyhow!("offline"))).unwrap().is_none());
        let other_session = SecretKey::generate();
        let proof = crate::ident::issue(&SecretKey::generate(), other_session.public());
        for reply in ["err\tdenied".to_owned(), "ok\t\t\t\t\t0".to_owned(), format!("ok\t{proof}\t\t\t\t0")] {
            assert!(discover_node_link(&mut args, &ViewerTrace::default(), |_| Ok(reply)).is_err());
        }
        assert!(discover_node_link(&mut args, &ViewerTrace::default(), |request| {
            let session = request.rsplit('\t').next().unwrap().parse()?;
            Ok(format!("ok\t{}\tbad-plan", crate::ident::issue(&other_session, session)))
        }).is_err());
        assert!(!args.no_public && args.addr.is_empty());
    }

    #[test]
    fn abandoning_initial_dial_waits_for_cancellation() {
        // 模拟创建窗口失败。Drop 返回时，首拨任务必须已经收到退出通知并完成收尾。
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let (finished, done) = std::sync::mpsc::channel();
        let task = runtime.spawn(async move {
            cancelled.await.unwrap();
            finished.send(()).unwrap();
            Err(anyhow!("viewer closed"))
        });
        drop(InitialDialTask { runtime: &runtime, task, cancel: Some(cancel) });
        done.try_recv().unwrap();
    }

    #[test]
    fn completed_initial_dial_error_is_returned_without_polling_twice() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (cancel, _cancelled) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(async { Err(anyhow!("endpoint unavailable")) });
        let result = InitialDialTask { runtime: &runtime, task, cancel: Some(cancel) }.wait();
        assert_eq!(result.err().unwrap().to_string(), "endpoint unavailable");
    }

    fn cli_link(flags: &[&str]) -> Link {
        let mut options = vec!["--key", "test-no-public/device.key", "--addr", "192.168.1.5:1111"];
        options.extend_from_slice(flags);
        let args = viewer_args(&options);
        let source = if args.proof_stdin { DialPlanSource::Node } else { DialPlanSource::Static };
        Link::new(&args, EndpointProvider::Session(SecretKey::from_bytes(&[7; 32])), "proof".into(), source, &ViewerTrace::default()).unwrap()
    }

    #[test]
    fn cold_retry_prunes_only_replaced_wan_ports_after_merge() {
        let mut link = cli_link(&["--proof-stdin", "--addr", "8.8.8.8:1111", "--addr", "9.9.9.9:1111"]);
        let tried = link.addrs.clone();
        let [lan, old, other] = tried[..] else { unreachable!() };
        let new = SocketAddr::new(old.ip(), 2222);
        let second = SocketAddr::new(old.ip(), 3333);
        let new_lan = SocketAddr::new(lan.ip(), 2222);
        link.merge_dial(parse_dial_reply(&format!("ok\t{new},{second},{new_lan}\t\t\t0")).unwrap(), &ViewerTrace::default());
        assert_eq!(link.addrs, [new, second, new_lan, lan, old, other]);
        prune_replaced_wan(&mut link.addrs, &tried);
        assert_eq!(link.addrs, [new, second, new_lan, lan, other]);
    }

    #[test]
    fn cold_retry_keeps_reordered_ports_without_a_new_mapping() {
        let first: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let second = SocketAddr::new(first.ip(), 5678);
        let mut merged = vec![second, first];
        prune_replaced_wan(&mut merged, &[first, second]);
        assert_eq!(merged, [second, first]);
    }

    #[test]
    fn no_public_filters_explicit_relays_before_dial_and_bind() {
        let public = net::PUBLIC_RELAYS[0];
        let own = "https://own.example/";
        let peer = "https://peer.example/";
        let own_url: RelayUrl = own.parse().unwrap();
        let peer_url: RelayUrl = peer.parse().unwrap();
        let mixed = cli_link(&["--no-public", "--via", public, "--via", peer, "--relay", public, "--relay", own]);
        assert_eq!(mixed.relays.own, [own_url.clone()]);
        assert_eq!(mixed.relays.theirs, [peer_url.clone()]);

        let fallback = cli_link(&["--no-public", "--via", public, "--relay", own]);
        assert!(fallback.relays.theirs.is_empty());
        assert_eq!(fallback.relays.own, [own_url.clone()]);

        let blocked = cli_link(&["--no-public", "--relay-only", "--via", public, "--relay", public]);
        assert!(blocked.relays.own.is_empty() && blocked.relays.theirs.is_empty());
        assert!(blocked.relays.map().is_none());

        for (link, expected) in [(mixed, vec![peer_url]), (fallback, vec![own_url]), (blocked, vec![])] {
            assert!(!link.relays.public);
            assert_eq!(link.via, expected);
            for relay_only in [false, true] {
                let (ips, via) = link.dial_parts_with_primary(relay_only, &[]);
                assert_eq!(ips.is_empty(), relay_only);
                assert_eq!(via, expected);
                let target = link.dial_target_with_primary(relay_only, &[]);
                assert_eq!(target.relay_urls().cloned().collect::<Vec<_>>(), expected);
            }
        }
    }

    #[test]
    fn explicit_public_relays_are_kept_without_no_public() {
        let public = net::PUBLIC_RELAYS[0];
        let link = cli_link(&["--via", public, "--relay", public]);
        assert!(link.relays.public);
        assert_eq!(link.via, [net::public_relays()[0].clone()]);
        assert_eq!(link.relays.own, link.via);
        assert_eq!(link.relays.theirs, link.via);
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn easytier_fresh_and_stale_local_ports_never_evict_an_existing_vpn() {
        let mut link = cli_link(&["--proof-stdin"]);
        let ordinary: Vec<SocketAddr> = (1..=8).map(|i| format!("100.64.0.{i}:4000").parse().unwrap()).collect();
        link.addrs = ordinary.clone();
        let old: SocketAddr = "127.0.0.1:4004".parse().unwrap();
        let new: SocketAddr = "127.0.0.1:4005".parse().unwrap();
        link.addrs.push(old);
        let plan = parse_dial_reply(&format!("ok\t{},{new}\t\t\t0", ordinary[0])).unwrap();
        link.merge_dial(plan, &ViewerTrace::default());
        let mut want = ordinary.clone();
        want.push(new);
        assert_eq!(link.addrs, want);
        link.merge_dial(parse_dial_reply("ok\t\t\t\t0").unwrap(), &ViewerTrace::default());
        assert_eq!(link.addrs, ordinary);
    }

    #[test]
    fn parse_and_merge_dial_reply_respects_policy_and_fallback() {
        let pub_relay = net::public_relays()[0].clone();
        let r1: RelayUrl = "https://203.0.113.10:7843/?rc-cert=aaa".parse().unwrap();
        let r2: RelayUrl = "https://203.0.113.20:7843/?rc-cert=bbb".parse().unwrap();
        let own2: RelayUrl = "https://203.0.113.30:7843/?rc-cert=ccc".parse().unwrap();
        let a_old: SocketAddr = "192.168.1.5:1111".parse().unwrap();
        let a_new: SocketAddr = "192.168.1.5:2222".parse().unwrap();
        let a_vpn: SocketAddr = "10.0.0.5:3333".parse().unwrap();

        // Reject error / malformed replies.
        assert!(parse_dial_reply("err\tbad id").is_none());
        assert!(parse_dial_reply("ok\t192.168.1.5:1111").is_none());

        // Parse 5-field reply (including trailing display name).
        let reply = format!("ok\t{a_new},{a_vpn}\t{pub_relay},{r1},{r2}\t{own2}\t1\tHostPC");
        let plan = parse_dial_reply(&reply).unwrap();
        assert_eq!(plan.addrs, vec![a_new, a_vpn]);
        assert_eq!(plan.via, vec![pub_relay.clone(), r1.clone(), r2.clone()]);
        assert_eq!(plan.own, vec![own2.clone()]);
        assert!(plan.public);

        // 1) no_public=true must NEVER re-enable public relays even when node says public=1.
        let secret = SecretKey::from_bytes(&[7; 32]);
        let peer_id = SecretKey::from_bytes(&[9; 32]).public();
        let mut link = Link {
            id: peer_id,
            provider: EndpointProvider::Session(secret.clone()),
            primary: Vec::new(),
            relays: net::Relays { own: vec![], public: false, theirs: vec![r1.clone()], token: Some("proof".into()), keep: false },
            addrs: vec![a_old],
            via: vec![r1.clone()],
            no_public: true,
            plan_source: DialPlanSource::Node,
        };
        link.merge_dial(plan.clone(), &ViewerTrace::default());
        assert!(!link.relays.public, "--no-public must never be re-enabled");
        assert!(link.via.iter().all(|u| net::public_index(u).is_none()));
        assert_eq!(link.addrs, vec![a_new, a_vpn, a_old], "fresh addrs come first");
        assert_eq!(link.relays.own, vec![own2.clone()]);
        assert_eq!(link.via, vec![r1.clone(), r2.clone()]);
        assert_eq!(link.relays.theirs, vec![r1.clone(), r2.clone()]);
        // Repeating the same plan is idempotent across addrs and relays.
        let snapshot_relays = link.relays.clone();
        let snapshot_addrs = link.addrs.clone();
        let snapshot_via = link.via.clone();
        link.merge_dial(plan.clone(), &ViewerTrace::default());
        assert_eq!(link.relays, snapshot_relays);
        assert_eq!(link.addrs, snapshot_addrs);
        assert_eq!(link.via, snapshot_via);

        // 2) relay_only=true excludes direct IPs & public relays and honors primary().
        let mut link_ro = Link {
            id: peer_id,
            provider: EndpointProvider::Session(secret),
            primary: Vec::new(),
            relays: net::Relays { own: vec![], public: true, theirs: vec![r1.clone()], token: Some("proof".into()), keep: false },
            addrs: vec![a_old],
            via: vec![r1.clone()],
            no_public: false,
            plan_source: DialPlanSource::Node,
        };
        link_ro.merge_dial(plan, &ViewerTrace::default());
        let t_primary = link_ro.dial_target_with_primary(true, &[r2.clone()]);
        assert_eq!(t_primary.ip_addrs().count(), 0, "relay_only excludes direct IPs");
        let relays_primary: Vec<RelayUrl> = t_primary.relay_urls().cloned().collect();
        assert_eq!(relays_primary, vec![r2.clone()], "primary relay must be honored");

        let t_any = link_ro.dial_target_with_primary(true, &[]);
        assert_eq!(t_any.ip_addrs().count(), 0);
        assert!(t_any.relay_urls().all(|u| net::public_index(u).is_none()));

        // 3) Empty refreshed addrs during host restart keeps existing addrs as fallback.
        let before_addrs = link_ro.addrs.clone();
        let empty_addrs = parse_dial_reply(&format!("ok\t\t{r1}\t\t0")).unwrap();
        link_ro.merge_dial(empty_addrs, &ViewerTrace::default());
        assert_eq!(link_ro.addrs, before_addrs);
        assert!(!link_ro.relays.public);
        assert!(link_ro.relays.own.is_empty(), "deleted own relay must not survive");
        assert_eq!(link_ro.via, vec![r1.clone()]);

        let public_only = parse_dial_reply(&format!("ok\t\t{pub_relay}\t\t1")).unwrap();
        link_ro.merge_dial(public_only, &ViewerTrace::default());
        assert_eq!(link_ro.via, [pub_relay]);
        assert_eq!(link_ro.endpoint_relays(false).map().unwrap().len(), net::public_relays().len());
        assert!(link_ro.endpoint_relays(true).map().is_none());

        let lan_only = parse_dial_reply("ok\t192.168.1.5:2222\t\t\t0").unwrap();
        link_ro.merge_dial(lan_only, &ViewerTrace::default());
        assert!(link_ro.via.is_empty() && link_ro.relays.theirs.is_empty());
        assert!(link_ro.endpoint_relays(false).map().is_none());
    }
}
