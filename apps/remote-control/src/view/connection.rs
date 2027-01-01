use super::session::run_connected;
use super::*;

/// The session's own key and its device proof (see `ident`).
fn session_key(a: &ViewArgs) -> Result<(SecretKey, String)> {
    // Stdin::lines locks stdin immediately. A managed viewer reserves that lock
    // for parent EOF, so only acquire it when a grant or proof is actually read.
    let mut lines = std::iter::once_with(|| std::io::stdin().lines()).flatten();
    if a.private_display {
        let grant = lines.next().transpose()?.ok_or_else(|| anyhow!("missing private display grant"))?;
        if grant.parse::<EndpointId>().is_err() {
            bail!("invalid private display grant");
        }
        *local().child_grant.lock().unwrap() = Some(grant);
    }
    if a.proof_stdin {
        let mut next = || lines.next().transpose().ok().flatten().unwrap_or_default();
        let (hex, proof) = (next(), next());
        let bytes: Vec<u8> = (0..hex.trim().len() / 2).filter_map(|i| u8::from_str_radix(hex.trim().get(i * 2..i * 2 + 2)?, 16).ok()).collect();
        let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow!("--proof-stdin: bad session key"))?;
        return Ok((SecretKey::from_bytes(&arr), proof.trim().to_string()));
    }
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
        let mut fields = body.splitn(5, '\t');
        let addrs = fields
            .next()
            .ok_or_else(|| anyhow!("missing addresses"))?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?;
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
    let settings = crate::store::Settings::load_read_only(&crate::store::settings_path(key))?;
    Ok(if settings.primary { settings.relays.into_iter().next().unwrap_or_default() } else { Vec::new() })
}

pub(super) fn parse_dial_reply(reply: &str) -> Option<DialPlan> {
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

    fn new(a: &ViewArgs, provider: EndpointProvider, proof: String, plan_source: DialPlanSource) -> Result<Link> {
        let mut own = a.relay.clone();
        let mut theirs = a.via.clone();
        if a.no_public {
            own.retain(|u| net::public_index(u).is_none());
            theirs.retain(|u| net::public_index(u).is_none());
        }
        let mut via = theirs.clone();
        // 节点返回空中转列表可能表示仅允许局域网连接。只有静态线路才补全默认中转。
        if via.is_empty() && plan_source == DialPlanSource::Static {
            via = own.clone();
            if !a.no_public && via.is_empty() {
                via = net::public_relays();
            }
        }
        let relays = net::Relays { own, public: !a.no_public, theirs, token: Some(proof), keep: false };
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
    fn merge_dial(&mut self, plan: DialPlan) {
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
            let mut merged = Vec::with_capacity(ordinary.len() + self.addrs.len());
            for a in ordinary {
                if !merged.contains(&a) {
                    merged.push(a);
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
            }
        }

        let mut new_own: Vec<RelayUrl> = Vec::new();
        for u in plan.own {
            if net::public_index(&u).is_none() && !new_own.contains(&u) {
                new_own.push(u);
            }
        }
        self.relays.own = new_own;

        let mut new_via: Vec<RelayUrl> = Vec::new();
        for u in plan.via {
            if (!allow_public && net::public_index(&u).is_some()) || new_via.contains(&u) {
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
        let policy = self.endpoint_relays(relay_only);
        match &self.provider {
            EndpointProvider::Session(secret) => {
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

async fn dial_link(ep: &Endpoint, link: &mut Link, relay_only: bool, limit: Duration) -> (net::DialResult, net::DialFunnel) {
    let (addrs, relays) = link.dial_parts(relay_only);
    let outcome = net::connect_with_fallback(ep, link.id, &addrs, &relays, &[], crate::proto::ALPN, limit, || None).await;
    if outcome.poisoned_addrs {
        // This viewer has its own UDP socket. The node's id-only clear would
        // discard addresses learned by a newer Meet while our dial was in flight.
        log!("stale direct address caused handshake abort; cleared this viewer's cached addresses");
        link.addrs.clear();
    }
    (outcome.result, outcome.funnel)
}

// 初次查询、重连刷新、直连上报和分屏授权统一使用当前窗口的节点。
// 嵌入式回调和进程内节点都不可用时，再通过本机 IPC 请求。
pub(super) fn request_local_node(request: &str, wait: Duration) -> Result<String> {
    #[cfg(feature = "embedded")]
    if let Some(reply) = crate::embedded::viewer_reply(request) {
        return reply;
    }
    #[cfg(windows)]
    if let Some(source) = local().node.get() {
        return source.local_reply(request);
    }
    crate::node::call_here_with_wait(request, wait)
}

// 管道请求会阻塞。运行中的会话在阻塞线程池中查询，避免占用控制流和媒体读取线程。
async fn local_node_reply(req: String) -> Option<String> {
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
async fn refresh_link_from_node(link: &mut Link) -> Result<bool> {
    if !link.uses_node() {
        return Ok(false);
    }
    let plan = match &mut link.provider {
        #[cfg(windows)]
        EndpointProvider::Shared { source, confirmed } => {
            let plan = source.plan(link.id).await?;
            // 计划更新只能撤销已有的复用资格，不能把未经确认的会话升级为已确认。
            *confirmed &= source.confirms(&plan);
            plan
        }
        EndpointProvider::Session(_) => {
            let Some(raw) = local_node_reply(format!("dial\t{}", link.id)).await else { return Ok(false) };
            parse_dial_reply(&raw).ok_or_else(|| anyhow!("invalid refreshed dial plan"))?
        }
    };
    let before = link.relays.clone();
    link.merge_dial(plan);
    Ok(before != link.relays)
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
    let provider = EndpointProvider::Shared { source: source.clone(), confirmed: source.confirms(plan) };
    let mut link = Link::new(args, provider, String::new(), DialPlanSource::Node)?;
    if let EndpointProvider::Shared { confirmed, .. } = &mut link.provider {
        *confirmed &= plan.own == link.relays.own && plan.via == link.via && plan.public == link.relays.public;
        trace.record(|| tracing::info!(target: "runtime", plan_confirmed = *confirmed, "Using lobby runtime and connection plan"));
    }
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
fn discover_node_link(args: &mut ViewArgs, request: impl FnOnce(&str) -> Result<String>) -> Result<Option<(Link, EndpointId)>> {
    if !needs_node_discovery(args) {
        return Ok(None);
    }
    let secret = SecretKey::generate();
    let reply = match request(&format!("dial-proof\t{}\t{}", args.id, secret.public())) {
        Ok(reply) => reply,
        #[cfg(windows)]
        Err(error) if error.is::<crate::pipe::Connected>() => return Err(error),
        Err(_) => return Ok(None),
    };
    // 不能把拒绝、损坏的计划或签给别的会话的证明当成节点离线。
    let body = reply.strip_prefix("ok\t").ok_or_else(|| anyhow!("local node did not issue a dial plan"))?;
    let (proof, plan, issuer) = crate::lobby::dial_proof_reply(body, secret.public())?;
    args.apply_dial_plan(DialPlan::from_node(plan)?);
    let link = Link::new(args, EndpointProvider::Session(secret), proof.to_owned(), DialPlanSource::Node)?;
    Ok(Some((link, issuer)))
}

fn prepare_process_link(args: &mut ViewArgs, trace: &ViewerTrace) -> Result<(Link, Option<EndpointId>)> {
    let supplied_plan = args.proof_stdin;
    #[cfg(feature = "embedded")]
    let supplied_plan = supplied_plan || crate::embedded::viewer_key().is_some();
    if !supplied_plan && needs_node_discovery(args) {
        trace.record(|| tracing::debug!(target: "node", "Requesting routes and session proof over local IPC"));
        let request = |request: &str| request_local_node(request, Duration::from_millis(250));
        if let Some((link, issuer)) = discover_node_link(args, request)? {
            trace.record(|| tracing::info!(target: "node", "Local node issued session proof"));
            return Ok((link, Some(issuer)));
        }
        trace.record(|| tracing::warn!(target: "node", "Local node unavailable, using local key and static routes"));
    }
    // 分离窗口还可能从标准输入取得私有授权，必须先读授权再读会话凭据。
    let (secret, proof) = session_key(args)?;
    let issuer = if args.proof_stdin && args.display.is_none() {
        anyhow::ensure!(!proof.is_empty(), "missing lobby session proof");
        Some(crate::ident::identify(secret.public(), &proof)?)
    } else {
        None
    };
    let plan_source = if supplied_plan { DialPlanSource::Node } else { DialPlanSource::Static };
    Ok((Link::new(args, EndpointProvider::Session(secret), proof, plan_source)?, issuer))
}

pub(super) fn run_process_viewer(mut args: ViewArgs, trace: ViewerTrace) -> Result<()> {
    let started_at = Instant::now();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
        .inspect_err(|e| trace.record(|| tracing::error!(target: "runtime", kind = ?e.kind(), "Failed to create runtime")))?;
    trace.record(|| tracing::info!(target: "runtime", workers = 2, elapsed_ms = started_at.elapsed().as_millis(), "Standalone runtime initialized"));
    let preparing = Instant::now();
    let (link, issuer) = prepare_process_link(&mut args, &trace).inspect_err(|e| trace.failure("credentials_or_plan", e))?;
    trace.record(|| tracing::info!(target: "node", plan = ?link.plan_source, elapsed_ms = preparing.elapsed().as_millis(), "Session credentials and routes ready"));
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
    let dial = start_initial_dial(runtime, args, environment.link, trace.clone());
    let title = args.name.clone().unwrap_or_else(|| args.id.fmt_short().to_string());
    #[cfg(windows)]
    let quality = crate::quality::QualitySession::new(&args.id.to_string(), args.fps, args.mbps);
    #[cfg(not(windows))]
    let quality = crate::quality::current();
    let epoch = Instant::now();
    let (sender, receiver) = mpsc::unbounded_channel();
    let control = CtrlTx::with_scroll(sender, epoch, quality.invert_scroll_flag());
    #[cfg(windows)]
    let window_control = control.clone();
    let input = ViewerInput { control, receiver, epoch };

    // 以下操作都要在对应窗口的上下文中执行，确保配置、日志和派生任务归属同一会话。
    let run = |presentation: ViewerPresentation| {
        crate::term::set_session(args.id, &title);
        emit_event(ViewEvent::Connecting);
        configure_viewer_window(args, environment.issuer).inspect_err(|e| trace.failure("window_config", e))?;
        let settings = prepare_initial_display_settings(args);
        let display = PreparedDisplay {
            presentation,
            #[cfg(not(windows))]
            decoder: std::thread::spawn(crate::session_log::worker(|| {
                let _ = CAN_HEVC444;
                render::hevc_caps()
            })),
        };
        trace.record(|| tracing::info!(target: "window", window_thread = cfg!(windows), "Input queue ready, decoder probe started"));
        run_core(args, dial, ViewerResources { trace: trace.clone(), started_at, settings, input, display })
    };
    #[cfg(windows)]
    {
        run_with_viewer_window(args, environment.launch, &title, quality, window_control, &trace, run)
    }
    #[cfg(not(windows))]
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
    let state = WindowState::new(control, (0, 0), !args.view_only, args.hook_test);
    let key = args.key.clone().unwrap_or_else(net::default_key_path);
    // 大厅窗口彼此隔离。独立进程沿用父进程退出监听器所操作的默认窗口。
    let instance = if launch.is_some() { window::new_instance() } else { window::current_instance() };
    let audio = crate::audio::config::AudioSession::new(&args.id.to_string());
    let viewer = window::create_instance(instance, state.clone(), quality, audio, title, (960, 540), false, || {
        window::init_hotkeys(&key);
        bind_window_display(args);
        if let Some(launch) = &launch {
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
        if !(launch.register)(viewer.clone()) {
            trace.record(|| tracing::info!(target: "window", "Lobby cancelled window registration, stopping connection"));
            return Ok(());
        }
        launch.gpu_cache
    } else {
        None
    };
    viewer.with(|| {
        let renderer = super::decode::PreparedRenderer::start(viewer.clone(), args.hevc_caps, gpu_cache)
            .inspect_err(|e| trace.failure("renderer_start", e))?;
        run(ViewerPresentation { viewer: viewer.clone(), state, renderer })
    })
}

// 连接核心只消费已启动的首拨和窗口资源。所有入口共用重试、Hello、会话运行及释放顺序。
fn run_core(args: &ViewArgs, dial: InitialDialTask<'_>, resources: ViewerResources) -> Result<()> {
    let runtime = dial.runtime;
    let trace = resources.trace.clone();
    let (mut lease, attempt) = dial.wait().inspect_err(|e| trace.failure("initial_dial_task", e))?;
    // 先保存结果，保证恢复拨号、握手或会话失败时也能释放自建端点。借用的端点留给其他窗口。
    let result = finish_dial_and_run_session(runtime, args, &mut lease, attempt, resources);
    let cleanup = Instant::now();
    runtime.block_on(lease.close_owned());
    trace.record(|| tracing::info!(target: "shutdown", borrowed = lease.borrowed, elapsed_ms = cleanup.elapsed().as_millis(), "Endpoint lease cleanup complete"));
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
    // 拨号前先准备首次 Hello 的画质和显示配置。只有主窗口负责恢复设备的虚拟屏幕列表。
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
        self.cancel.take();
        result.map_err(|e| anyhow!("initial dial task failed: {e}"))?
    }
}

impl Drop for InitialDialTask<'_> {
    fn drop(&mut self) {
        let Some(cancel) = self.cancel.take() else { return };
        let _ = cancel.send(());
        // 如果拨号恰好先完成，任务已交出租约，由当前线程补做清理。
        if let Ok(Ok((lease, _))) = self.runtime.block_on(&mut self.task) {
            self.runtime.block_on(lease.close_owned());
        }
    }
}

fn start_initial_dial<'a>(runtime: &'a tokio::runtime::Runtime, args: &ViewArgs, mut link: Link, trace: ViewerTrace) -> InitialDialTask<'a> {
    // 显式强制中转优先。只有来自保存偏好的中转模式允许在短超时后退回自动线路。
    let relay_only = args.relay_only || (!link.own().is_empty() && crate::quality::saved(&args.id.to_string()).relay_only);
    let limit = if relay_only && !args.relay_only && !link.testing_relay() { RELAY_TRY } else { Duration::from_secs(15) };
    let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
    let task = runtime.spawn(crate::session_log::task(async move {
        // 绑定和拨号都可取消。获得租约之后，取消路径也必须区分自建端点和借用端点。
        let bind_start = Instant::now();
        trace.record(|| tracing::debug!(target: "dial", relay_only, "Preparing dial endpoint"));
        let lease = tokio::select! {
            _ = &mut cancelled => bail!("viewer closed"),
            lease = link.open(relay_only) => lease?,
        };
        trace.record(|| tracing::info!(target: "dial", reused = lease.reused, borrowed = lease.borrowed,
            elapsed_ms = bind_start.elapsed().as_millis(), "Endpoint ready"));
        log!("viewer startup: endpoint creation {} ms", bind_start.elapsed().as_millis());
        // 先保存地址快照，拨号内部可能移除失败的候选，恢复时仍需比较新旧端口。
        let (tried_addrs, relays) = link.dial_parts(relay_only);
        trace.record(|| tracing::info!(target: "dial", relay_only, direct_count = tried_addrs.len(), relay_count = relays.len(),
            timeout_ms = limit.as_millis(), "Starting initial dial"));
        log!("initial dial ({}): {} direct addr(s), {} relay(s)", if relay_only { "relay-only" } else { "auto" }, tried_addrs.len(), relays.len());
        let started_at = Instant::now();
        let (outcome, funnel) = tokio::select! {
            _ = cancelled => {
                lease.close_owned().await;
                bail!("viewer closed")
            }
            result = dial_link(&lease.endpoint, &mut link, relay_only, limit) => result,
        };
        // 超时和网络错误仍是有效的首拨结果，交给统一恢复逻辑判断能否重试。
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
            return Ok(false);
        }
        trace.record(|| tracing::info!(target: "dial", "Retrying with automatic route selection"));
        log!("no connection through the relay in {} s: 自动 instead", RELAY_TRY.as_secs());
        // 自动线路需要允许直连的端点。先释放原租约拥有的端点，再把新租约写回调用方。
        runtime.block_on(lease.close_owned());
        attempt.relay_only = false;
        *lease = runtime.block_on(while_open(None, link.open(false)))??;
        // 沿用首拨的计时起点，仅替换本次拨号的结果和统计。此分支结束后不再刷新地址重试。
        (attempt.outcome, attempt.funnel) = runtime.block_on(while_open(None, dial_link(&lease.endpoint, link, false, Duration::from_secs(15))))?;
    } else if link.uses_node() {
        // 自动线路可能碰到节点尚未上线或旧地址失效。把刷新、等待上线和重拨一起纳入窗口关闭监听。
        trace.record(|| tracing::info!(target: "dial", "Refreshing candidate addresses before retry"));
        log!("initial dial did not connect; refreshing candidates from local node and retrying once");
        (attempt.outcome, attempt.funnel) =
            runtime.block_on(while_open(None, refresh_candidates_and_redial(lease, link, &attempt.tried_addrs)))??;
    } else {
        // 手动提供的自动线路没有大厅候选地址来源，保留原始失败原因。
        return Ok(false);
    }
    Ok(true)
}

// 冷启动恢复只进行一轮。tried_addrs 是首拨快照，link.addrs 则会随节点返回的拨号计划更新。
async fn refresh_candidates_and_redial(
    lease: &mut crate::lobby::OutboundEndpoint,
    link: &mut Link,
    tried_addrs: &[SocketAddr],
) -> Result<(net::DialResult, net::DialFunnel)> {
    // 清除端点记住的旧 IP 路径，只有中转配置变化才重建端点。
    lease.endpoint.clear_ip_addrs(link.id).await;
    // 刷新函数先合并候选地址，返回值只表示中转配置是否改变。仅地址变化时可以沿用端点。
    if refresh_link_from_node(link).await? {
        lease.close_owned().await;
        *lease = link.open(false).await?;
    }
    let (_, relays) = link.dial_parts(false);
    // 地址未变且有中转时跳过刚失败的公网地址，否则只移除已被替换的端口。
    if link.addrs == tried_addrs && !relays.is_empty() {
        link.addrs.retain(|addr| net::is_lan(addr.ip()));
    } else {
        // 同一公网 IP 出现新端口时才淘汰已试过的旧端口，端口顺序变化不会触发淘汰。
        prune_replaced_wan(&mut link.addrs, tried_addrs);
    }
    // 有新的物理局域网地址就立即尝试直连。否则若有中转，先短暂等待端点上线，
    // 即使等待超时也继续拨号。
    // 新候选必须有有效端口、未出现在首拨快照中，并且位于本机物理网卡直连的网段。
    let has_fresh_physical_lan =
        link.addrs.iter().any(|addr| addr.port() != 0 && !tried_addrs.contains(addr) && rc_net::select::is_physical_on_link(*addr));
    if !relays.is_empty() && !has_fresh_physical_lan {
        let _ = tokio::time::timeout(Duration::from_millis(1200), lease.endpoint.online()).await;
    }
    // 自动线路重拨另有 10 秒预算，上面的上线等待不占用这段时间。
    Ok(dial_link(&lease.endpoint, link, false, Duration::from_secs(10)).await)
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
    let DialAttempt { link, relay_only, started_at: dial_start, outcome, funnel, .. } = attempt;
    // 最终仍未连通时直接返回，不再等待解码线程或发送 Hello。
    let conn = connection_from_dial_result(outcome).inspect_err(|e| trace.failure("quic_connect", e))?;
    // dial_ms 从首拨开始算，包含中途的恢复耗时。路径、RTT 和 funnel 取最终成功的那次拨号。
    let connected_at = Instant::now();
    let dial_ms = connected_at.duration_since(dial_start).as_millis() as u64;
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
    let route = Route { link, ep: lease.endpoint.clone(), lease: lease.clone(), relay_only };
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

    pub(super) async fn dial(&mut self, limit: Duration) -> net::DialResult {
        let (res, _) = dial_link(&self.ep, &mut self.link, self.relay_only, limit).await;
        res
    }

    /// Queries the local node for fresh candidate addresses and relays before
    /// reconnecting. No-op for static routes and
    /// bounded so a stalled/absent pipe never blocks reconnect.
    pub(super) async fn refresh_from_node(&mut self) -> Result<()> {
        let changed = refresh_link_from_node(&mut self.link).await?;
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
pub(super) async fn watch_public_pause(ep: Endpoint, conn: Connection, mut paused: tokio::sync::watch::Receiver<(bool, u64)>) {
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
pub(super) async fn watch_lan_upgrade(ep: Endpoint, conn: Connection) {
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
            let open_ips = paths.iter().filter_map(|p| match p.remote_addr() {
                iroh::TransportAddr::Ip(a) => Some((*a, p.is_selected() && rc_net::select::is_physical_on_link(*a))),
                _ => None,
            });
            let probes = due_direct_probes(candidates, open_ips, &last_probes, net_gen, Instant::now());
            for (candidate, last) in probes.into_iter().zip(&mut last_probes) {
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
        let (link, issuer) = discover_node_link(&mut args, |request| {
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
            assert!(discover_node_link(&mut args, |_| panic!("unexpected IPC for {flags:?}")).unwrap().is_none());
        }
    }

    #[test]
    fn cli_distinguishes_unavailable_node_from_invalid_reply() {
        let mut args = viewer_args(&[]);
        assert!(discover_node_link(&mut args, |_| Err(anyhow!("offline"))).unwrap().is_none());
        let other_session = SecretKey::generate();
        let proof = crate::ident::issue(&SecretKey::generate(), other_session.public());
        for reply in ["err\tdenied".to_owned(), "ok\t\t\t\t\t0".to_owned(), format!("ok\t{proof}\t\t\t\t0")] {
            assert!(discover_node_link(&mut args, |_| Ok(reply)).is_err());
        }
        assert!(discover_node_link(&mut args, |request| {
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
        Link::new(&args, EndpointProvider::Session(SecretKey::from_bytes(&[7; 32])), "proof".into(), source).unwrap()
    }

    #[test]
    fn cold_retry_prunes_only_replaced_wan_ports_after_merge() {
        let mut link = cli_link(&["--proof-stdin", "--addr", "8.8.8.8:1111", "--addr", "9.9.9.9:1111"]);
        let tried = link.addrs.clone();
        let [lan, old, other] = tried[..] else { unreachable!() };
        let new = SocketAddr::new(old.ip(), 2222);
        let second = SocketAddr::new(old.ip(), 3333);
        let new_lan = SocketAddr::new(lan.ip(), 2222);
        link.merge_dial(parse_dial_reply(&format!("ok\t{new},{second},{new_lan}\t\t\t0")).unwrap());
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
        link.merge_dial(plan);
        let mut want = ordinary.clone();
        want.push(new);
        assert_eq!(link.addrs, want);
        link.merge_dial(parse_dial_reply("ok\t\t\t\t0").unwrap());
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
        link.merge_dial(plan.clone());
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
        link.merge_dial(plan.clone());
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
        link_ro.merge_dial(plan);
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
        link_ro.merge_dial(empty_addrs);
        assert_eq!(link_ro.addrs, before_addrs);
        assert!(!link_ro.relays.public);
        assert!(link_ro.relays.own.is_empty(), "deleted own relay must not survive");
        assert_eq!(link_ro.via, vec![r1.clone()]);

        let public_only = parse_dial_reply(&format!("ok\t\t{pub_relay}\t\t1")).unwrap();
        link_ro.merge_dial(public_only);
        assert_eq!(link_ro.via, [pub_relay]);
        assert_eq!(link_ro.endpoint_relays(false).map().unwrap().len(), net::public_relays().len());
        assert!(link_ro.endpoint_relays(true).map().is_none());

        let lan_only = parse_dial_reply("ok\t192.168.1.5:2222\t\t\t0").unwrap();
        link_ro.merge_dial(lan_only);
        assert!(link_ro.via.is_empty() && link_ro.relays.theirs.is_empty());
        assert!(link_ro.endpoint_relays(false).map().is_none());
    }
}
