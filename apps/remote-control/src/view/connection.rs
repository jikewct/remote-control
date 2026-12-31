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

/// How this window reaches the host, on either 线路.
pub(super) struct Link {
    id: EndpointId,
    secret: Option<SecretKey>,
    primary: Vec<RelayUrl>,
    #[cfg(windows)]
    source: Option<crate::lobby::ViewerSource>,
    #[cfg(windows)]
    confirmed: bool,
    relays: net::Relays,
    addrs: Vec<SocketAddr>,
    via: Vec<RelayUrl>,
    /// Initial `--no-public` flag; node refreshes may never re-enable public relays.
    no_public: bool,
    /// True only when lobby-launched (`--proof-stdin`); manual CLI invocations never
    /// query or clobber their explicit `--addr`/`--no-public` from another local node.
    pub(super) from_lobby: bool,
}

impl Link {
    fn new(a: &ViewArgs, secret: Option<SecretKey>, proof: String, from_lobby: bool, primary: Option<Vec<RelayUrl>>) -> Result<Link> {
        let mut own = a.relay.clone();
        let mut theirs = a.via.clone();
        if a.no_public {
            own.retain(|u| net::public_index(u).is_none());
            theirs.retain(|u| net::public_index(u).is_none());
        }
        let mut via = theirs.clone();
        // An empty lobby plan is authoritative (e.g. temporary LAN peers).
        if via.is_empty() && !from_lobby {
            via = own.clone();
            if !a.no_public && via.is_empty() {
                via = net::public_relays();
            }
        }
        let relays = net::Relays { own, public: !a.no_public, theirs, token: Some(proof), keep: false };
        let primary = match primary {
            Some(p) => p,
            None => primary_snapshot(&a.key.clone().unwrap_or_else(net::default_key_path))?,
        };
        Ok(Link {
            primary,
            #[cfg(windows)]
            source: None,
            #[cfg(windows)]
            confirmed: false,
            id: a.id,
            secret,
            relays,
            addrs: a.addr.clone(),
            via,
            no_public: a.no_public,
            from_lobby,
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
            (true, true) if self.from_lobby || !self.relays.public => (Vec::new(), Vec::new()),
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
            (true, true) if self.from_lobby || !self.relays.public => net::Relays { public: false, theirs: Vec::new(), ..self.relays.clone() },
            // --relay-only without a self-hosted relay (tests): the relays it has.
            (true, true) => self.relays.clone(),
            (true, false) => net::Relays { public: false, theirs: own, ..self.relays.clone() },
        }
    }

    /// A new endpoint and the host's address. An endpoint with IP transports
    /// always finds the direct paths and one without never does, so another
    /// 线路 is another endpoint.
    async fn open(&mut self, relay_only: bool) -> Result<crate::lobby::OutboundEndpoint> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut policy = self.endpoint_relays(relay_only);
        #[cfg(windows)]
        if let Some(source) = &self.source {
            policy.token = None;
            policy.theirs.retain(|url| net::public_index(url).is_none());
            let endpoint = source.open(policy, self.primary.clone(), relay_only, self.confirmed).await?;
            self.relays.token = Some(endpoint.proof.clone());
            return Ok(endpoint);
        }
        let key = self.secret.as_ref().expect("standalone viewer owns its key").clone();
        let endpoint = net::viewer_endpoint(key, &policy, !relay_only, Some(self.primary.clone())).await?;
        Ok(crate::lobby::OutboundEndpoint { endpoint, proof: self.proof(), borrowed: false, reused: false })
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

/// Named-pipe I/O is blocking; never run it on the control/media reader.
async fn local_node_reply(req: String) -> Option<String> {
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(crate::session_log::worker(move || {
            #[cfg(feature = "embedded")]
            if let Some(reply) = crate::embedded::viewer_reply(&req) {
                return reply;
            }
            #[cfg(windows)]
            if let Some(source) = local().node.get() {
                return source.local_reply(&req);
            }
            crate::node::call_here_with_wait(&req, Duration::from_millis(250))
        })),
    )
    .await
    .ok()?
    .ok()?
    .ok()
}

/// Read fresh candidates without changing the current endpoint's relay or pin map.
async fn refresh_link_from_node(link: &mut Link) -> Result<bool> {
    if !link.from_lobby {
        return Ok(false);
    }
    #[cfg(windows)]
    let plan = if let Some(source) = &link.source { Some(source.plan(link.id).await?) } else { None };
    #[cfg(not(windows))]
    let plan: Option<DialPlan> = None;
    let plan = match plan {
        Some(plan) => plan,
        None => {
            let Some(raw) = local_node_reply(format!("dial\t{}", link.id)).await else { return Ok(false) };
            parse_dial_reply(&raw).ok_or_else(|| anyhow!("invalid refreshed dial plan"))?
        }
    };
    let before = link.relays.clone();
    #[cfg(windows)]
    {
        link.confirmed &= link.source.as_ref().is_some_and(|source| source.confirms(&plan));
    }
    link.merge_dial(plan);
    Ok(before != link.relays)
}

// merge_dial keeps fallbacks. Only a new port on the same WAN IP supersedes
// a failed candidate; a reordering of previously tried ports does not.
fn prune_replaced_wan(addrs: &mut Vec<SocketAddr>, tried: &[SocketAddr]) {
    let fresh: Vec<_> = addrs.iter().copied().filter(|a| a.port() != 0 && !tried.contains(a)).collect();
    addrs.retain(|a| net::is_lan(a.ip()) || !tried.contains(a) || !fresh.iter().any(|b| b.ip() == a.ip() && b.port() != a.port()));
}

#[cfg(windows)]
pub(super) enum InitialGpu {
    Ready(Option<super::decode::SelectedGpu>),
    H264(std::thread::JoinHandle<Result<super::decode::SelectedGpu>>),
}

#[cfg(windows)]
impl InitialGpu {
    pub(super) fn take(self) -> Option<super::decode::SelectedGpu> {
        match self {
            Self::Ready(selected) => selected,
            Self::H264(worker) => worker.join().ok().and_then(Result::ok),
        }
    }
}

#[cfg(windows)]
pub(super) struct EarlyWindow {
    pub window: window::ViewerWindowHandle,
    pub state: Arc<WindowState>,
    pub epoch: Instant,
    pub tx: mpsc::UnboundedSender<StampedMsg>,
    pub rx: mpsc::UnboundedReceiver<StampedMsg>,
    pub render: super::decode::EarlyRender,
}

#[cfg(windows)]
struct EarlyDialDone {
    link: Link,
    lease: crate::lobby::OutboundEndpoint,
    relay_only: bool,
    init_addrs: Vec<SocketAddr>,
    dial_start: Instant,
    first: net::DialResult,
    funnel: net::DialFunnel,
}

#[cfg(windows)]
struct EarlyDial {
    task: tokio::task::JoinHandle<Result<EarlyDialDone>>,
}

#[cfg(windows)]
impl Drop for EarlyDial {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(windows)]
pub(super) fn run_windows(a: &ViewArgs, launch: Option<LobbyLaunch>) -> Result<()> {
    let Some(launch) = launch else {
        return run_core(a, None);
    };
    let LobbyLaunch { source, plan, click_at, report, register, gpu_cache } = launch;
    let id = a.id.to_string();
    // Start endpoint bind + initial QUIC dial concurrently with Win32 window creation.
    let mut early_link = Link::new(a, None, String::new(), true, Some(source.primary_relays()))?;
    early_link.confirmed =
        source.confirms(&plan) && plan.own == early_link.relays.own && plan.via == early_link.via && plan.public == early_link.relays.public;
    early_link.source = Some(source.clone());
    let early_relay_only = a.relay_only || (!early_link.own().is_empty() && crate::quality::saved(&id).relay_only);
    let early_limit = if early_relay_only && !a.relay_only && !early_link.testing_relay() { RELAY_TRY } else { Duration::from_secs(15) };
    let early_dial = EarlyDial {
        task: source.runtime().spawn(crate::session_log::task(async move {
            let bind_start = Instant::now();
            let lease = early_link.open(early_relay_only).await?;
            let ep = lease.endpoint.clone();
            log!("viewer startup: endpoint creation {} ms", bind_start.elapsed().as_millis());
            let init_parts = early_link.dial_parts(early_relay_only);
            log!(
                "initial dial ({}): {} direct addr(s), {} relay(s)",
                if early_relay_only { "relay-only" } else { "auto" },
                init_parts.0.len(),
                init_parts.1.len()
            );
            let dial_start = Instant::now();
            let (first, funnel) = dial_link(&ep, &mut early_link, early_relay_only, early_limit).await;
            Ok(EarlyDialDone { link: early_link, lease, relay_only: early_relay_only, init_addrs: init_parts.0, dial_start, first, funnel })
        })),
    };
    let epoch = Instant::now();
    let (tx, rx) = mpsc::unbounded_channel();
    let quality = crate::quality::QualitySession::new(&id, a.fps, a.mbps);
    let state = WindowState::new(CtrlTx::with_scroll(tx.clone(), epoch, quality.invert_scroll_flag()), (0, 0), !a.view_only, a.hook_test);
    let title = a.name.clone().unwrap_or_else(|| a.id.fmt_short().to_string());
    let key = a.key.clone().unwrap_or_else(net::default_key_path);
    let window = window::create_instance(state.clone(), quality, crate::audio::config::AudioSession::new(&id), &title, (960, 540), false, || {
        window::init_hotkeys(&key);
        window::set_parent(a.parent.unwrap_or_default());
        if let Some(display) = &a.display {
            window::set_detached(display);
        }
        let local = local();
        let _ = local.node.set(source.clone());
        let _ = local.report.set(report);
    })?;
    struct OnExit(window::ViewerWindowHandle);
    impl Drop for OnExit {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _guard = OnExit(window.clone());
    if !register(window.clone()) {
        return Ok(());
    }
    window.with(|| {
        let render = super::decode::EarlyRender::start(window.clone(), a.hevc_caps, gpu_cache)?;
        run_core(a, Some((source, click_at, EarlyWindow { window: window.clone(), state, epoch, tx, rx, render }, early_dial)))
    })
}

pub(super) fn run_inner(a: &ViewArgs) -> Result<()> {
    #[cfg(windows)]
    {
        run_windows(a, None)
    }
    #[cfg(not(windows))]
    {
        run_core(a)
    }
}

// 负责从启动到首次 QUIC 建连，并发出桌面 Hello。后续等待主机响应、切换线路和断线重连
// 都由 run_connected 管理，直到窗口退出才返回这里释放拨号资源。
fn run_core(a: &ViewArgs, #[cfg(windows)] input: Option<(crate::lobby::ViewerSource, Instant, EarlyWindow, EarlyDial)>) -> Result<()> {
    // 大厅运行时须存活到租约释放。独立启动时由当前调用持有运行时。
    #[cfg(windows)]
    let runtime_source;
    let owned_runtime;
    #[cfg(windows)]
    let (runtime, issuer, started_at, early_window, early_dial) = match input {
        Some((source, clicked_at, window, dial)) => {
            // 大厅在用户点击时就启动了窗口和拨号。保留 source 的所有权，使下面借用的运行时一直有效。
            // 用点击时间作为启动计时起点，把进入 run_core 之前的窗口创建时间也算进去。
            runtime_source = source;
            (runtime_source.runtime(), Some(runtime_source.device()), clicked_at, Some(window), Some(dial))
        }
        None => {
            // Windows 独立启动没有提前创建的窗口或拨号任务，运行时建好后再开始计时。
            owned_runtime = build_viewer_runtime()?;
            (&owned_runtime, None, Instant::now(), None, None)
        }
    };
    // 其他平台也使用独立运行时。issuer 为 None，仍可能从标准输入收到大厅签发的凭据。
    #[cfg(not(windows))]
    let (runtime, issuer, started_at) = {
        owned_runtime = build_viewer_runtime()?;
        (&owned_runtime, None, Instant::now())
    };

    // 先确定身份再配置窗口，因为主窗口需要为以后分离出的窗口保存签发者信息。
    let credentials = prepare_session_credentials(a, started_at, issuer)?;
    configure_viewer_window(a, &credentials)?;
    // 先读取设备共享的画质和屏幕设置，再启动耗时的解码探测。这里只拿到探测任务，暂不等待。
    let display_settings = prepare_initial_display_settings(a, issuer.is_some());
    let decoder = start_decoder_probe(
        a,
        #[cfg(windows)]
        early_window,
    );
    // 接收大厅的首拨结果，或在当前窗口发起首拨。即使未连通，也要保留拨号状态供后续恢复。
    let (mut lease, attempt) = obtain_initial_dial(
        runtime,
        a,
        credentials,
        #[cfg(windows)]
        early_dial,
    )?;

    // 即使恢复拨号或发送 Hello 失败，也要释放首拨阶段最后使用的租约。
    // 会话内切换后的活动端点由 run_connected 收尾。
    let result = finish_dial_and_run_session(runtime, a, started_at, &mut lease, attempt, display_settings, decoder);
    // 上面先保存 Result，避免用 ? 提前退出。close_owned 只关闭自建端点，借用的大厅端点继续保留。
    runtime.block_on(lease.close_owned());
    result
}

// 独立窗口从同步入口用 block_on 驱动异步操作。两个工作线程负责调度任务，enable_all 启用 I/O 和定时器。
fn build_viewer_runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?)
}

// 窗口初始化只借用凭据，随后由首拨流程接管。进程内大厅的密钥和证明由提前启动的 Link 管理。
struct SessionCredentials {
    secret: Option<SecretKey>,
    proof: String,
    // issuer 只记录进程内大厅的设备身份。from_lobby 还包括可向本地节点刷新线路的其他启动方式。
    issuer: Option<EndpointId>,
    from_lobby: bool,
    // 记录凭据就绪时刻，用来单独统计创建端点前的准备耗时。
    ready_at: Instant,
}

// 登记当前会话，通知界面进入连接状态，并按启动来源确定凭据的获取方式。
fn prepare_session_credentials(args: &ViewArgs, started_at: Instant, issuer: Option<EndpointId>) -> Result<SessionCredentials> {
    // 日志优先显示设备名称，未指定名称时退回到短设备 ID。此时还没有建立 QUIC 连接。
    crate::term::set_session(args.id, &args.name.clone().unwrap_or_else(|| args.id.fmt_short().to_string()));
    emit_event(ViewEvent::Connecting);
    // 标准输入和嵌入式凭据也可使用大厅线路，只有进程内大厅已替窗口准备好密钥。
    let from_lobby = issuer.is_some() || args.proof_stdin;
    #[cfg(feature = "embedded")]
    let from_lobby = from_lobby || crate::embedded::viewer_key().is_some();
    let (secret, proof) = if issuer.is_some() {
        // 大厅的首拨任务会返回带证明的 Link，这里无需再读标准输入或生成另一套密钥。
        (None, String::new())
    } else {
        // 按参数读取分离窗口授权和标准输入凭据，或用本机设备密钥签发新的会话证明。
        let (key, proof) = session_key(args)?;
        (Some(key), proof)
    };
    let ready_at = Instant::now();
    log!("viewer startup: session credentials ready at {} ms", started_at.elapsed().as_millis());
    Ok(SessionCredentials { secret, proof, issuer, from_lobby, ready_at })
}

// 区分当前窗口要绑定的屏幕和主窗口要保存的分离参数，确保后续窗口沿用相同的连接策略。
fn configure_viewer_window(args: &ViewArgs, credentials: &SessionCredentials) -> Result<()> {
    let SessionCredentials { secret, proof, issuer, .. } = credentials;
    // 分离窗口接收主窗口传来的状态并绑定指定屏幕。主窗口保存 DetachSpec，
    // 供后续创建分离窗口时沿用设备、线路、权限和大厅签发者信息。
    if args.popout_pipe {
        crate::popout_link::start_reader()?;
    }
    // 没有传入父窗口时用 0 表示无父窗口。屏幕绑定要早于 hello_vdisplay 读取固定屏幕。
    window::set_parent(args.parent.unwrap_or(0));
    if let Some(display) = args.display.clone() {
        window::set_detached(&display);
    } else {
        // 只在首次设置时保存参数。这里记录的是启动配置，实际端点和连接由每次拨号单独管理。
        let _ = local().spec.set(Arc::new(DetachSpec {
            #[cfg(windows)]
            caps: Default::default(),
            device: args.id.to_string(),
            key: args.key.clone().unwrap_or_else(net::default_key_path),
            // 保留直连地址、对端和本端中转列表，以及禁用公共中转、强制中转等限制。
            addr: args.addr.clone(),
            via: args.via.clone(),
            relay: args.relay.clone(),
            no_public: args.no_public,
            relay_only: args.relay_only,
            read_only: args.view_only,
            // 进程内大厅直接提供签发者。通过标准输入启动时，需用会话公钥和证明识别签发者。
            lobby_issuer: if issuer.is_some() {
                *issuer
            } else if args.proof_stdin {
                // 此分支没有进程内签发者，prepare_session_credentials 已通过 session_key 取得密钥。
                if proof.is_empty() {
                    bail!("missing lobby session proof")
                }
                Some(crate::ident::identify(secret.as_ref().unwrap().public(), proof)?)
            } else {
                None
            },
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
fn prepare_initial_display_settings(args: &ViewArgs, in_process: bool) -> InitialDisplaySettings {
    // 每个窗口都跟随同一设备的画质选择。
    let id = args.id.to_string();
    // 进程内大厅已做过初始化。独立启动时，Windows 读取画质配置，只有主窗口启动音频配置。
    if !in_process {
        #[cfg(windows)]
        crate::quality::start(&id, args.fps, args.mbps, true);
        if args.display.is_none() {
            crate::audio::config::start(&id);
        }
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

// Windows 有两种解码准备方式。Early 持有已运行的窗口，Probing 持有独立启动的后台任务。
#[cfg(windows)]
enum DecoderProbe {
    Early(EarlyWindow),
    Probing { worker: std::thread::JoinHandle<Result<super::decode::SelectedGpu>>, h264_only: bool, precompile: std::thread::JoinHandle<()> },
}

// 其他平台由渲染后端返回 HEVC 能力位，无需向会话传递 Windows GPU 对象。
#[cfg(not(windows))]
type DecoderProbe = std::thread::JoinHandle<Result<u8>>;

// 让解码探测和着色器预编译与拨号并行。大厅窗口已有自己的渲染线程。
fn start_decoder_probe(_args: &ViewArgs, #[cfg(windows)] early_window: Option<EarlyWindow>) -> DecoderProbe {
    #[cfg(windows)]
    {
        // 复用大厅窗口的渲染线程，避免重复选择 GPU。连通后再向该线程读取能力。
        if let Some(window) = early_window {
            return DecoderProbe::Early(window);
        }
        let limit = _args.hevc_caps;
        // 在工作线程内初始化 Media Foundation，再按用户给定的能力上限选择 GPU。
        let worker = std::thread::spawn(crate::session_log::worker(move || {
            mf::init_thread()?;
            super::decode::select_gpu(limit, None, &[])
        }));
        DecoderProbe::Probing {
            worker,
            // 明确禁用 HEVC 时，握手可以跳过等待 GPU 的步骤。没有指定上限时仍要探测。
            h264_only: limit.is_some_and(|caps| normalize_hevc_caps(caps) == 0),
            // 着色器预编译与 GPU 选择并行，任务句柄随会话交给渲染端。
            precompile: std::thread::spawn(crate::session_log::worker(crate::torgb::precompile)),
        }
    }
    // 在独立线程查询本机渲染后端，避免能力探测推迟网络拨号。
    #[cfg(not(windows))]
    std::thread::spawn(crate::session_log::worker(|| {
        let _ = CAN_HEVC444;
        render::hevc_caps()
    }))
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

// 统一返回端点租约和拨号状态。外层 Result 处理窗口关闭、任务异常和端点创建失败，
// 网络未连通则保留在 DialAttempt.outcome 中，让调用方决定能否重试。
fn obtain_initial_dial(
    runtime: &tokio::runtime::Runtime,
    args: &ViewArgs,
    credentials: SessionCredentials,
    #[cfg(windows)] early_dial: Option<EarlyDial>,
) -> Result<(crate::lobby::OutboundEndpoint, DialAttempt)> {
    // 等待大厅首拨时仍响应窗口关闭。任务失败和拨号未连通分开处理。
    #[cfg(windows)]
    if let Some(mut dial) = early_dial {
        // while_open 先处理窗口关闭，再检查 Tokio 任务是否正常结束，最后解开任务内部的 Result。
        let done = runtime.block_on(while_open(None, &mut dial.task))?.map_err(|e| anyhow!("initial dial task failed: {e}"))??;
        // 沿用大厅发起拨号时的地址和时间，避免重复拨号或漏算窗口创建期间的网络耗时。
        return Ok((
            done.lease,
            DialAttempt {
                link: done.link,
                relay_only: done.relay_only,
                tried_addrs: done.init_addrs,
                started_at: done.dial_start,
                outcome: done.first,
                funnel: done.funnel,
            },
        ));
    }

    let SessionCredentials { secret, proof, from_lobby, ready_at, .. } = credentials;
    // 进程内大厅总是随窗口传入首拨任务，走到这里的是独立启动的窗口。
    let mut link = Link::new(args, secret, proof, from_lobby, None)?;
    // 命令行强制中转优先。只有本端有可用中转时，才采用该设备上次保存的只走中转偏好。
    let relay_only = args.relay_only || (!link.own().is_empty() && crate::quality::saved(&args.id.to_string()).relay_only);
    // 分别统计凭据就绪到开始绑定、开始绑定到端点可用的耗时。等待期间窗口关闭可取消操作。
    let bind_start = Instant::now();
    let lease = runtime.block_on(while_open(None, crate::session_log::task(link.open(relay_only))))??;
    log!("viewer startup: setup {} ms, endpoint creation {} ms", bind_start.duration_since(ready_at).as_millis(), bind_start.elapsed().as_millis());
    // 只有保存的中转偏好允许失败后退回自动线路，因此为它设置较短的首拨超时。
    let first_limit = if relay_only && !args.relay_only && !link.testing_relay() { RELAY_TRY } else { Duration::from_secs(15) };
    // 按本轮策略筛选直连地址和中转，日志中的数量反映实际交给拨号流程的候选集合。
    let (tried_addrs, relays) = link.dial_parts(relay_only);
    log!("initial dial ({}): {} direct addr(s), {} relay(s)", if relay_only { "relay-only" } else { "auto" }, tried_addrs.len(), relays.len());
    // 从真正开始拨号时计时，排除前面的配置读取和端点创建。
    let started_at = Instant::now();
    let (outcome, funnel) = runtime.block_on(while_open(None, dial_link(&lease.endpoint, &mut link, relay_only, first_limit)))?;
    Ok((lease, DialAttempt { link, relay_only, tried_addrs, started_at, outcome, funnel }))
}

// 首拨失败后最多恢复一次。显式指定中转或正在测试中转时，不回退到自动线路。
fn retry_failed_initial_dial(
    runtime: &tokio::runtime::Runtime,
    args: &ViewArgs,
    lease: &mut crate::lobby::OutboundEndpoint,
    attempt: &mut DialAttempt,
) -> Result<bool> {
    // 返回值表示是否实际重试过。连接是否成功仍由 attempt.outcome 判断，首拨成功时直接沿用连接。
    if matches!(attempt.outcome, net::DialResult::Connected(_)) {
        return Ok(false);
    }

    let link = &mut attempt.link;
    if attempt.relay_only {
        // 强制中转和指定中转测试都要求保持原线路约束，切换到自动线路会违背用户选择。
        if args.relay_only || link.testing_relay() {
            return Ok(false);
        }
        log!("no connection through the relay in {} s: 自动 instead", RELAY_TRY.as_secs());
        // 自动线路需要允许直连的端点。先释放原租约拥有的端点，再把新租约写回调用方。
        runtime.block_on(lease.close_owned());
        attempt.relay_only = false;
        *lease = runtime.block_on(while_open(None, link.open(false)))??;
        // 沿用首拨的计时起点，仅替换本次拨号的结果和统计。此分支结束后不再刷新地址重试。
        (attempt.outcome, attempt.funnel) = runtime.block_on(while_open(None, dial_link(&lease.endpoint, link, false, Duration::from_secs(15))))?;
    } else if link.from_lobby {
        // 自动线路可能碰到节点尚未上线或旧地址失效。把刷新、等待上线和重拨一起纳入窗口关闭监听。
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

// 返回握手能力、可复用的早期窗口、GPU 选择结果和预编译任务。只有握手依赖的部分需要在这里等待。
#[cfg(windows)]
fn resolve_decoder_probe(
    decoder: DecoderProbe,
    initial_dial: &mut InitialDial,
) -> (Result<u8>, Option<EarlyWindow>, InitialGpu, Option<std::thread::JoinHandle<()>>) {
    match decoder {
        DecoderProbe::Early(mut window) => {
            // 窗口渲染线程已经负责 GPU 和着色器。读取它报告的能力与等待时长，并将窗口原样交还会话。
            let (caps, waited) = window.render.caps();
            initial_dial.capability_wait = waited;
            (caps, Some(window), InitialGpu::Ready(None), None)
        }
        DecoderProbe::Probing { worker, h264_only, precompile } => {
            // 禁用 HEVC 时直接握手，把仍在进行的 GPU 选择交给渲染端。
            if h264_only {
                return (Ok(0), None, InitialGpu::H264(worker), Some(precompile));
            }
            // 连接建立时探测可能已经完成。只有仍在运行时才把 join 的耗时计为额外等待。
            let wait_at = Instant::now();
            let waiting = !worker.is_finished();
            let selection = worker.join().unwrap_or_else(|_| Err(anyhow!("HEVC probe panicked")));
            if waiting {
                initial_dial.capability_wait = wait_at.elapsed();
            }
            // 成功时把选中的 GPU 留给渲染端复用。失败时保留错误供握手降级并记录原因。
            match selection {
                Ok(selected) => (Ok(selected.caps), None, InitialGpu::Ready(Some(selected)), Some(precompile)),
                Err(e) => (Err(e), None, InitialGpu::Ready(None), Some(precompile)),
            }
        }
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
    started_at: Instant,
    lease: &mut crate::lobby::OutboundEndpoint,
    mut attempt: DialAttempt,
    settings: InitialDisplaySettings,
    decoder: DecoderProbe,
) -> Result<()> {
    // 先让恢复流程更新租约与拨号状态，再取出最终线路，确保连接、端点和统计来自同一次拨号。
    let retried = retry_failed_initial_dial(runtime, args, lease, &mut attempt)?;
    let DialAttempt { link, relay_only, started_at: dial_start, outcome, funnel, .. } = attempt;
    // 最终仍未连通时直接返回，不再等待解码线程或发送 Hello。
    let conn = connection_from_dial_result(outcome)?;
    // dial_ms 从首拨开始算，包含中途的恢复耗时。路径、RTT 和 funnel 取最终成功的那次拨号。
    let connected_at = Instant::now();
    let dial_ms = connected_at.duration_since(dial_start).as_millis() as u64;
    let (init_path, _, init_rtt_ms) = net::selected_path(&conn);
    // t_start 是窗口启动时间，dial_at 是首拨起点。warm_ep 表示最终使用的端点是否复用。
    // 解码等待时长先记为零，Windows 在读取探测结果时补上实际等待时间。
    #[cfg_attr(not(windows), allow(unused_mut))]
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

    // 连通后才等待解码能力，避免把探测时间计入拨号耗时。
    #[cfg(windows)]
    let (hevc_caps, early_window, initial_gpu, precompile) = resolve_decoder_probe(decoder, &mut initial_dial);
    // 其他平台若探测线程异常退出，按不支持 HEVC 处理；正常返回的探测错误交给下方统一记录。
    #[cfg(not(windows))]
    let hevc_caps = decoder.join().unwrap_or(Ok(0));
    let caps = initial_hello_capabilities(args, hevc_caps);
    // desktop_hello 从 watch 接收端读取当前能力。首次握手只需要快照，因此无需保留发送端。
    let (_, mut initial_caps) = watch::channel(caps);
    // 从最终线路取证明，因为重建端点可能更新证明。根据分离授权和能力位选择对应的 Hello 消息。
    let hello = desktop_hello(&mut initial_caps, link.proof(), settings.quality, settings.display, settings.restore);
    let primary = args.display.is_none();
    // 这里只等待控制流打开和请求写入。first_stream 连同可能的发送错误一起交给 run_connected，
    // 由它结合主机关闭原因判断是否需要在服务交接后重新握手。
    // 窗口关闭时 while_open 会关闭已建立的连接。这里的 ? 只传播外层取消错误，保留内部发送结果。
    let first_stream = runtime.block_on(while_open(Some(&conn), super::session::send_hello(&conn, hello, primary)))?;
    // 日志记录的是 QUIC 建连时刻的路径和往返延迟，此时尚未确认主机接受了桌面请求。
    log!(
        "viewer startup: QUIC connected in {dial_ms} ms via {} (rtt {}), funnel: [{}]",
        net::path_label(init_path),
        format_rtt_log(init_path, init_rtt_ms),
        format_dial_funnel(&initial_dial.funnel, retried)
    );
    // 把线路和租约副本交给会话，供后续切换和重连。Windows 同时移交窗口、GPU 和预编译任务。
    run_connected(
        runtime,
        args,
        Route { link, ep: lease.endpoint.clone(), lease: lease.clone(), relay_only },
        &conn,
        initial_dial,
        first_stream,
        caps,
        #[cfg(windows)]
        early_window,
        #[cfg(windows)]
        initial_gpu,
        #[cfg(windows)]
        precompile,
    )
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
        (self.link.from_lobby && !self.relay_only && self.link.relays.public).then(|| (self.ep.clone(), conn.clone()))
    }

    /// Eligible for seamless physical-LAN hot migration (lobby sessions that allow direct IP).
    pub(super) fn lan_upgrade_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (self.link.from_lobby && !self.relay_only).then(|| (self.ep.clone(), conn.clone()))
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
    /// reconnecting. No-op for manual CLI invocations (`!from_lobby`) and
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

/// Discover fresh physical LAN and EasyTier paths on an active lobby Viewer session.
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

    fn cli_link(flags: &[&str]) -> Link {
        use clap::Parser;
        let id = SecretKey::from_bytes(&[9; 32]).public().to_string();
        let cmd = ["remote-control", "view", &id, "--key", "test-no-public/device.key", "--addr", "192.168.1.5:1111"];
        let cli = crate::Cli::try_parse_from(cmd.into_iter().chain(flags.iter().copied())).unwrap();
        let Some(crate::Cmd::View(args)) = cli.cmd else { unreachable!() };
        Link::new(&args, Some(SecretKey::from_bytes(&[7; 32])), "proof".into(), args.proof_stdin, None).unwrap()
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
            secret: Some(secret.clone()),
            primary: Vec::new(),
            #[cfg(windows)]
            source: None,
            #[cfg(windows)]
            confirmed: false,
            relays: net::Relays { own: vec![], public: false, theirs: vec![r1.clone()], token: Some("proof".into()), keep: false },
            addrs: vec![a_old],
            via: vec![r1.clone()],
            no_public: true,
            from_lobby: true,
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
            secret: Some(secret),
            primary: Vec::new(),
            #[cfg(windows)]
            source: None,
            #[cfg(windows)]
            confirmed: false,
            relays: net::Relays { own: vec![], public: true, theirs: vec![r1.clone()], token: Some("proof".into()), keep: false },
            addrs: vec![a_old],
            via: vec![r1.clone()],
            no_public: false,
            from_lobby: true,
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
