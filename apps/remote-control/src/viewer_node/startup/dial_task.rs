use super::*;

// 首拨结果和耗时来自同一次网络连接。
pub(super) struct DialAttempt {
    // 本次首拨是否已经执行过补拨。
    pub(super) retried: bool,
    // 首轮开始时间，计算耗时时包含刷新计划和补拨。
    pub(super) started_at: Instant,
    // outcome 表示是否连通，funnel 记录同一次拨号的各阶段统计，两者在重试后一起替换。
    pub(super) outcome: net::DialResult,
    pub(super) funnel: net::DialFunnel,
}

// 成功取到任务结果仍需检查 DialAttempt 内部的网络结果。
type InitialDialResult = Result<(Route, DialAttempt)>;

// 同步窗口线程持有首拨任务。成功后由会话接管端点，
// 窗口提前退出则由 Drop 通知任务停止，并回收可能已完成的结果。
pub(super) struct InitialDialTask {
    // 同步线程通过此句柄等待任务退出。
    runtime: tokio::runtime::Handle,
    // 后台任务成功时把线路所有权一起交回。
    task: tokio::task::JoinHandle<InitialDialResult>,
    // 正常等待结束后取走发送端，避免析构时重复等待。
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl InitialDialTask {
    // 在指定运行时启动绑定与拨号，任务取得 link 所有权；同步返回带取消能力的等待句柄。
    pub(super) fn start(runtime: &tokio::runtime::Runtime, context: &StartupContext<'_>, link: Link) -> Self {
        let args = context.options;
        let trace = context.trace.clone();
        // 仅在存在自建中转候选时采用设备记忆的仅中转选项。
        let relay_only = !link.own().is_empty() && crate::quality::load(&args.key.with_file_name("quality.txt"), &args.endpoint_id.to_string()).is_some_and(|choice| choice.relay_only);

        // 一个取消信号同时覆盖端点绑定和实际拨号，发送端由 InitialDialTask 持有。
        let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(crate::session_log::task(async move {
            trace.record(|| tracing::debug!(target: "task", "Initial dial task started"));
            let bind_start = Instant::now();
            trace.record(|| tracing::debug!(target: "dial", relay_only, "Preparing dial endpoint"));
            // 第一次选择借用接收端，以便绑定成功之后仍能在第二次选择中监听同一信号。
            let endpoint = tokio::select! {
                _ = &mut cancelled => bail!(ViewerClosed),
                endpoint = link.open(relay_only) => endpoint?,
            };
            trace.record(|| tracing::info!(target: "dial", elapsed_ms = bind_start.elapsed().as_millis(), "Endpoint ready"));
            let mut route = Route { link, ep: endpoint, relay_only };
            // 取消覆盖首次拨号、刷新 Host 以及换端点后的重拨，始终回收最后一个端点。
            let result = tokio::select! {
                biased;
                _ = cancelled => Err(anyhow!(ViewerClosed)),
                result = dial_initial_route(&mut route, &trace) => result,
            };
            match result {
                Ok(attempt) => Ok((route, attempt)),
                Err(error) => {
                    close_endpoint(&route.ep).await;
                    Err(error)
                }
            }
        }));
        Self { runtime: runtime.handle().clone(), task, cancel: Some(cancel) }
    }

    // 在 stop 允许的范围内等待任务，区分任务本身异常和拨号业务失败。
    pub(super) fn wait(&mut self, stop: &watch::Receiver<bool>) -> InitialDialResult {
        // while_open 返回取消错误时保留 cancel。任务已返回时必须先解除清理，避免重复等待。
        let result = self.runtime.block_on(while_open(stop, None, &mut self.task))?;
        // 任务已经被等待过，取走取消发送端让析构函数跳过二次等待，包括任务返回错误的情况。
        self.cancel.take();
        result.map_err(|e| anyhow!("initial dial task failed: {e}"))?
    }
}

impl Drop for InitialDialTask {
    // 仅在调用方未完成正常等待时发取消信号，并处理取消与成功同时发生的情况。
    fn drop(&mut self) {
        let Some(cancel) = self.cancel.take() else { return };
        // 析构时先通知取消，再等待任务交还资源。不能仅丢弃 JoinHandle，否则任务仍可能继续运行。
        let _ = cancel.send(());
        // 如果拨号恰好先完成，任务已交出端点，由当前线程补做清理。
        if let Ok(Ok((route, _))) = self.runtime.block_on(&mut self.task) {
            self.runtime.block_on(close_endpoint(&route.ep));
        }
    }
}

// 首拨只补一次。指定中转测试不允许绕过指定线路，普通中转失败则恢复自动选路。
// 允许时刷新计划并补拨一次，返回最后一轮结果及跨轮起始时间；刷新失败直接上抛。
async fn dial_initial_route(route: &mut Route, trace: &ViewerTrace) -> Result<DialAttempt> {
    let started_at = Instant::now();
    let fallback = route.relay_only && !route.link.testing_relay();
    let limit = if fallback { RELAY_TRY } else { Duration::from_secs(15) };
    trace.record(|| tracing::info!(target: "dial", relay_only = route.relay_only, timeout_ms = limit.as_millis(), "Starting initial dial"));
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, route.relay_only, limit, trace, "initial", 1).await;
    // 首轮成功无需刷新；指定中转测试也不能用自动线路的成功掩盖测试失败。
    if matches!(outcome, net::DialResult::Connected(_)) || (route.relay_only && !fallback) {
        return Ok(DialAttempt { started_at, outcome, funnel, retried: false });
    }
    trace.record(|| tracing::warn!(target: "dial", fallback, "Initial dial failed, refreshing Host plan"));
    // 新计划仍从启动参数合并显式地址和公共中转限制，禁止沿用已失效的 Host 候选。
    route.refresh_candidates(false, trace, "initial_retry").await?;
    let (outcome, funnel) = dial_link(&route.ep, &mut route.link, false, Duration::from_secs(10), trace, "retry", 2).await;
    Ok(DialAttempt { started_at, outcome, funnel, retried: true })
}
