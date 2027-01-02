use super::*;

/// 普通仅中转模式失败后回退到自动选路的等待上限。
/// 指定首选中转时是在验证该线路，不使用自动回退。
pub(in crate::viewer_node) const RELAY_TRY: Duration = Duration::from_secs(10);

/// 当前线路及其端点。切线时复用会话身份，先关闭旧端点再打开新端点。
pub(in crate::viewer_node) struct Route {
    // 包含不随线路更换的身份和可刷新的地址集合。
    pub(in crate::viewer_node) link: Link,
    // 当前模式绑定的本地端点，切线时由本对象替换。
    pub(in crate::viewer_node) ep: Endpoint,
    // 实际端点采用的线路模式，切换成功后才更新。
    pub(in crate::viewer_node) relay_only: bool,
}

impl Route {
    /// 只走中转时不探测直连。
    // 只有允许直连且启用公共中转时才返回暂停探测所需的端点和连接副本。
    pub(in crate::viewer_node) fn public_pause_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only && self.link.relays.public).then(|| (self.ep.clone(), conn.clone()))
    }

    /// 自动模式返回用于热迁移的句柄；强制中转时不启动局域网升级。
    pub(in crate::viewer_node) fn lan_upgrade_route(&self, conn: &Connection) -> Option<(Endpoint, Connection)> {
        (!self.relay_only).then(|| (self.ep.clone(), conn.clone()))
    }

    /// 切换到指定模式前先关闭旧端点，避免同一会话密钥重复上线；失败后由调用方决定如何回退。
    pub(in crate::viewer_node) async fn switch(&mut self, relay_only: bool) -> Result<()> {
        close_endpoint(&self.ep).await;
        self.ep = self.link.open(relay_only).await?;
        self.relay_only = relay_only;
        Ok(())
    }

    // 复用当前线路执行有时限的拨号，只交还连接结果，探路详情在内部记录。
    pub(in crate::viewer_node) async fn dial(&mut self, limit: Duration, trace: &ViewerTrace, phase: &str, attempt: u32) -> net::DialResult {
        dial_link(&self.ep, &mut self.link, self.relay_only, limit, trace, phase, attempt).await.0
    }

    // 保持当前线路模式并重新查询本机 Host，reason 用来标记触发刷新的原因。
    pub(in crate::viewer_node) async fn refresh_from_node(&mut self, trace: &ViewerTrace, reason: &str) -> Result<()> {
        self.refresh_candidates(self.relay_only, trace, reason).await
    }

    // 重算候选并按需重建端点；仅 IP 地址变化时清理旧地址，避免不必要的端点切换。
    pub(in crate::viewer_node) async fn refresh_candidates(&mut self, relay_only: bool, trace: &ViewerTrace, reason: &str) -> Result<()> {
        let raw = local_node_reply(&self.link.node_request, format!("dial\t{}", self.link.id)).await.ok_or_else(|| anyhow!("Host unavailable"))?;
        let plan = DialPlan::parse(&raw, &self.link.explicit, self.link.no_public)?;
        // 上一次重建失败后即使计划相同，也必须重新打开已关闭的端点。
        let rebuild = self.ep.is_closed() || self.relay_only != relay_only || self.link.relays.public != plan.public
            || self.link.relays.own != plan.own || self.link.via != plan.via;
        if !rebuild {
            self.ep.clear_ip_addrs(self.link.id).await;
        }
        self.link.addrs = plan.addrs;
        self.link.via = plan.via.clone();
        self.link.relays.theirs = plan.via;
        self.link.relays.own = plan.own;
        self.link.relays.public = plan.public;
        trace.record(|| tracing::debug!(target: "node", reason, rebuild, "Refreshed Host plan"));
        if rebuild {
            self.switch(relay_only).await?;
        }
        Ok(())
    }
}
