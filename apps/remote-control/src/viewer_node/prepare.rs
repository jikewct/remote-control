use super::ViewerOptions;
use anyhow::{Context, Result, bail};
use iroh::RelayUrl;
use std::net::SocketAddr;

#[derive(Debug, PartialEq, Eq)]
// 一次本机 Host 查询得到的线路快照，描述候选范围，不表示最终选中的路径。
pub struct DialPlan {
    // 显式地址在前，随后是本机 Host 返回的直连候选。
    pub addrs: Vec<SocketAddr>,
    // 到达目标设备可尝试的中转地址。
    pub via: Vec<RelayUrl>,
    // 本端可使用的中转配置。
    pub own: Vec<RelayUrl>,
    // 本地启动限制与 Host 策略共同允许时才为真。
    pub public: bool,
}

impl DialPlan {
    // 保留空列，忽略末尾的设备名。错误信息不能包含原始回复或中转凭据。
    // 将原始回复与本次启动的地址和公共中转限制一起解析，返回有效拨号计划。
    pub(super) fn from_reply(reply: &str, options: &ViewerOptions) -> Result<Self> {
        Self::parse(reply, &options.addr, options.no_public)
    }

    // reply 按制表符分列；explicit 始终保留，no_public 只能收紧策略。格式错误返回脱敏错误。
    pub(crate) fn parse(reply: &str, explicit: &[SocketAddr], no_public: bool) -> Result<Self> {
        let body = reply.strip_prefix("ok\t").context("Host did not return a dial plan")?;
        // 最后一列可能含设备名称，只消费前四个业务字段。
        let mut fields = body.splitn(5, '\t');
        let mut addrs = explicit.to_vec();
        for addr in fields.next().context("missing addresses")?.split(',').filter(|s| !s.is_empty()) {
            addrs.push(addr.parse().context("invalid direct address")?);
        }
        let mut via = parse_relays(fields.next().context("missing relay routes")?)?;
        let mut own = parse_relays(fields.next().context("missing own relays")?)?;
        let public = match fields.next() {
            Some("1") => !no_public,
            Some("0") => false,
            _ => bail!("invalid public relay policy"),
        };
        // 本端和对端的候选必须同时过滤，防止另一侧重新引入公共中转。
        if !public {
            via.retain(|url| crate::net::public_index(url).is_none());
            own.retain(|url| crate::net::public_index(url).is_none());
        }
        Ok(Self { addrs, via, own, public })
    }
}

// 解析逗号分隔的中转列表，跳过空项；任一非空 URL 非法则整列失败。
fn parse_relays(field: &str) -> Result<Vec<RelayUrl>> {
    field.split(',').filter(|s| !s.is_empty()).map(|s| s.parse().map_err(|_| anyhow::anyhow!("invalid relay URL"))).collect()
}

// 按身份文件加载只读偏好并初始化平台环境。返回首选中转组，未启用首选时返回空列表。
pub(super) fn initialize_viewer(a: &ViewerOptions) -> Result<Vec<RelayUrl>> {
    let key = &a.key;
    let prefs = crate::store::Settings::load_read_only(&crate::store::settings_path(key))?;
    crate::i18n::set_pref(prefs.language);
    crate::theme::set_axes(prefs.theme_axes);
    crate::theme::set_pref(prefs.theme);
    #[cfg(target_os = "macos")]
    crate::macviewer::init_keys(key);
    #[cfg(target_os = "linux")]
    crate::window::init_hotkeys(key);
    #[cfg(not(windows))]
    crate::quality::start_at(key.with_file_name("quality.txt"), &a.endpoint_id.to_string(), a.fps, a.mbps, !cfg!(target_os = "macos") || prefs.cmd_as_ctrl);

    // 首选模式只取第一组，不能把其他组误当成用户指定的测试线路。
    Ok(if prefs.primary { prefs.relays.into_iter().next().unwrap_or_default() } else { Vec::new() })
}
