use super::ViewerOptions;
use anyhow::{Context, Result, bail};
use iroh::RelayUrl;
use std::net::SocketAddr;

#[derive(Debug, PartialEq, Eq)]
pub struct DialPlan {
    pub addrs: Vec<SocketAddr>,
    pub via: Vec<RelayUrl>,
    pub own: Vec<RelayUrl>,
    pub public: bool,
}

impl DialPlan {
    // 保留空列，忽略末尾的设备名。错误信息不能包含原始回复或中转凭据。
    pub(super) fn from_reply(reply: &str, options: &ViewerOptions) -> Result<Self> {
        Self::parse(reply, &options.addr, options.no_public)
    }

    pub(crate) fn parse(reply: &str, explicit: &[SocketAddr], no_public: bool) -> Result<Self> {
        let body = reply.strip_prefix("ok\t").context("Host did not return a dial plan")?;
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
        if !public {
            via.retain(|url| crate::net::public_index(url).is_none());
            own.retain(|url| crate::net::public_index(url).is_none());
        }
        Ok(Self { addrs, via, own, public })
    }
}

fn parse_relays(field: &str) -> Result<Vec<RelayUrl>> {
    field.split(',').filter(|s| !s.is_empty()).map(|s| s.parse().map_err(|_| anyhow::anyhow!("invalid relay URL"))).collect()
}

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

    Ok(if prefs.primary { prefs.relays.into_iter().next().unwrap_or_default() } else { Vec::new() })
}
