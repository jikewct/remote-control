//! Presentation-only account directory overlay. It never edits the node's
//! peer store, routes, remembered devices or control authorization.
use super::backend::{Ask, Dev, Snap, Status};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDevice {
    pub device_code: String,
    pub name: String,
    pub online: bool,
}

#[cfg(feature = "embedded")]
pub(super) fn merge(snapshot: &mut Snap, directory: crate::embedded::LobbyDirectory) {
    snapshot.local_device_code = directory.local_device_code;
    snapshot.signed_out = directory.signed_out;
    snapshot.directory_message = directory.message;
    snapshot.directory_refreshing = directory.refreshing;
    let mut seen = std::collections::BTreeSet::new();
    for device in directory.devices {
        let Ok(id) = device.endpoint_id.parse::<iroh::EndpointId>() else { continue };
        if !seen.insert(id) { continue; }
        let account = AccountDevice {
            device_code: device.device_code,
            name: crate::store::clean(&device.name),
            online: device.online,
        };
        if snapshot.me == id.to_string() {
            snapshot.account_self = Some(account);
            continue;
        }
        if let Some(local) = snapshot.devs.iter_mut().find(|local| local.id == id) {
            local.name = account.name.clone();
            // Listed here means visible in the account directory, never auto-accept.
            local.listed = true;
            local.account = Some(account);
        } else {
            let platform = match device.platform.as_str() {
                "windows" => rc_proto::proto::PLATFORM_WINDOWS,
                "macos" => rc_proto::proto::PLATFORM_MACOS,
                "linux" => rc_proto::proto::PLATFORM_LINUX,
                _ => rc_proto::proto::PLATFORM_PC,
            };
            snapshot.devs.push(Dev {
                id, account: Some(account.clone()), name: account.name,
                listed: true, auto: false, met: "account".into(),
                status: Status::Offline, on_lan: false, ask: Ask::None,
                phone: false, platform, form: 0, version: String::new(), group: String::new(),
            });
        }
    }
}

#[cfg(all(test, feature = "embedded"))]
mod tests {
    use super::*;
    use crate::{embedded::{LobbyDevice, LobbyDirectory}, net::PathKind};
    use iroh::SecretKey;

    fn device(n: u8, name: &str) -> LobbyDevice {
        LobbyDevice {
            endpoint_id: SecretKey::from_bytes(&[n; 32]).public().to_string(),
            device_code: format!("{n:010}"), name: name.into(), platform: "macos".into(), online: true,
        }
    }

    #[test]
    fn signed_out_sidebar_keeps_local_code_without_an_account_device() {
        let mut snap = Snap::default();
        merge(&mut snap, LobbyDirectory {
            local_device_code: Some("0703525813".into()), signed_out: true, ..Default::default()
        });
        assert_eq!(snap.local_device_code.as_deref(), Some("0703525813"));
        assert!(snap.signed_out && snap.account_self.is_none() && snap.devs.is_empty());
    }

    #[test]
    fn merge_keeps_self_in_sidebar_and_shows_offline_account_devices_without_authorizing_them() {
        let me = device(1, "My Mac");
        let mut peer = device(2, "local-test");
        peer.online = false;
        let mut snap = Snap { me: me.endpoint_id.clone(), name: "local name".into(), ..Default::default() };
        merge(&mut snap, LobbyDirectory { devices: vec![me, peer.clone(), peer], message: "Account devices".into(), ..Default::default() });
        assert_eq!(snap.name, "local name");
        assert_eq!(snap.account_self.unwrap().device_code, "0000000001");
        assert_eq!(snap.devs.len(), 1);
        let peer = &snap.devs[0];
        assert_eq!(peer.name, "local-test");
        assert!(peer.listed && !peer.auto);
        assert_eq!(peer.status, Status::Offline);
        assert_eq!(peer.account.as_ref().unwrap().device_code, "0000000002");
    }

    #[test]
    fn merge_preserves_live_node_status_and_existing_permissions_without_using_cloud_presence_as_a_route() {
        let peer = device(2, "Cloud Name");
        let mut snap = Snap::default();
        merge(&mut snap, LobbyDirectory { devices: vec![peer.clone()], ..Default::default() });
        // A heartbeat is not a remotely usable connection.
        assert_eq!(snap.devs[0].status, Status::Offline);
        let status = Status::Online { rtt_ms: 3.0, path: PathKind::Direct };
        snap.devs[0].status = status;
        snap.devs[0].auto = true; // An existing explicit local grant.
        snap.devs[0].group = "Work".into();
        let mut peer = peer;
        peer.online = false;
        merge(&mut snap, LobbyDirectory { devices: vec![peer], ..Default::default() });
        assert_eq!(snap.devs.len(), 1);
        assert_eq!(snap.devs[0].status, status);
        assert!(snap.devs[0].auto);
        assert_eq!(snap.devs[0].group, "Work");
        assert!(!snap.devs[0].account.as_ref().unwrap().online);
    }
}
