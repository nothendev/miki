//! Configuration shared by the Android UI and native engine.
use std::path::Path;

use anyhow::{Result, ensure};
use serde::Serialize;

use crate::config::Config;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnSpec {
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub mtu: u16,
    pub peers: usize,
}

pub fn configuration(text: &str, private_key: &Path) -> Result<Config> {
    // Never expose source excerpts: configurations may contain relay credentials.
    let mut config: Config = toml::from_str(text)
        .map_err(|error| anyhow::anyhow!("parse TOML configuration: {}", error.message()))?;
    // Imported desktop paths must never select a file outside app-private storage.
    config.secret_key_file = private_key.to_owned();
    config.validate()?;
    ensure!(
        config.interface.manage_routes,
        "Android requires interface.manage_routes = true; only split tunnel routes are supported"
    );
    // VpnService cannot change MTU without replacing the interface. Miki's packet
    // fragmentation still handles smaller Iroh datagrams at this fixed MTU.
    config.interface.dynamic_mtu = false;
    Ok(config)
}

pub fn spec(config: &Config) -> VpnSpec {
    let mut routes: Vec<_> = config
        .peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.iter().map(ToString::to_string))
        .collect();
    routes.sort();
    routes.dedup();
    VpnSpec {
        addresses: config
            .interface
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect(),
        routes,
        mtu: config.interface.mtu,
        peers: config.peers.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> String {
        format!(
            "secret_key_file = '/untrusted/key'\n[interface]\naddresses = ['10.42.0.3/32', 'fd42::3/128']\n[[peers]]\nname = 'desktop'\nendpoint_id = '{}'\nallowed_ips = ['10.42.0.1/32', 'fd42::1/128']\n",
            iroh::SecretKey::from_bytes(&[1; 32]).public()
        )
    }

    #[test]
    fn android_uses_private_identity_and_fixed_mtu_with_both_route_families() {
        let config = configuration(&text(), Path::new("/private/miki.key")).unwrap();
        assert_eq!(config.secret_key_file, Path::new("/private/miki.key"));
        assert!(!config.interface.dynamic_mtu);
        let spec = spec(&config);
        assert_eq!(spec.mtu, 1500);
        assert_eq!(spec.peers, 1);
        assert_eq!(spec.addresses, ["10.42.0.3/32", "fd42::3/128"]);
        assert_eq!(spec.routes, ["10.42.0.1/32", "fd42::1/128"]);
        assert!(
            serde_json::to_string(&spec)
                .unwrap()
                .contains("\"mtu\":1500")
        );
    }

    #[test]
    fn android_rejects_manual_routing_default_routes_and_invalid_peers() {
        let text = text();
        assert!(
            configuration(
                &text.replace("[interface]", "[interface]\nmanage_routes = false"),
                Path::new("key")
            )
            .is_err()
        );
        assert!(
            configuration(&text.replace("10.42.0.1/32", "0.0.0.0/0"), Path::new("key")).is_err()
        );
        assert!(
            configuration(
                &text.replace("10.42.0.1/32", "10.42.0.1/24"),
                Path::new("key")
            )
            .is_err()
        );
    }
}
