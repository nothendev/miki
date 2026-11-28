use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use iroh::{EndpointAddr, EndpointId, RelayUrl};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub secret_key_file: PathBuf,
    pub interface: Interface,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub relay: Option<crate::relay::Settings>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<crate::relay::Server>,
    #[serde(default)]
    pub windows: Windows,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<Peer>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    #[serde(default = "default_name")]
    pub name: String,
    pub addresses: Vec<IpNet>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "yes")]
    pub dynamic_mtu: bool,
    #[serde(default = "yes")]
    pub manage_routes: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub bind: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_proxy: Option<crate::proxy::SocksProxy>,
    #[serde(default, skip_serializing_if = "is_default_relay")]
    pub relay: Relay,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Windows {
    #[serde(default)]
    pub auto_setup: bool,
    /// Relative paths resolve from the TOML file. None loads next to miki.exe.
    pub wintun_dll: Option<PathBuf>,
    /// Wintun ring capacity in bytes, a power of two from 128 KiB to 64 MiB.
    #[serde(default = "default_ring_capacity")]
    pub ring_capacity: u32,
}

fn default_ring_capacity() -> u32 {
    4 * 1024 * 1024
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            auto_setup: false,
            wintun_dll: None,
            ring_capacity: default_ring_capacity(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Relay {
    #[default]
    Default,
    Disabled,
    Custom,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub endpoint_id: EndpointId,
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub connect: ConnectMode,
    pub relay_url: Option<RelayUrl>,
    #[serde(default)]
    pub direct_addresses: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectMode {
    /// The lower endpoint ID initiates connections.
    #[default]
    Auto,
    /// Initiate and retry connections regardless of endpoint ID order.
    Active,
    /// Accept connections without initiating them.
    Passive,
}

fn default_name() -> String {
    "miki0".into()
}
fn default_mtu() -> u16 {
    1500
}
fn yes() -> bool {
    true
}

fn is_default_relay(relay: &Relay) -> bool {
    *relay == Relay::Default
}

impl Interface {
    pub fn initial_mtu(&self) -> u16 {
        if self.dynamic_mtu {
            crate::wire::MIN_MTU
        } else {
            self.mtu
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read configuration {}", path.display()))?;
        // Do not include TOML source excerpts, which can contain access tokens.
        let mut config: Self = toml::from_str(&text)
            .map_err(|error| anyhow::anyhow!("parse TOML configuration: {}", error.message()))?;
        if config.secret_key_file.is_relative() {
            config.secret_key_file = path
                .parent()
                .unwrap_or(Path::new("."))
                .join(&config.secret_key_file);
        }
        if let Some(dll) = &mut config.windows.wintun_dll {
            ensure!(
                !dll.as_os_str().is_empty(),
                "windows.wintun_dll must not be empty"
            );
            if dll.is_relative() {
                *dll = path.parent().unwrap_or(Path::new(".")).join(&*dll);
            }
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (128 * 1024..=64 * 1024 * 1024).contains(&self.windows.ring_capacity)
                && self.windows.ring_capacity.is_power_of_two(),
            "windows.ring_capacity must be a power of two between 131072 and 67108864 bytes"
        );
        crate::relay::validate(self.relay_mode(), self.default_relay_token(), &self.relays)?;
        if let Some(proxy) = &self.transport.socks_proxy {
            proxy.validate()?;
            ensure!(
                self.relay_mode() != Relay::Disabled,
                "SOCKS proxy requires relays; relay.mode must be default or custom"
            );
            ensure!(
                self.transport.bind.is_none(),
                "transport.bind cannot be used with a SOCKS proxy; direct UDP is disabled in proxy mode"
            );
        }
        ensure!(
            !self.secret_key_file.as_os_str().is_empty(),
            "secret_key_file must not be empty"
        );
        let iface = &self.interface;
        ensure!(
            !iface.name.is_empty()
                && iface.name.len() <= 15
                && iface
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
                && iface.name != "."
                && iface.name != "..",
            "interface.name must be 1–15 letters, digits, underscores, dots or hyphens"
        );
        ensure!(
            (1280..=9000).contains(&iface.mtu),
            "interface.mtu must be between 1280 and 9000"
        );
        ensure!(
            !iface.addresses.is_empty(),
            "interface.addresses must not be empty"
        );
        let mut addresses = HashSet::new();
        for address in &iface.addresses {
            ensure!(
                !address.addr().is_unspecified() && !address.addr().is_multicast(),
                "invalid interface address {address}"
            );
            ensure!(
                addresses.insert(address.addr()),
                "duplicate interface address {address}"
            );
        }
        ensure!(self.peers.len() <= 256, "at most 256 peers are supported");
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut prefixes = HashSet::new();
        for peer in &self.peers {
            ensure!(!peer.name.trim().is_empty(), "peer.name must not be empty");
            ensure!(
                names.insert(&peer.name),
                "duplicate peer name {}",
                peer.name
            );
            ensure!(
                ids.insert(peer.endpoint_id),
                "duplicate endpoint_id for {}",
                peer.name
            );
            ensure!(
                !peer.allowed_ips.is_empty(),
                "peer {} needs allowed_ips",
                peer.name
            );
            for prefix in &peer.allowed_ips {
                ensure!(
                    prefix.addr() == prefix.network(),
                    "allowed_ips prefix {prefix} has host bits set; use {}",
                    prefix.trunc()
                );
                ensure!(
                    prefixes.insert(*prefix),
                    "duplicate allowed_ips prefix {prefix}"
                );
                if iface.manage_routes && prefix.prefix_len() == 0 {
                    bail!(
                        "default routes require interface.manage_routes = false and manual policy routing to keep Iroh traffic outside the tunnel"
                    );
                }
            }
            for addr in &peer.direct_addresses {
                ensure!(
                    addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
                    "invalid direct address {addr} for {}",
                    peer.name
                );
            }
        }
        Ok(())
    }

    /// Root relay settings take precedence over the legacy transport.relay option.
    pub fn relay_mode(&self) -> Relay {
        self.relay
            .as_ref()
            .map_or(self.transport.relay, |relay| relay.mode)
    }

    pub fn default_relay_token(&self) -> Option<&crate::relay::Token> {
        self.relay
            .as_ref()
            .and_then(|relay| relay.default_token.as_ref())
    }

    pub fn validate_identity(&self, id: EndpointId) -> Result<()> {
        ensure!(
            self.peers.iter().all(|p| p.endpoint_id != id),
            "a peer has this node's own endpoint_id"
        );
        Ok(())
    }
}

impl Peer {
    pub fn address(&self) -> EndpointAddr {
        let mut addr = EndpointAddr::new(self.endpoint_id);
        if let Some(relay) = &self.relay_url {
            addr = addr.with_relay_url(relay.clone());
        }
        for direct in &self.direct_addresses {
            addr = addr.with_ip_addr(*direct);
        }
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_mtu_defaults_and_fixed_opt_out() {
        let text = "secret_key_file = 'miki.key'\n[interface]\naddresses = ['10.42.0.1/32']\n";
        let c: Config = toml::from_str(text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.interface.mtu, 1500);
        assert!(c.interface.dynamic_mtu);
        assert_eq!(c.interface.initial_mtu(), 1280);
        let c: Config =
            toml::from_str(&format!("{text}mtu = 9000\ndynamic_mtu = false\n")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.interface.initial_mtu(), 9000);
    }

    fn config() -> Config {
        Config {
            secret_key_file: "miki.key".into(),
            interface: Interface {
                name: default_name(),
                addresses: vec!["10.42.0.1/32".parse().unwrap()],
                mtu: 1280,
                dynamic_mtu: true,
                manage_routes: true,
            },
            transport: Transport::default(),
            relay: None,
            relays: Vec::new(),
            windows: Windows::default(),
            peers: vec![Peer {
                name: "b".into(),
                endpoint_id: iroh::SecretKey::from_bytes(&[1; 32]).public(),
                allowed_ips: vec!["10.42.0.2/32".parse().unwrap()],
                connect: ConnectMode::default(),
                relay_url: None,
                direct_addresses: vec![],
            }],
        }
    }

    #[test]
    fn peer_connection_modes_default_round_trip_and_reject_unknown_values() {
        let text = format!(
            "name = 'phone'\nendpoint_id = '{}'\nallowed_ips = ['10.42.0.2/32']\n",
            iroh::SecretKey::from_bytes(&[1; 32]).public()
        );
        assert_eq!(
            toml::from_str::<Peer>(&text).unwrap().connect,
            ConnectMode::Auto
        );
        for (value, mode) in [
            ("auto", ConnectMode::Auto),
            ("active", ConnectMode::Active),
            ("passive", ConnectMode::Passive),
        ] {
            let peer: Peer = toml::from_str(&format!("{text}connect = '{value}'\n")).unwrap();
            assert_eq!(peer.connect, mode);
            let serialized = toml::to_string(&peer).unwrap();
            assert_eq!(toml::from_str::<Peer>(&serialized).unwrap().connect, mode);
        }
        assert!(toml::from_str::<Peer>(&format!("{text}connect = 'pasive'\n")).is_err());
    }

    #[test]
    fn strict_toml_and_relative_key_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("miki.toml");
        let text = toml::to_string(&config()).unwrap();
        std::fs::write(&path, &text).unwrap();
        assert_eq!(
            Config::load(&path).unwrap().secret_key_file,
            dir.path().join("miki.key")
        );
        assert!(toml::from_str::<Config>(&format!("typo = 1\n{text}")).is_err());
    }

    #[test]
    fn windows_setup_is_opt_in_and_resolves_dll_from_config_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        let text = "secret_key_file = 'miki.key'\n[interface]\naddresses = ['10.42.0.1/32']\n";
        std::fs::write(&path, text).unwrap();
        assert!(!Config::load(&path).unwrap().windows.auto_setup);
        std::fs::write(
            &path,
            format!("{text}[windows]\nauto_setup = true\nwintun_dll = 'driver/wintun.dll'\n"),
        )
        .unwrap();
        let c = Config::load(&path).unwrap();
        assert!(c.windows.auto_setup);
        assert_eq!(
            c.windows.wintun_dll.unwrap(),
            dir.path().join("driver/wintun.dll")
        );
    }

    #[test]
    fn wintun_ring_capacity_has_a_bounded_power_of_two_size() {
        let mut config = config();
        assert_eq!(config.windows.ring_capacity, 4 * 1024 * 1024);
        for capacity in [128 * 1024, 1024 * 1024, 64 * 1024 * 1024] {
            config.windows.ring_capacity = capacity;
            let text = toml::to_string(&config).unwrap();
            let decoded: Config = toml::from_str(&text).unwrap();
            decoded.validate().unwrap();
            assert_eq!(decoded.windows.ring_capacity, capacity);
        }
        for capacity in [0, 64 * 1024, 128 * 1024 + 1, 128 * 1024 * 1024, u32::MAX] {
            config.windows.ring_capacity = capacity;
            assert!(config.validate().is_err(), "accepted {capacity}");
        }
        let text = "secret_key_file = 'miki.key'\n[interface]\naddresses = ['10.42.0.1/32']\n[windows]\nauto_setup = true\n";
        assert_eq!(
            toml::from_str::<Config>(text)
                .unwrap()
                .windows
                .ring_capacity,
            4 * 1024 * 1024
        );
    }

    #[test]
    fn rejects_ambiguous_routes_and_unsafe_automatic_default() {
        let mut c = config();
        let mut other = c.peers[0].clone();
        other.name = "c".into();
        other.endpoint_id = iroh::SecretKey::from_bytes(&[2; 32]).public();
        c.peers.push(other);
        assert!(c.validate().is_err());
        c.peers.pop();
        c.peers[0].allowed_ips = vec!["10.42.0.2/24".parse().unwrap()];
        assert!(c.validate().is_err());
        c.peers[0].allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
        assert!(c.validate().is_err());
        c.interface.manage_routes = false;
        c.validate().unwrap();
    }
}
