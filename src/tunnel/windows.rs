//! Wintun adapter setup using IP Helper, with no PowerShell/netsh subprocesses.
use std::{io, net::IpAddr, time::Duration};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use tracing::{info, warn};
use tun::AbstractDeviceExt;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
            DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, InitializeIpForwardEntry,
            InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred,
        IpPrefixOriginManual, IpSuffixOriginManual, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_INET,
    },
};

use super::Device;
use crate::config::Config;

#[derive(Default)]
pub(super) struct Setup {
    addresses: Vec<MIB_UNICASTIPADDRESS_ROW>,
    routes: Vec<MIB_IPFORWARD_ROW2>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        for row in self.routes.iter().rev() {
            // SAFETY: only successfully created rows owned by this setup are retained.
            cleanup(unsafe { DeleteIpForwardEntry2(row) }, "remove Wintun route");
        }
        for row in self.addresses.iter().rev() {
            // SAFETY: the adapter is still alive, and row has its original LUID and address.
            cleanup(
                unsafe { DeleteUnicastIpAddressEntry(row) },
                "remove Wintun address",
            );
        }
    }
}

fn cleanup(status: u32, operation: &str) {
    if ![NO_ERROR, ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND].contains(&status) {
        warn!(error = %io::Error::from_raw_os_error(status as i32), operation, "Windows cleanup failed");
    }
}

fn check(status: u32, operation: &str) -> Result<()> {
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32)).context(operation.to_owned());
    }
    Ok(())
}

pub(super) fn create(config: &Config) -> Result<Device> {
    ensure!(
        config.windows.auto_setup,
        "Wintun setup is disabled; set [windows] auto_setup = true or pass --auto-wintun"
    );
    let interface = &config.interface;
    let alias: Vec<u16> = interface.name.encode_utf16().chain(Some(0)).collect();
    let mut existing = NET_LUID_LH::default();
    // SAFETY: alias is NUL-terminated UTF-16 and existing is a writable LUID.
    let found = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut existing) };
    ensure!(
        found != NO_ERROR,
        "interface {} already exists; choose an unused interface.name",
        interface.name
    );

    let dll = match &config.windows.wintun_dll {
        Some(path) => path.clone(),
        None => std::env::current_exe()
            .context("locate miki.exe")?
            .parent()
            .context("miki.exe has no parent directory")?
            .join("wintun.dll"),
    };
    let dll = std::fs::canonicalize(&dll)
        .with_context(|| format!("locate {}; put the official architecture-matching wintun.dll next to miki.exe or set windows.wintun_dll", dll.display()))?;
    let ipv6 = interface.addresses.iter().any(|a| a.addr().is_ipv6())
        || config
            .peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .any(|a| a.addr().is_ipv6());
    let mut tun_config = tun::Configuration::default();
    tun_config
        .tun_name(&interface.name)
        .mtu(interface.initial_mtu())
        .layer(tun::Layer::L3);
    tun_config.platform_config(|platform| {
        platform.wintun_file(dll.as_os_str());
        platform.wait_for_interfaces(true, ipv6, Duration::from_secs(10));
    });
    let inner = tun::create_as_async(&tun_config)
        .context("create Wintun adapter; run miki in an elevated Administrator terminal (IPv6 must be enabled when configured)")?;
    let luid = inner.tun_luid();
    // Construct the owner before changing the network so partial failures roll back.
    let mut device = Device {
        _setup: Setup::default(),
        inner,
    };
    for address in &interface.addresses {
        let row = address_row(luid, *address);
        // SAFETY: row is initialized, address family matches its union, and LUID is live.
        check(
            unsafe { CreateUnicastIpAddressEntry(&row) },
            &format!("assign Wintun address {address}"),
        )?;
        device._setup.addresses.push(row);
    }
    if interface.manage_routes {
        for prefix in config.peers.iter().flat_map(|peer| &peer.allowed_ips) {
            let row = route_row(luid, *prefix);
            // SAFETY: both sockaddr families and the adapter LUID are initialized.
            let status = unsafe { CreateIpForwardEntry2(&row) };
            // Windows may have already added this exact connected route while assigning
            // an address. No existing adapter is reused and no route is replaced.
            if status == ERROR_OBJECT_ALREADY_EXISTS {
                continue;
            }
            check(status, &format!("add Wintun route {prefix}"))?;
            device._setup.routes.push(row);
        }
    }
    info!(interface = %interface.name, mtu = interface.initial_mtu(), ceiling = interface.mtu, dynamic = interface.dynamic_mtu, "Wintun adapter ready");
    Ok(device)
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    let mut value = SOCKADDR_INET::default();
    // Assign whole union variants, avoiding reads through an unselected variant.
    match address {
        IpAddr::V4(address) => {
            value.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.octets()),
                    },
                },
                ..Default::default()
            };
        }
        IpAddr::V6(address) => {
            value.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                ..Default::default()
            };
        }
    }
    value
}

fn address_row(luid: u64, address: IpNet) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: row is a properly aligned writable MIB row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.Address = sockaddr(address.addr());
    row.OnLinkPrefixLength = address.prefix_len();
    row.DadState = IpDadStatePreferred;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

fn route_row(luid: u64, prefix: IpNet) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: row is a properly aligned writable MIB row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix.Prefix = sockaddr(prefix.network());
    row.DestinationPrefix.PrefixLength = prefix.prefix_len();
    row.NextHop = sockaddr(if prefix.addr().is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    });
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Metric = 0;
    row.SitePrefixLength = 0;
    row.Loopback = false;
    row.AutoconfigureAddress = false;
    row.Publish = false;
    row.Immortal = false;
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_requires_opt_in_before_loading_any_driver() {
        let config: Config = toml::from_str("secret_key_file = 'miki.key'\n[interface]\nname = 'miki-test'\naddresses = ['10.42.0.1/32']\n").unwrap();
        let error = create(&config).err().expect("setup must require opt-in");
        assert!(error.to_string().contains("--auto-wintun"));
    }

    #[test]
    fn rows_preserve_address_bytes_prefix_and_adapter() {
        let row = address_row(42, "10.42.0.1/32".parse().unwrap());
        // SAFETY: the builder selected the IPv4 union variants.
        unsafe {
            assert_eq!(row.InterfaceLuid.Value, 42);
            assert_eq!(row.Address.Ipv4.sin_family, AF_INET);
            assert_eq!(
                row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                [10, 42, 0, 1]
            );
        }
        assert_eq!(row.OnLinkPrefixLength, 32);
        let row = route_row(99, "fd42::/64".parse().unwrap());
        // SAFETY: the builder selected the IPv6 union variants.
        unsafe {
            assert_eq!(row.InterfaceLuid.Value, 99);
            assert_eq!(row.DestinationPrefix.Prefix.Ipv6.sin6_family, AF_INET6);
            assert_eq!(
                row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte,
                "fd42::".parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(row.NextHop.Ipv6.sin6_addr.u.Byte, [0; 16]);
        }
        assert_eq!(row.DestinationPrefix.PrefixLength, 64);
        assert!(!row.Loopback && !row.Publish && !row.AutoconfigureAddress);
    }
}
