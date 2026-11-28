//! Wintun adapter setup using IP Helper, with no PowerShell/netsh subprocesses.
use std::{
    io,
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{info, warn};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
        NO_ERROR,
    },
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
            DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, GetIpInterfaceEntry,
            InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
            MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred,
        IpPrefixOriginManual, IpSuffixOriginManual, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_INET,
    },
};
use wintun_bindings::{Adapter, Session};

use super::{Device, reader::ReaderThread};
use crate::{
    config::Config,
    packet::{Inbound, OutboundPacket},
    routing::Routes,
    wire,
};

pub(super) struct Io {
    session: Arc<Session>,
}

impl Drop for Io {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
    }
}

/// One reader for the entire pump lifetime. Shutdown wakes the blocking receive;
/// joining ensures the reader exits before route/address cleanup on cancel.
struct Reader {
    _worker: ReaderThread,
    ring_drops: u64,
}

impl Drop for Reader {
    fn drop(&mut self) {
        info!(ring_drops = self.ring_drops, "Wintun writer stopped");
    }
}

fn start_reader<O: From<OutboundPacket> + Send + 'static>(
    session: Arc<Session>,
    routes: Arc<Routes>,
    mtu: u16,
    outgoing: mpsc::Sender<O>,
) -> Result<(Reader, oneshot::Receiver<Result<()>>)> {
    let worker_session = session.clone();
    let (worker, result) = ReaderThread::spawn(
        move |stop| {
            let mut queue_drops = 0u64;
            let mut invalid_drops = 0u64;
            let result = (|| -> Result<()> {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    let packet = worker_session
                        .receive_blocking()
                        .context("read Wintun packet")?;
                    // Return the borrowed ring packet at the end of this iteration,
                    // including congestion, malformed input, and oversized packets.
                    let permit = match outgoing.try_reserve() {
                        Ok(permit) => permit,
                        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            queue_drops += 1;
                            continue;
                        }
                    };
                    if let Some(packet) = OutboundPacket::new(packet.bytes(), &routes, mtu) {
                        // Exactly one payload copy from the ring into owned frame storage.
                        permit.send(packet.into());
                    } else {
                        invalid_drops += 1;
                    }
                }
            })();
            info!(queue_drops, invalid_drops, "Wintun reader stopped");
            result
        },
        move || session.shutdown().context("signal Wintun shutdown"),
    )?;
    Ok((
        Reader {
            _worker: worker,
            ring_drops: 0,
        },
        result,
    ))
}

fn ring_full(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32)
}

pub(super) async fn pump<O, I>(
    device: &mut Device,
    config: &Config,
    outgoing: mpsc::Sender<O>,
    mut incoming: mpsc::Receiver<I>,
    mut mtu_updates: watch::Receiver<u16>,
    routes: Arc<Routes>,
) -> Result<()>
where
    O: From<OutboundPacket> + Send + 'static,
    I: Inbound,
{
    let (mut reader, mut reader_done) = start_reader(
        device.inner.session.clone(),
        routes.clone(),
        config.interface.mtu,
        outgoing,
    )?;
    let mut current_mtu = config.interface.initial_mtu();
    loop {
        tokio::select! {
            result = &mut reader_done => return result.context("Wintun reader task failed")?,
            result = mtu_updates.changed(), if config.interface.dynamic_mtu => {
                result.context("MTU update channel closed")?;
                let mtu = *mtu_updates.borrow_and_update();
                ensure!((wire::MIN_MTU..=config.interface.mtu).contains(&mtu), "invalid dynamic MTU {mtu}");
                if mtu != current_mtu {
                    device.inner.session.get_adapter().set_mtu(usize::from(mtu))
                        .context("update Wintun MTU")?;
                    info!(interface = %config.interface.name, previous = current_mtu, mtu, "TUN MTU updated");
                    current_mtu = mtu;
                }
            }
            packet = incoming.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                let Some(packet) = packet.validate(&routes, config.interface.mtu) else { continue; };
                let packet = packet.into_bytes();
                // Wintun writes complete immediately. A full ring is packet loss,
                // not a writable future and not a reason to stop the tunnel.
                match device.inner.session.allocate_send_packet(packet.len() as u16) {
                    Ok(mut target) => {
                        target.bytes_mut().copy_from_slice(&packet);
                        device.inner.session.send_packet(target);
                    }
                    Err(error) => {
                        let error = io::Error::from(error);
                        if ring_full(&error) {
                            reader.ring_drops += 1;
                        } else {
                            return Err(error).context("write Wintun packet");
                        }
                    }
                }
            }
        }
    }
}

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
    config.validate()?;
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
    // SAFETY: load only the explicit, canonicalized DLL path selected by the
    // administrator, with the same official-DLL contract as tun's loader.
    let wintun =
        unsafe { wintun_bindings::load_from_path(dll.as_os_str()) }.context("load Wintun DLL")?;
    let adapter = Adapter::create(&wintun, &interface.name, &interface.name, None)
        .context("create Wintun adapter; run miki in an elevated Administrator terminal (IPv6 must be enabled when configured)")?;
    // SAFETY: adapter is live and owns this LUID.
    let luid = unsafe { adapter.get_luid().Value };
    wait_for_interfaces(luid, ipv6)?;
    adapter
        .set_mtu(usize::from(interface.initial_mtu()))
        .context("set Wintun MTU")?;
    let session = adapter
        .start_session(config.windows.ring_capacity)
        .context("start Wintun session")?;
    // Construct the owner before changing the network so partial failures roll back.
    let mut device = Device {
        _setup: Setup::default(),
        inner: Io { session },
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
    info!(interface = %interface.name, mtu = interface.initial_mtu(), ceiling = interface.mtu, dynamic = interface.dynamic_mtu, ring_capacity = config.windows.ring_capacity, "Wintun adapter ready");
    Ok(device)
}

fn wait_for_interfaces(luid: u64, ipv6: bool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    for family in [AF_INET, AF_INET6]
        .into_iter()
        .filter(|&family| family == AF_INET || ipv6)
    {
        loop {
            let mut row = MIB_IPINTERFACE_ROW {
                InterfaceLuid: NET_LUID_LH { Value: luid },
                Family: family,
                ..Default::default()
            };
            // SAFETY: row identifies the live adapter and requested IP family.
            let status = unsafe { GetIpInterfaceEntry(&mut row) };
            if status == NO_ERROR {
                break;
            }
            if status != ERROR_NOT_FOUND {
                check(status, "wait for Wintun IP interface")?;
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for Wintun IP family {family}; IPv6 must be enabled when configured"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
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
    fn only_ring_overflow_is_treated_as_a_congestion_drop() {
        assert!(ring_full(&io::Error::from_raw_os_error(
            ERROR_BUFFER_OVERFLOW as i32
        )));
        for status in [ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND, 38, 5] {
            assert!(!ring_full(&io::Error::from_raw_os_error(status as i32)));
        }
        assert!(!ring_full(&io::Error::other("broken session")));
    }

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
