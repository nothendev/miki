use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info};
use tun::AbstractDevice;

use crate::{config::Config, routing::Routes, transport::Packet};

#[cfg(windows)]
mod windows;

/// Owns the adapter and platform setup. Windows configuration is removed before
/// the underlying adapter is closed, including on a partially failed startup.
pub struct Device {
    #[cfg(windows)]
    _setup: windows::Setup,
    inner: tun::AsyncDevice,
}

impl std::ops::Deref for Device {
    type Target = tun::AsyncDevice;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for Device {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Borrow a descriptor owned by Android's ParcelFileDescriptor. The caller keeps
/// it alive until the pump returns and closes it even if initialization fails.
#[cfg(target_os = "android")]
pub fn from_android_fd(fd: std::os::fd::RawFd, mtu: u16) -> Result<Device> {
    let mut config = tun::Configuration::default();
    config.raw_fd(fd).close_fd_on_drop(false).mtu(mtu);
    Ok(Device {
        inner: tun::create_as_async(&config).context("attach Android VPN interface")?,
    })
}

/// Create and configure a temporary Linux TUN device.
#[cfg(target_os = "linux")]
pub async fn create(config: &Config) -> Result<Device> {
    config.validate()?;
    let interface = &config.interface;
    // Refuse to attach to somebody else's TUN; dropping a newly created, nonpersistent
    // device removes its addresses and routes, including after partial setup failures.
    let existing = tokio::process::Command::new("ip")
        .args(["link", "show", "dev", &interface.name])
        .output()
        .await
        .context("execute ip; install iproute2 and ensure it is on PATH")?;
    ensure!(
        !existing.status.success(),
        "interface {} already exists",
        interface.name
    );
    let mut tun_config = tun::Configuration::default();
    tun_config
        .tun_name(&interface.name)
        .mtu(interface.initial_mtu())
        .layer(tun::Layer::L3);
    let device = tun::create_as_async(&tun_config)
        .context("create TUN interface (requires Linux /dev/net/tun and root or CAP_NET_ADMIN)")?;
    // Names and addresses are validated above, so each command is one batch line.
    let mut commands = String::new();
    for address in &interface.addresses {
        let nodad = if address.addr().is_ipv6() {
            " nodad"
        } else {
            ""
        };
        commands.push_str(&format!(
            "address add {address} dev {} noprefixroute{nodad}\n",
            interface.name
        ));
    }
    commands.push_str(&format!("link set dev {} up\n", interface.name));
    if interface.manage_routes {
        let mut prefixes: Vec<_> = config
            .peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .copied()
            .collect();
        prefixes.sort();
        prefixes.dedup();
        for prefix in prefixes {
            // 'add' deliberately fails on a conflicting route; never replace host routes.
            commands.push_str(&format!("route add {prefix} dev {}\n", interface.name));
        }
    }
    ip_batch(&commands).await?;
    info!(interface = %interface.name, mtu = interface.initial_mtu(), ceiling = interface.mtu, dynamic = interface.dynamic_mtu, "TUN interface ready");
    Ok(Device { inner: device })
}

#[cfg(windows)]
pub async fn create(config: &Config) -> Result<Device> {
    windows::create(config)
}

#[cfg(not(any(target_os = "linux", windows)))]
pub async fn create(_config: &Config) -> Result<Device> {
    anyhow::bail!("automatic TUN setup currently supports Linux and Windows only")
}

#[cfg(target_os = "linux")]
async fn ip_batch(commands: &str) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let mut child = tokio::process::Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("execute ip; install iproute2 and ensure it is on PATH")?;
    let written = {
        let mut input = child.stdin.take().expect("ip stdin is piped");
        input.write_all(commands.as_bytes()).await
    };
    // Wait even on a broken pipe so an early batch failure retains its diagnostic.
    let output = child
        .wait_with_output()
        .await
        .context("wait for ip setup batch")?;
    ensure!(
        output.status.success(),
        "ip setup batch: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    written.context("write ip setup batch")?;
    Ok(())
}

pub async fn pump(
    device: &mut Device,
    config: &Config,
    outgoing: mpsc::Sender<Packet>,
    mut incoming: mpsc::Receiver<Packet>,
    mut mtu_updates: watch::Receiver<u16>,
) -> Result<()> {
    let routes = Routes::new(&config.peers);
    let mut current_mtu = config.interface.initial_mtu();
    // A full-size buffer lets us detect oversize packets rather than route a truncated one.
    let mut buffer = vec![0; 65536];
    let mut pending_write: Option<Bytes> = None;
    loop {
        tokio::select! {
            result = mtu_updates.changed(), if config.interface.dynamic_mtu => {
                result.context("MTU update channel closed")?;
                let mtu = *mtu_updates.borrow_and_update();
                ensure!((crate::wire::MIN_MTU..=config.interface.mtu).contains(&mtu), "invalid dynamic MTU {mtu}");
                if mtu != current_mtu {
                    device.set_mtu(mtu).context("update TUN MTU")?;
                    info!(interface = %config.interface.name, previous = current_mtu, mtu, "TUN MTU updated");
                    current_mtu = mtu;
                }
            }
            read = device.recv(&mut buffer) => {
                let size = read.context("read TUN packet")?;
                ensure!(size != 0, "TUN interface closed");
                if size > usize::from(config.interface.mtu) {
                    debug!(size, "dropping packet above configured MTU");
                    continue;
                }
                let packet = &buffer[..size];
                if let Some(peer) = routes.destination(packet) {
                    // Congested packets need no allocation or copy.
                    if let Ok(permit) = outgoing.try_reserve() {
                        permit.send((peer, Bytes::copy_from_slice(packet)));
                    }
                } else {
                    debug!("dropping packet with no allowed_ips route");
                }
            }
            packet = incoming.recv(), if pending_write.is_none() => {
                let Some((peer, packet)) = packet else { return Ok(()); };
                if packet.len() <= usize::from(config.interface.mtu) && routes.permits_source(peer, &packet) {
                    pending_write = Some(packet);
                }
            }
            // Keep polling reads and MTU changes while a nonblocking write waits.
            result = async { device.send(pending_write.as_ref().unwrap()).await }, if pending_write.is_some() => {
                let written = result.context("write TUN packet")?;
                ensure!(written == pending_write.take().unwrap().len(), "short TUN packet write");
            }
        }
    }
}
