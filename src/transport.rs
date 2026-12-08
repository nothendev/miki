use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use iroh::{
    Endpoint, SecretKey,
    endpoint::{Connection, IncomingAddr, QuicTransportConfig, presets},
};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep, sleep_until, timeout},
};
use tracing::{debug, info, warn};

use crate::{
    config::{Config, ConnectMode, Peer, Relay},
    mtu::{self, PeerMtu},
    packet::{InboundPacket, Outbound},
    routing::Routes,
    stats::Stats,
    wire::{self, Reassembler},
};

pub type Packet = (usize, Bytes);
pub const QUEUE_SIZE: usize = 256;
const BATCH_SIZE: usize = 32;

#[derive(Clone, Copy, Debug)]
pub(crate) struct NetworkState {
    pub(crate) online: bool,
}

#[derive(Default)]
pub(crate) struct RunOptions {
    pub(crate) mtu_updates: Option<watch::Sender<u16>>,
    pub(crate) network: Option<watch::Receiver<NetworkState>>,
    pub(crate) stats: Arc<Stats>,
}

struct Announcement {
    next: Instant,
    retries: u8,
}

impl Announcement {
    fn new(now: Instant) -> Self {
        Self {
            next: now + Duration::from_secs(1),
            retries: 0,
        }
    }

    fn sent(&mut self, now: Instant) {
        let seconds = match self.retries {
            0 => 2,
            1 => 4,
            _ => 60,
        };
        self.retries = self.retries.saturating_add(1);
        self.next = now + Duration::from_secs(seconds);
    }
}

async fn announcement_due(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

pub async fn bind(config: &Config, key: SecretKey) -> Result<Endpoint> {
    config.validate()?;
    let relay_mode = crate::relay::build_mode(
        config.relay_mode(),
        config.default_relay_token(),
        &config.relays,
    )?;
    let mut builder = match config.relay_mode() {
        Relay::Default | Relay::Custom => Endpoint::builder(presets::N0),
        // Minimal disables both public address lookup and relay servers.
        Relay::Disabled => Endpoint::builder(presets::Minimal),
    };
    builder = builder.relay_mode(relay_mode);
    let quic = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(1024 * 1024))
        .datagram_send_buffer_size(1024 * 1024)
        .keep_alive_interval(Duration::from_secs(10))
        .build();
    builder = builder
        .secret_key(key)
        .alpns(vec![wire::ALPN.to_vec()])
        .transport_config(quic);
    let proxy = if let Some(proxy) = &config.transport.socks_proxy {
        let bridge = crate::proxy::Bridge::start(proxy).await?;
        // SOCKS CONNECT carries the relay's TCP connection. Never create direct
        // UDP paths, port mappings, or DNS-based endpoint discovery in this mode.
        builder = builder
            .clear_ip_transports()
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .clear_address_lookup()
            .address_lookup(iroh::address_lookup::PkarrPublisher::n0_dns())
            .address_lookup(iroh::address_lookup::PkarrResolver::n0_dns())
            .proxy_url(bridge.url.clone());
        Some(bridge)
    } else {
        None
    };
    if let Some(addr) = config.transport.bind {
        builder = builder
            .bind_addr(addr)
            .context("invalid Iroh bind address")?;
    }
    let endpoint = builder.bind().await.context("bind Iroh endpoint")?;
    if let Some(proxy) = proxy {
        let closed = endpoint.closed();
        tokio::spawn(async move {
            closed.await;
            drop(proxy);
        });
    }
    Ok(endpoint)
}

enum Event {
    Connected(Connection),
    Disconnected {
        peer: usize,
        connection: usize,
    },
    PeerMtu {
        peer: usize,
        connection: usize,
        mtu: u16,
    },
}

/// Owns all connections. Only authenticated configured identities get a packet reader.
/// In auto mode the lower endpoint ID dials; active and passive override that choice.
pub async fn run(
    endpoint: Endpoint,
    peers: Vec<Peer>,
    mtu: u16,
    outgoing: mpsc::Receiver<Packet>,
    incoming: mpsc::Sender<Packet>,
    mtu_updates: Option<watch::Sender<u16>>,
) -> Result<()> {
    run_inner(
        endpoint,
        peers,
        mtu,
        outgoing,
        incoming,
        RunOptions {
            mtu_updates,
            ..RunOptions::default()
        },
    )
    .await
}

// Only the tunnel's private channels can bypass boundary validation. They are
// constructed together from the same immutable peer configuration.
pub(crate) async fn run_inner<O, I>(
    endpoint: Endpoint,
    peers: Vec<Peer>,
    mtu: u16,
    mut outgoing: mpsc::Receiver<O>,
    incoming: mpsc::Sender<I>,
    options: RunOptions,
) -> Result<()>
where
    O: Outbound,
    I: From<InboundPacket> + Send + 'static,
{
    let RunOptions {
        mtu_updates,
        network,
        stats,
    } = options;
    // Desktop callers have no external connectivity gate. Keep the sender alive
    // for the transport lifetime so their dial tasks never see a closed watch.
    let (_online_tx, online_rx) = watch::channel(NetworkState { online: true });
    let network = network.unwrap_or(online_rx);
    let local = endpoint.id();
    let by_id: HashMap<_, _> = peers
        .iter()
        .enumerate()
        .map(|(i, p)| (p.endpoint_id, i))
        .collect();
    let routes = Arc::new(Routes::new(&peers));
    let mut connections: Vec<Option<Connection>> = vec![None; peers.len()];
    let mut peer_limits = vec![None; peers.len()];
    let (events_tx, mut events) = mpsc::channel(QUEUE_SIZE);
    let handshakes = Arc::new(Semaphore::new(32));
    let mut tasks = JoinSet::new();
    let mut packet_id = 0u64;
    let mut packets = Vec::with_capacity(BATCH_SIZE);
    let mut batches: Vec<_> = (0..peers.len()).map(|_| PeerBatch::default()).collect();
    let mut active_peers = Vec::with_capacity(BATCH_SIZE);
    let announcement = wire::mtu_announcement(mtu);
    let mut announcements: Vec<Option<Announcement>> = (0..peers.len()).map(|_| None).collect();
    let mut announce_deadline = None;
    let mut mtu_tick = interval(Duration::from_secs(1));
    mtu_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    for peer in &peers {
        let initiate = match peer.connect {
            ConnectMode::Auto => local < peer.endpoint_id,
            ConnectMode::Active => true,
            ConnectMode::Passive => false,
        };
        if initiate {
            let ep = endpoint.clone();
            let peer = peer.clone();
            let events = events_tx.clone();
            let network = network.clone();
            tasks.spawn(async move { dial(ep, peer, events, network).await });
        }
    }

    loop {
        tokio::select! {
            count = outgoing.recv_many(&mut packets, BATCH_SIZE) => {
                if count == 0 { return Ok(()); }
                for packet in packets.drain(..) {
                    let Some(packet) = packet.validate(&routes, mtu) else {
                        debug!("dropping invalid outbound packet");
                        continue;
                    };
                    let peer = packet.peer();
                    let Some(conn) = connections.get(peer).and_then(Option::as_ref) else {
                        debug!(peer, "dropping packet while peer is disconnected");
                        continue;
                    };
                    if peer_limits[peer].is_some_and(|limit| packet.len() > usize::from(limit)) {
                        debug!(peer, "dropping packet above peer receive MTU");
                        continue;
                    }
                    let batch = &mut batches[peer];
                    if !batch.active {
                        batch.active = true;
                        batch.max_datagram = conn.max_datagram_size();
                        active_peers.push(peer);
                    }
                    if let Some(max) = batch.max_datagram {
                        if packet.len() + wire::HEADER_LEN > max {
                            stats.fragmented.fetch_add(1, Relaxed);
                        }
                        packet_id = packet_id.wrapping_add(1);
                        packet.into_frames(packet_id, max, &mut batch.frames)?;
                        if batch.frames.len() >= BATCH_SIZE {
                            send_frames(peer, conn, &mut batch.frames, &stats);
                        }
                    }
                }
                // Group only packets already drained from the channel. There is no
                // batching delay, and each peer retains its original packet order.
                for peer in active_peers.drain(..) {
                    let batch = &mut batches[peer];
                    send_frames(peer, connections[peer].as_ref().unwrap(), &mut batch.frames, &stats);
                    batch.active = false;
                }
            }
            _ = mtu_tick.tick(), if mtu_updates.is_some() => {
                publish_mtu(mtu, &connections, &peer_limits, &mtu_updates);
            }
            _ = announcement_due(announce_deadline) => {
                let now = Instant::now();
                for (conn, slot) in connections.iter().zip(&mut announcements) {
                    let Some(conn) = conn.as_ref().filter(|c| c.close_reason().is_none()) else {
                        *slot = None;
                        continue;
                    };
                    if let Some(schedule) = slot && schedule.next <= now {
                        let _ = conn.send_datagram(announcement.clone());
                        schedule.sent(now);
                    }
                }
                announce_deadline = announcements.iter().flatten().map(|s| s.next).min();
            }
            pending = endpoint.accept() => {
                let Some(pending) = pending else { return Ok(()); };
                if matches!(pending.remote_addr(), IncomingAddr::Ip(_)) && !pending.remote_addr_validated() {
                    let _ = pending.retry();
                    continue;
                }
                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                    pending.refuse();
                    continue;
                };
                let events = events_tx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    match timeout(Duration::from_secs(15), async { pending.await }).await {
                        Ok(Ok(conn)) => { let _ = events.send(Event::Connected(conn)).await; }
                        Ok(Err(error)) => debug!(%error, "incoming handshake failed"),
                        Err(_) => debug!("incoming handshake timed out"),
                    }
                });
            }
            Some(event) = events.recv() => {
              match event {
                Event::Connected(conn) => {
                    let remote = conn.remote_id();
                    let Some(&peer) = by_id.get(&remote) else {
                        conn.close(1u32.into(), b"unconfigured peer");
                        debug!(%remote, "rejected unconfigured peer");
                        continue;
                    };
                    if connections[peer].as_ref().is_some_and(|c| c.close_reason().is_none()) {
                        conn.close(2u32.into(), b"duplicate connection");
                        continue;
                    }
                    if conn.max_datagram_size().is_none_or(|n| n <= wire::HEADER_LEN) {
                        conn.close(3u32.into(), b"datagrams required");
                        continue;
                    }
                    info!(peer = %peers[peer].name, %remote, "peer connected");
                    connections[peer] = Some(conn.clone());
                    peer_limits[peer] = None;
                    let _ = conn.send_datagram(announcement.clone());
                    announcements[peer] = Some(Announcement::new(Instant::now()));
                    let routes = routes.clone();
                    let incoming = incoming.clone();
                    let events = events_tx.clone();
                    tasks.spawn(read_packets(conn, peer, mtu, routes, incoming, events, stats.clone()));
                }
                Event::Disconnected { peer, connection } => {
                    if connections[peer].as_ref().is_some_and(|c| c.stable_id() == connection) {
                        connections[peer] = None;
                        peer_limits[peer] = None;
                        announcements[peer] = None;
                        info!(peer = %peers[peer].name, "peer disconnected");
                    }
                }
                Event::PeerMtu { peer, connection, mtu: limit } => {
                    if connections[peer].as_ref().is_some_and(|c| c.stable_id() == connection) {
                        peer_limits[peer] = Some(limit);
                    }
                }
              }
              announce_deadline = announcements.iter().flatten().map(|s| s.next).min();
              publish_mtu(mtu, &connections, &peer_limits, &mtu_updates);
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result { bail!("transport task failed: {error}"); }
            }
        }
    }
}

#[derive(Default)]
struct PeerBatch {
    frames: Vec<Bytes>,
    max_datagram: Option<usize>,
    active: bool,
}

fn send_frames(peer: usize, conn: &Connection, frames: &mut Vec<Bytes>, stats: &Stats) {
    let result = match frames.len() {
        0 => return,
        // Transfer ownership directly when there is no burst to amortize batching.
        1 => conn.send_datagram(frames.pop().unwrap()).map(|_| 1),
        _ => conn.send_many_datagrams(frames),
    };
    frames.clear();
    match result {
        Err(error) => {
            stats.send_failures.fetch_add(1, Relaxed);
            debug!(peer, %error, "dropping packet batch on send failure");
        }
        Ok(count) => {
            stats.sent_frames.fetch_add(count as u64, Relaxed);
        }
    }
}

async fn read_packets<I: From<InboundPacket> + Send + 'static>(
    conn: Connection,
    peer: usize,
    mtu: u16,
    routes: Arc<Routes>,
    incoming: mpsc::Sender<I>,
    events: mpsc::Sender<Event>,
    stats: Arc<Stats>,
) {
    let mut assembler = Reassembler::new(mtu);
    let mut last_announced = None;
    let mut frames = std::array::from_fn::<_, BATCH_SIZE, _>(|_| Bytes::new());
    loop {
        tokio::select! {
            result = conn.read_many_datagrams(&mut frames) => {
                let Ok(count) = result else { break; };
                let now = Instant::now();
                for frame in &mut frames[..count] {
                    let frame = std::mem::take(frame);
                    if let Some(limit) = wire::announced_mtu(&frame) {
                        if last_announced != Some(limit) && events.try_send(Event::PeerMtu {
                            peer, connection: conn.stable_id(), mtu: limit,
                        }).is_ok() {
                            last_announced = Some(limit);
                        }
                        continue;
                    }
                    if let Some(packet) = assembler.push_owned(frame, now) {
                        if let Some(packet) = InboundPacket::new(peer, packet, &routes, mtu) {
                            // Bound memory and preserve datagram loss semantics under load.
                            match incoming.try_reserve() {
                                Ok(permit) => {
                                    stats.inbound.accepted(incoming.max_capacity() - incoming.capacity());
                                    permit.send(packet.into());
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => stats.inbound.dropped(),
                                Err(mpsc::error::TrySendError::Closed(_)) => {},
                            }
                        } else {
                            debug!(peer, "dropped invalid or spoofed IP packet");
                        }
                    }
                }
            }
            _ = async {
                match assembler.next_expiration() {
                    Some(deadline) => sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            } => assembler.expire(Instant::now()),
        }
    }
    let _ = events
        .send(Event::Disconnected {
            peer,
            connection: conn.stable_id(),
        })
        .await;
}

fn publish_mtu(
    ceiling: u16,
    connections: &[Option<Connection>],
    peer_limits: &[Option<u16>],
    updates: &Option<watch::Sender<u16>>,
) {
    let Some(updates) = updates else {
        return;
    };
    let mtu = mtu::recommended(
        ceiling,
        connections
            .iter()
            .zip(peer_limits)
            .filter_map(|(conn, &receive_limit)| {
                conn.as_ref()
                    .filter(|c| c.close_reason().is_none())
                    .map(|conn| PeerMtu {
                        max_datagram: conn.max_datagram_size().unwrap_or(0),
                        receive_limit,
                    })
            }),
    );
    updates.send_if_modified(|current| {
        if *current == mtu {
            false
        } else {
            *current = mtu;
            true
        }
    });
}

async fn dial(
    endpoint: Endpoint,
    peer: Peer,
    events: mpsc::Sender<Event>,
    mut network: watch::Receiver<NetworkState>,
) {
    let seed = u64::from_be_bytes(peer.endpoint_id.as_bytes()[..8].try_into().unwrap())
        ^ u64::from_be_bytes(endpoint.id().as_bytes()[..8].try_into().unwrap());
    let mut backoff = RetryBackoff::new(seed);
    loop {
        if network.wait_for(|state| state.online).await.is_err() {
            return;
        }
        if !network.borrow_and_update().online {
            continue;
        }
        let result = tokio::select! {
            result = timeout(
            Duration::from_secs(20),
            endpoint.connect(peer.address(), wire::ALPN),
            ) => result,
            result = network.changed() => {
                if result.is_err() { return; }
                backoff.reset();
                continue;
            }
        };
        match result {
            Ok(Ok(conn)) => {
                if events.send(Event::Connected(conn.clone())).await.is_err() {
                    return;
                }
                let connected = Instant::now();
                conn.closed().await;
                if connected.elapsed() >= Duration::from_secs(30) {
                    backoff.reset();
                }
            }
            Ok(Err(error)) => warn!(peer = %peer.name, %error, "connection failed; retrying"),
            Err(_) => warn!(peer = %peer.name, "connection timed out; retrying"),
        }
        tokio::select! {
            _ = sleep(backoff.next()) => {},
            result = network.changed() => {
                if result.is_err() { return; }
                backoff.reset();
            }
        }
    }
}

struct RetryBackoff {
    seconds: u64,
    random: u64,
}

impl RetryBackoff {
    fn new(seed: u64) -> Self {
        Self {
            seconds: 1,
            random: seed,
        }
    }
    fn reset(&mut self) {
        self.seconds = 1;
    }
    fn next(&mut self) -> Duration {
        // Peer identities distribute retries without another randomness dependency.
        self.random = self
            .random
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1);
        let millis = (self.seconds * (750 + (self.random >> 32) % 501)).min(300_000);
        self.seconds = (self.seconds * 2).min(300);
        Duration::from_millis(millis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcements_retry_early_then_refresh_slowly() {
        let start = Instant::now();
        let mut schedule = Announcement::new(start);
        for seconds in [1, 3, 7, 67, 127] {
            assert_eq!(schedule.next, start + Duration::from_secs(seconds));
            schedule.sent(schedule.next);
        }
        // Reconnecting creates a fresh retry burst, independently of other peers.
        assert_eq!(
            Announcement::new(schedule.next).next,
            schedule.next + Duration::from_secs(1)
        );
    }

    #[test]
    fn retry_backoff_is_bounded_jittered_and_resets_after_network_changes() {
        let mut first = RetryBackoff::new(1);
        let mut second = RetryBackoff::new(2);
        assert_ne!(first.next(), second.next());
        for attempt in 1..30 {
            let base = (1u64 << attempt.min(9)).min(300);
            let delay = first.next();
            assert!(delay >= Duration::from_millis(base * 750));
            assert!(delay <= Duration::from_millis((base * 1250).min(300_000)));
        }
        first.reset();
        assert!(first.next() <= Duration::from_millis(1250));
    }

    #[tokio::test]
    async fn offline_peers_wait_and_reconnect_when_a_network_returns() {
        async fn endpoint() -> Endpoint {
            Endpoint::builder(presets::Minimal)
                .alpns(vec![wire::ALPN.to_vec()])
                .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                .unwrap()
                .bind()
                .await
                .unwrap()
        }
        async fn accept(endpoint: &Endpoint) -> Connection {
            timeout(Duration::from_secs(5), async {
                endpoint.accept().await.unwrap().await.unwrap()
            })
            .await
            .expect("online peer did not connect")
        }
        let local = endpoint().await;
        let remote = endpoint().await;
        let peer = Peer {
            name: "remote".into(),
            endpoint_id: remote.id(),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            connect: ConnectMode::Active,
            relay_url: None,
            direct_addresses: remote
                .bound_sockets()
                .into_iter()
                .filter(std::net::SocketAddr::is_ipv4)
                .collect(),
        };
        let (network, receiver) = watch::channel(NetworkState { online: false });
        let (events, mut received) = mpsc::channel(8);
        let mut tasks = JoinSet::new();
        tasks.spawn(dial(local.clone(), peer, events, receiver));
        assert!(
            timeout(Duration::from_millis(100), remote.accept())
                .await
                .is_err()
        );

        network.send_replace(NetworkState { online: true });
        let server = accept(&remote).await;
        let Event::Connected(client) = timeout(Duration::from_secs(5), received.recv())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected connected event");
        };
        network.send_replace(NetworkState { online: false });
        // Losing connectivity does not close an established QUIC connection;
        // Iroh retains responsibility for migrating a live connection.
        tokio::task::yield_now().await;
        assert!(client.close_reason().is_none());
        server.close(0u32.into(), b"test offline reconnect");
        timeout(Duration::from_secs(5), client.closed())
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), remote.accept())
                .await
                .is_err()
        );

        network.send_replace(NetworkState { online: true });
        let _server = accept(&remote).await;
        assert!(matches!(
            timeout(Duration::from_secs(5), received.recv())
                .await
                .unwrap(),
            Some(Event::Connected(_))
        ));
        tasks.shutdown().await;
        local.close().await;
        remote.close().await;
    }
}
