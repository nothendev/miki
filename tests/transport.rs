use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use iroh::{Endpoint, SecretKey};
use miki::{
    config::{Config, ConnectMode, Peer},
    transport::{self, Packet},
    wire,
};
use tokio::{
    sync::{mpsc, watch},
    time::{interval, timeout},
};

async fn endpoint(key: SecretKey) -> Endpoint {
    let config: Config = toml::from_str("secret_key_file = 'unused.key'\nrelay.mode = 'disabled'\n[interface]\naddresses = ['10.42.0.1/32']\n[transport]\nbind = '127.0.0.1:0'\n").unwrap();
    transport::bind(&config, key).await.unwrap()
}

async fn wait_mtu(rx: &mut watch::Receiver<u16>, matches: impl Fn(u16) -> bool) -> u16 {
    timeout(Duration::from_secs(10), async {
        loop {
            let value = *rx.borrow_and_update();
            if matches(value) {
                return value;
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .expect("MTU did not update")
}

#[tokio::test]
async fn authenticated_peer_mtu_changes_and_disconnect_are_reported() {
    let mut keys = [
        SecretKey::from_bytes(&[4; 32]),
        SecretKey::from_bytes(&[5; 32]),
    ];
    keys.sort_by_key(SecretKey::public);
    let a = endpoint(keys[0].clone()).await;
    let b = endpoint(keys[1].clone()).await;
    let (out_tx, out_rx) = mpsc::channel(16);
    let (in_tx, mut in_rx) = mpsc::channel(16);
    let (mtu_tx, mut mtu_rx) = watch::channel(1280);
    let task = tokio::spawn(transport::run(
        a.clone(),
        vec![peer(&b, &["10.42.0.2/32"])],
        9000,
        out_rx,
        in_tx,
        Some(mtu_tx),
    ));
    let conn = timeout(Duration::from_secs(10), async {
        b.accept().await.unwrap().await.unwrap()
    })
    .await
    .unwrap();
    // Verify that the local ceiling is announced, independently of the current TUN MTU.
    let frame = timeout(Duration::from_secs(3), conn.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire::announced_mtu(&frame), Some(9000));
    assert_eq!(*mtu_rx.borrow(), 1280);
    conn.send_datagram(wire::mtu_announcement(9000)).unwrap();
    let grown = wait_mtu(&mut mtu_rx, |mtu| mtu > 1280).await;
    assert!(grown < 9000);
    conn.send_datagram(wire::mtu_announcement(1280)).unwrap();
    wait_mtu(&mut mtu_rx, |mtu| mtu == 1280).await;
    conn.send_datagram(wire::mtu_announcement(9000)).unwrap();
    wait_mtu(&mut mtu_rx, |mtu| mtu > 1280).await;
    // Invalid announcements never escape the wire parser or enter the IP channel.
    conn.send_datagram(wire::mtu_announcement(1)).unwrap();
    assert!(
        timeout(Duration::from_millis(100), in_rx.recv())
            .await
            .is_err()
    );
    assert!(*mtu_rx.borrow() >= 1280);
    conn.close(0u32.into(), b"test disconnect");
    wait_mtu(&mut mtu_rx, |mtu| mtu == 1280).await;
    drop(out_tx);
    task.await.unwrap().unwrap();
    a.close().await;
    b.close().await;
}

fn peer(endpoint: &Endpoint, allowed_ips: &[&str]) -> Peer {
    Peer {
        name: "remote".into(),
        endpoint_id: endpoint.id(),
        allowed_ips: allowed_ips.iter().map(|s| s.parse().unwrap()).collect(),
        connect: ConnectMode::default(),
        relay_url: None,
        direct_addresses: endpoint
            .bound_sockets()
            .into_iter()
            .filter(SocketAddr::is_ipv4)
            .collect(),
    }
}

fn ipv4(src: [u8; 4], dst: [u8; 4], size: usize) -> Bytes {
    let mut p = vec![0x42; size];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p.into()
}

async fn deliver(tx: &mpsc::Sender<Packet>, rx: &mut mpsc::Receiver<Packet>, packet: &Bytes) {
    timeout(Duration::from_secs(10), async {
        let mut tick = interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = tick.tick() => tx.send((0, packet.clone())).await.unwrap(),
                result = rx.recv() => {
                    assert_eq!(result.unwrap(), (0, packet.clone()));
                    break;
                }
            }
        }
    })
    .await
    .expect("packet did not reach the other Iroh endpoint");
}

#[tokio::test]
async fn active_connects_to_passive_in_both_id_orders_and_reconnects() {
    let mut keys = [
        SecretKey::from_bytes(&[6; 32]),
        SecretKey::from_bytes(&[7; 32]),
    ];
    keys.sort_by_key(SecretKey::public);
    for passive_index in 0..2 {
        let passive = endpoint(keys[passive_index].clone()).await;
        let active_key = keys[1 - passive_index].clone();
        let mut active = endpoint(active_key.clone()).await;
        let mut passive_peer = peer(&active, &["10.42.0.2/32"]);
        passive_peer.connect = ConnectMode::Passive;
        let mut active_peer = peer(&passive, &["10.42.0.1/32"]);
        active_peer.connect = ConnectMode::Active;
        let (p_tx, p_out) = mpsc::channel(16);
        let (p_in, mut p_rx) = mpsc::channel(16);
        let (mtu_tx, mut mtu_rx) = watch::channel(1280);
        let passive_task = tokio::spawn(transport::run(
            passive.clone(),
            vec![passive_peer],
            9000,
            p_out,
            p_in,
            Some(mtu_tx),
        ));

        // Even outbound traffic must not make a passive peer dial.
        let request = ipv4([10, 42, 0, 1], [10, 42, 0, 2], 1280);
        p_tx.send((0, request.clone())).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), active.accept())
                .await
                .is_err(),
            "passive endpoint initiated a connection"
        );

        // Restart the active endpoint with the same identity and a fresh address.
        // The passive transport keeps running with its original address hints.
        for session in 0..2 {
            if session == 1 {
                active = endpoint(active_key.clone()).await;
            }
            let (a_tx, a_out) = mpsc::channel(16);
            let (a_in, mut a_rx) = mpsc::channel(16);
            let active_task = tokio::spawn(transport::run(
                active.clone(),
                vec![active_peer.clone()],
                9000,
                a_out,
                a_in,
                None,
            ));
            wait_mtu(&mut mtu_rx, |mtu| mtu > 1280).await;
            let response = ipv4([10, 42, 0, 2], [10, 42, 0, 1], 1280);
            deliver(&a_tx, &mut p_rx, &response).await;
            deliver(&p_tx, &mut a_rx, &request).await;

            drop(a_tx);
            active_task.await.unwrap().unwrap();
            active.close().await;
            wait_mtu(&mut mtu_rx, |mtu| mtu == 1280).await;
            while p_rx.try_recv().is_ok() {}
        }

        drop(p_tx);
        passive_task.await.unwrap().unwrap();
        passive.close().await;
    }
}

#[tokio::test]
async fn raw_ip_round_trip_fragmentation_and_unknown_peer_rejection() {
    let a = endpoint(SecretKey::from_bytes(&[1; 32])).await;
    let b = endpoint(SecretKey::from_bytes(&[2; 32])).await;
    let ap = peer(&a, &["10.42.0.1/32", "fd42::1/128"]);
    let bp = peer(&b, &["10.42.0.2/32", "fd42::2/128"]);
    let (a_tx, a_out) = mpsc::channel(256);
    let (a_in, mut a_rx) = mpsc::channel(256);
    let (b_tx, b_out) = mpsc::channel(256);
    let (b_in, mut b_rx) = mpsc::channel(256);
    let at = tokio::spawn(transport::run(
        a.clone(),
        vec![bp.clone()],
        9000,
        a_out,
        a_in,
        None,
    ));
    let bt = tokio::spawn(transport::run(b.clone(), vec![ap], 9000, b_out, b_in, None));

    let packet = ipv4([10, 42, 0, 1], [10, 42, 0, 2], 9000);
    deliver(&a_tx, &mut b_rx, &packet).await;
    let response = ipv4([10, 42, 0, 2], [10, 42, 0, 1], 1280);
    deliver(&b_tx, &mut a_rx, &response).await;

    let mut v6 = vec![0; 1280];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&1240u16.to_be_bytes());
    v6[8..24].copy_from_slice(&"fd42::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6[24..40].copy_from_slice(&"fd42::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    deliver(&a_tx, &mut b_rx, &v6.into()).await;

    // Authenticate a third endpoint successfully at TLS, then deny it at miki's allowlist.
    let stranger = endpoint(SecretKey::from_bytes(&[3; 32])).await;
    let conn = stranger.connect(bp.address(), wire::ALPN).await.unwrap();
    for frame in wire::fragment(&packet, 1, conn.max_datagram_size().unwrap()).unwrap() {
        let _ = conn.send_datagram(frame);
    }
    timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("unknown peer was not closed");
    // Drain any legitimate retransmissions from the test sender before testing spoofing.
    while b_rx.try_recv().is_ok() {}
    let spoof = ipv4([192, 0, 2, 1], [10, 42, 0, 2], 1280);
    a_tx.send((0, spoof)).await.unwrap();
    assert!(
        timeout(Duration::from_millis(300), b_rx.recv())
            .await
            .is_err()
    );

    at.abort();
    bt.abort();
    let _ = at.await;
    let _ = bt.await;
    a.close().await;
    b.close().await;
    stranger.close().await;
}

#[tokio::test]
async fn packet_bursts_keep_peer_boundaries_and_fragmented_replies() {
    let a = endpoint(SecretKey::from_bytes(&[11; 32])).await;
    let b = endpoint(SecretKey::from_bytes(&[12; 32])).await;
    let c = endpoint(SecretKey::from_bytes(&[13; 32])).await;
    let mut peers = vec![peer(&b, &["10.42.0.2/32"]), peer(&c, &["10.42.0.3/32"])];
    for peer in &mut peers {
        peer.connect = ConnectMode::Passive;
    }
    let (tx, outgoing) = mpsc::channel(256);
    let (incoming, mut rx) = mpsc::channel(256);
    let transport_task = tokio::spawn(transport::run(
        a.clone(),
        peers,
        9000,
        outgoing,
        incoming,
        None,
    ));
    let mut echo_tasks = tokio::task::JoinSet::new();
    for (index, remote) in [b.clone(), c.clone()].into_iter().enumerate() {
        let conn = remote
            .connect(peer(&a, &[]).address(), wire::ALPN)
            .await
            .unwrap();
        // This announcement is sent after the transport installs the connection.
        let announcement = timeout(Duration::from_secs(3), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wire::announced_mtu(&announcement), Some(9000));
        echo_tasks.spawn(async move {
            let mut assembler = wire::Reassembler::new(9000);
            let mut id = 0;
            while let Ok(frame) = conn.read_datagram().await {
                if let Some(packet) = assembler.push_owned(frame, std::time::Instant::now()) {
                    assert_eq!(&packet[16..20], &[10, 42, 0, index as u8 + 2]);
                    let mut response = packet.to_vec();
                    response[12..16].copy_from_slice(&packet[16..20]);
                    response[16..20].copy_from_slice(&packet[12..16]);
                    id += 1;
                    let frames =
                        wire::fragment(&response, id, conn.max_datagram_size().unwrap()).unwrap();
                    conn.send_many_datagrams(&frames).unwrap();
                }
            }
        });
    }
    // Consecutive groups and alternating destinations cover flushes within and between batches.
    let requests: Vec<_> = (0..96usize)
        .map(|tag| {
            let peer = if tag < 64 { tag / 32 } else { tag % 2 };
            let mut packet = ipv4(
                [10, 42, 0, 1],
                [10, 42, 0, peer as u8 + 2],
                [1280, 3000, 9000][tag % 3],
            )
            .to_vec();
            packet[20..24].copy_from_slice(&(tag as u32).to_be_bytes());
            (peer, Bytes::from(packet))
        })
        .collect();
    let mut seen = [false; 96];
    timeout(Duration::from_secs(10), async {
        let mut retry = interval(Duration::from_millis(200));
        while seen.contains(&false) {
            tokio::select! {
                _ = retry.tick() => {
                    for (tag, packet) in requests.iter().enumerate() {
                        if !seen[tag] { tx.send(packet.clone()).await.unwrap(); }
                    }
                    // Invalid route labels must not cross peers or poison a pending batch.
                    tx.send((1, requests[0].1.clone())).await.unwrap();
                    tx.send((usize::MAX, requests[0].1.clone())).await.unwrap();
                }
                packet = rx.recv() => {
                    let (peer, response) = packet.unwrap();
                    let tag = u32::from_be_bytes(response[20..24].try_into().unwrap()) as usize;
                    let (expected_peer, request) = &requests[tag];
                    assert_eq!(peer, *expected_peer);
                    let mut expected = request.to_vec();
                    expected[12..16].copy_from_slice(&request[16..20]);
                    expected[16..20].copy_from_slice(&request[12..16]);
                    assert_eq!(response.as_ref(), expected);
                    seen[tag] = true;
                }
                result = echo_tasks.join_next() => panic!("echo task stopped: {result:?}"),
            }
        }
    })
    .await
    .expect("packet burst did not reach both peers");
    drop(tx);
    transport_task.await.unwrap().unwrap();
    echo_tasks.shutdown().await;
    a.close().await;
    b.close().await;
    c.close().await;
}
