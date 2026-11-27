//! ALPN /miki/ip/1: each QUIC datagram contains a 12-byte header followed by IP bytes.
//! Header fields, all big endian: packet id (u64), total length (u16), offset (u16).
//! Packets are unreliable and unordered; fragmentation never introduces retransmission.
//! A header-only datagram with id=0 and total=0 announces the IP receive limit in
//! the offset field. Older implementations safely ignore these control datagrams.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use bytes::{BufMut, Bytes, BytesMut};

pub const ALPN: &[u8] = b"/miki/ip/1";
pub const HEADER_LEN: usize = 12;
pub const MAX_PACKET: usize = 9000;
pub const MIN_MTU: u16 = 1280;
const MAX_INFLIGHT: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(5);

pub fn mtu_announcement(mtu: u16) -> Bytes {
    let mut frame = BytesMut::with_capacity(HEADER_LEN);
    frame.put_u64(0);
    frame.put_u16(0);
    frame.put_u16(mtu);
    frame.freeze()
}

pub fn announced_mtu(frame: &[u8]) -> Option<u16> {
    if frame.len() != HEADER_LEN || frame[..10] != [0; 10] {
        return None;
    }
    let mtu = u16::from_be_bytes([frame[10], frame[11]]);
    (MIN_MTU..=MAX_PACKET as u16).contains(&mtu).then_some(mtu)
}

pub fn fragment(packet: &[u8], id: u64, max_datagram: usize) -> Result<Vec<Bytes>> {
    ensure!(
        !packet.is_empty() && packet.len() <= MAX_PACKET,
        "invalid IP packet size"
    );
    ensure!(
        max_datagram > HEADER_LEN,
        "path cannot carry miki datagrams"
    );
    Ok(packet
        .chunks(max_datagram - HEADER_LEN)
        .enumerate()
        .map(|(i, chunk)| {
            let mut frame = BytesMut::with_capacity(HEADER_LEN + chunk.len());
            frame.put_u64(id);
            frame.put_u16(packet.len() as u16);
            frame.put_u16((i * (max_datagram - HEADER_LEN)) as u16);
            frame.extend_from_slice(chunk);
            frame.freeze()
        })
        .collect())
}

struct Partial {
    data: Vec<u8>,
    seen: Vec<bool>,
    filled: usize,
    created: Instant,
}

pub struct Reassembler {
    packets: HashMap<u64, Partial>,
    mtu: usize,
}

impl Reassembler {
    pub fn new(mtu: u16) -> Self {
        Self {
            packets: HashMap::new(),
            mtu: usize::from(mtu).min(MAX_PACKET),
        }
    }

    pub fn push(&mut self, frame: &[u8], now: Instant) -> Option<Bytes> {
        self.packets
            .retain(|_, p| now.saturating_duration_since(p.created) < TIMEOUT);
        if frame.len() <= HEADER_LEN {
            return None;
        }
        let id = u64::from_be_bytes(frame[..8].try_into().ok()?);
        let total = usize::from(u16::from_be_bytes(frame[8..10].try_into().ok()?));
        let offset = usize::from(u16::from_be_bytes(frame[10..12].try_into().ok()?));
        let payload = &frame[HEADER_LEN..];
        if total == 0 || total > self.mtu || offset + payload.len() > total {
            return None;
        }
        if offset == 0 && payload.len() == total {
            self.packets.remove(&id);
            return Some(Bytes::copy_from_slice(payload));
        }
        if !self.packets.contains_key(&id)
            && self.packets.len() >= MAX_INFLIGHT
            && let Some(oldest) = self
                .packets
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(id, _)| *id)
        {
            self.packets.remove(&oldest);
        }
        let packet = self.packets.entry(id).or_insert_with(|| Partial {
            data: vec![0; total],
            seen: vec![false; total],
            filled: 0,
            created: now,
        });
        if packet.data.len() != total {
            self.packets.remove(&id);
            return None;
        }
        // Identical duplicates are harmless. Conflicting overlaps invalidate the packet.
        for (i, byte) in payload.iter().enumerate() {
            let at = offset + i;
            if packet.seen[at] && packet.data[at] != *byte {
                self.packets.remove(&id);
                return None;
            }
        }
        for (i, byte) in payload.iter().enumerate() {
            let at = offset + i;
            if !packet.seen[at] {
                packet.seen[at] = true;
                packet.data[at] = *byte;
                packet.filled += 1;
            }
        }
        if packet.filled == total {
            return self.packets.remove(&id).map(|p| Bytes::from(p.data));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_control_is_validated_and_never_delivered_as_ip() {
        for mtu in [1280, 1500, 9000] {
            let frame = mtu_announcement(mtu);
            assert_eq!(announced_mtu(&frame), Some(mtu));
            assert!(
                Reassembler::new(9000)
                    .push(&frame, Instant::now())
                    .is_none()
            );
        }
        for mtu in [0, 1279, 9001, u16::MAX] {
            assert_eq!(announced_mtu(&mtu_announcement(mtu)), None);
        }
        let mut frame = mtu_announcement(1500).to_vec();
        frame[0] = 1;
        assert_eq!(announced_mtu(&frame), None);
        assert_eq!(announced_mtu(&frame[..11]), None);
        frame[0] = 0;
        frame.push(0);
        assert_eq!(announced_mtu(&frame), None);
    }

    #[test]
    fn reorders_fragments_and_ignores_duplicates() {
        let packet: Vec<_> = (0..9000).map(|i| (i % 251) as u8).collect();
        let frames = fragment(&packet, 42, 1100).unwrap();
        assert!(frames.iter().all(|f| f.len() <= 1100));
        let now = Instant::now();
        let mut reassembler = Reassembler::new(9000);
        for f in frames[1..].iter().rev() {
            assert!(reassembler.push(f, now).is_none());
            assert!(reassembler.push(f, now).is_none());
        }
        assert_eq!(reassembler.push(&frames[0], now).unwrap().as_ref(), &packet);
        assert!(reassembler.packets.is_empty());
    }

    #[test]
    fn rejects_conflicts_and_bounds_memory_and_lifetime() {
        let now = Instant::now();
        let frames = fragment(&[1; 1280], 1, 1100).unwrap();
        let mut r = Reassembler::new(1280);
        assert!(r.push(&frames[0], now).is_none());
        let mut conflict = frames[0].to_vec();
        conflict[HEADER_LEN] = 2;
        assert!(r.push(&conflict, now).is_none());
        assert!(r.packets.is_empty());
        for id in 0..100 {
            r.push(&fragment(&[1; 1280], id, 1100).unwrap()[0], now);
        }
        assert_eq!(r.packets.len(), MAX_INFLIGHT);
        r.push(&[], now + TIMEOUT);
        assert!(r.packets.is_empty());
        assert!(
            r.push(&fragment(&[1; 1281], 1, 1100).unwrap()[0], now)
                .is_none()
        );
        for len in 0..=HEADER_LEN {
            assert!(r.push(&vec![0; len], now).is_none());
        }
        assert!(fragment(&[0; 1280], 0, HEADER_LEN).is_err());
    }

    #[test]
    fn missing_fragment_never_delivers_partial_ip() {
        let frames = fragment(&[7; 3000], 5, 1100).unwrap();
        let mut r = Reassembler::new(9000);
        assert!(r.push(&frames[0], Instant::now()).is_none());
        assert!(r.push(&frames[2], Instant::now()).is_none());
    }
}
