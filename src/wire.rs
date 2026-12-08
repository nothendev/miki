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
use bytes::{Buf, BufMut, Bytes, BytesMut};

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
    let mut frames = Vec::new();
    fragment_into(packet, id, max_datagram, &mut frames)?;
    Ok(frames)
}

/// Append frames to reusable batch storage, retaining the wire format of `fragment`.
pub fn fragment_into(
    packet: &[u8],
    id: u64,
    max_datagram: usize,
    frames: &mut Vec<Bytes>,
) -> Result<()> {
    ensure!(
        !packet.is_empty() && packet.len() <= MAX_PACKET,
        "invalid IP packet size"
    );
    ensure!(
        max_datagram > HEADER_LEN,
        "path cannot carry miki datagrams"
    );
    let count = packet.len().div_ceil(max_datagram - HEADER_LEN);
    frames.reserve_exact(count);
    // All fragments share one allocation; splitting the frozen buffer only creates
    // one shared owner, regardless of the number of fragments.
    let mut data = BytesMut::with_capacity(packet.len() + count * HEADER_LEN);
    for (i, chunk) in packet.chunks(max_datagram - HEADER_LEN).enumerate() {
        data.put_u64(id);
        data.put_u16(packet.len() as u16);
        data.put_u16((i * (max_datagram - HEADER_LEN)) as u16);
        data.extend_from_slice(chunk);
    }
    let mut data = data.freeze();
    for _ in 1..count {
        frames.push(data.split_to(max_datagram));
    }
    frames.push(data);
    Ok(())
}

/// `frame` contains HEADER_LEN bytes of headroom followed by a validated packet.
/// The common single-datagram path transfers that allocation without copying.
pub(crate) fn fragment_owned_into(
    mut frame: BytesMut,
    id: u64,
    max_datagram: usize,
    frames: &mut Vec<Bytes>,
) -> Result<()> {
    ensure!(
        frame.len() > HEADER_LEN && frame.len() <= MAX_PACKET + HEADER_LEN,
        "invalid IP packet size"
    );
    ensure!(
        max_datagram > HEADER_LEN,
        "path cannot carry miki datagrams"
    );
    if frame.len() <= max_datagram {
        let total = (frame.len() - HEADER_LEN) as u16;
        frame[..8].copy_from_slice(&id.to_be_bytes());
        frame[8..10].copy_from_slice(&total.to_be_bytes());
        frame[10..12].fill(0);
        frames.push(frame.freeze());
        Ok(())
    } else {
        let total = frame.len() - HEADER_LEN;
        let payload = max_datagram - HEADER_LEN;
        let count = total.div_ceil(payload);
        // Insert the additional headers backwards so unread payload is never
        // overwritten. Reuse the TUN allocation instead of copying to a second one.
        frame.resize(total + count * HEADER_LEN, 0);
        for index in (0..count).rev() {
            let source = HEADER_LEN + index * payload;
            let start = index * max_datagram;
            let length = payload.min(total - index * payload);
            frame.copy_within(source..source + length, start + HEADER_LEN);
            frame[start..start + 8].copy_from_slice(&id.to_be_bytes());
            frame[start + 8..start + 10].copy_from_slice(&(total as u16).to_be_bytes());
            frame[start + 10..start + 12]
                .copy_from_slice(&((index * payload) as u16).to_be_bytes());
        }
        frames.reserve(count);
        let mut frame = frame.freeze();
        for _ in 1..count {
            frames.push(frame.split_to(max_datagram));
        }
        frames.push(frame);
        Ok(())
    }
}

struct Partial {
    data: Vec<u8>,
    seen: Box<[u64]>,
    filled: usize,
    created: Instant,
}

impl Partial {
    fn mask(word: usize, start: usize, end: usize) -> u64 {
        let low = start.saturating_sub(word * 64);
        let high = (end - word * 64).min(64);
        (u64::MAX >> (64 - (high - low))) << low
    }

    /// Verify overlaps before mutating anything, then copy the payload in bulk.
    fn insert(&mut self, offset: usize, payload: &[u8]) -> bool {
        let end = offset + payload.len();
        let words = offset / 64..=(end - 1) / 64;
        let covered: usize = words
            .clone()
            .map(|word| (self.seen[word] & Self::mask(word, offset, end)).count_ones() as usize)
            .sum();
        if covered != 0 {
            for (index, &byte) in payload.iter().enumerate() {
                let at = offset + index;
                if self.seen[at / 64] & (1u64 << (at % 64)) != 0 && self.data[at] != byte {
                    return false;
                }
            }
        }
        self.data[offset..end].copy_from_slice(payload);
        for word in words {
            self.seen[word] |= Self::mask(word, offset, end);
        }
        self.filled += payload.len() - covered;
        true
    }
}

pub struct Reassembler {
    packets: HashMap<u64, Partial>,
    mtu: usize,
    next_expiration: Option<Instant>,
    // Coverage metadata is not handed to the consumer, so it can be recycled
    // immediately even while the completed payload is still queued for TUN.
    coverage: Vec<Box<[u64]>>,
}

enum Assembled {
    Whole,
    Fragmented(Bytes),
}

impl Reassembler {
    pub fn new(mtu: u16) -> Self {
        Self {
            packets: HashMap::new(),
            mtu: usize::from(mtu).min(MAX_PACKET),
            next_expiration: None,
            coverage: Vec::new(),
        }
    }

    pub fn push(&mut self, frame: &[u8], now: Instant) -> Option<Bytes> {
        match self.push_inner(frame, now)? {
            Assembled::Whole => Some(Bytes::copy_from_slice(&frame[HEADER_LEN..])),
            Assembled::Fragmented(packet) => Some(packet),
        }
    }

    /// Keep the received datagram's storage for the common unfragmented case.
    pub fn push_owned(&mut self, mut frame: Bytes, now: Instant) -> Option<Bytes> {
        match self.push_inner(&frame, now)? {
            Assembled::Whole => {
                frame.advance(HEADER_LEN);
                Some(frame)
            }
            Assembled::Fragmented(packet) => Some(packet),
        }
    }

    /// Earliest possible expiration. Removed entries may leave an earlier deadline.
    pub fn next_expiration(&self) -> Option<Instant> {
        self.next_expiration
    }

    pub fn expire(&mut self, now: Instant) {
        if self.next_expiration.is_none_or(|deadline| now < deadline) {
            return;
        }
        let coverage = &mut self.coverage;
        self.packets.retain(|_, p| {
            if now.saturating_duration_since(p.created) < TIMEOUT {
                true
            } else {
                coverage.push(std::mem::take(&mut p.seen));
                false
            }
        });
        self.next_expiration = self.packets.values().map(|p| p.created + TIMEOUT).min();
    }

    fn remove(&mut self, id: u64) -> Option<Partial> {
        let mut packet = self.packets.remove(&id);
        if let Some(packet) = &mut packet {
            self.coverage.push(std::mem::take(&mut packet.seen));
        }
        if self.packets.is_empty() {
            self.next_expiration = None;
        }
        packet
    }

    fn push_inner(&mut self, frame: &[u8], now: Instant) -> Option<Assembled> {
        self.expire(now);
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
            self.remove(id);
            return Some(Assembled::Whole);
        }
        if !self.packets.contains_key(&id) {
            if self.packets.len() >= MAX_INFLIGHT
                && let Some(oldest) = self
                    .packets
                    .iter()
                    .min_by_key(|(_, p)| p.created)
                    .map(|(id, _)| *id)
            {
                self.remove(oldest);
            }
            let deadline = now + TIMEOUT;
            self.next_expiration = Some(
                self.next_expiration
                    .map_or(deadline, |old| old.min(deadline)),
            );
        }
        let packet = self.packets.entry(id).or_insert_with(|| {
            let mut seen = self
                .coverage
                .pop()
                .unwrap_or_else(|| vec![0; self.mtu.div_ceil(64)].into_boxed_slice());
            seen.fill(0);
            Partial {
                data: vec![0; total],
                seen,
                filled: 0,
                created: now,
            }
        });
        if packet.data.len() != total {
            self.remove(id);
            return None;
        }
        // Identical duplicates are harmless. Conflicting overlaps invalidate the packet.
        if !packet.insert(offset, payload) {
            self.remove(id);
            return None;
        }
        if packet.filled == total {
            return self
                .remove(id)
                .map(|p| Assembled::Fragmented(Bytes::from(p.data)));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_framing_matches_existing_wire_format_at_fragment_boundaries() {
        for size in [1usize, 24, 63, 64, 65, 1280, 3000, 9000] {
            let packet: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            for limit in [HEADER_LEN + 1, 24, 1100, 1292, 1400, usize::MAX] {
                let mut buffer =
                    BytesMut::with_capacity(size + size.div_ceil(limit - HEADER_LEN) * HEADER_LEN);
                buffer.resize(HEADER_LEN, 0xff);
                buffer.extend_from_slice(&packet);
                let allocation = buffer.as_ptr();
                let mut frames = Vec::new();
                fragment_owned_into(buffer, u64::MAX, limit, &mut frames).unwrap();
                assert_eq!(frames, fragment(&packet, u64::MAX, limit).unwrap());
                assert_eq!(frames[0].as_ptr(), allocation);
            }
        }
        for length in [0, HEADER_LEN, MAX_PACKET + HEADER_LEN + 1] {
            let mut buffer = BytesMut::new();
            buffer.resize(length, 0);
            assert!(fragment_owned_into(buffer, 1, 1400, &mut Vec::new()).is_err());
        }
        let mut buffer = BytesMut::new();
        buffer.resize(HEADER_LEN + 1, 0);
        assert!(fragment_owned_into(buffer, 1, HEADER_LEN, &mut Vec::new()).is_err());
    }

    #[test]
    fn reassembly_recycles_and_clears_coverage_after_completion_expiry_and_conflicts() {
        let mut assembler = Reassembler::new(9000);
        let now = Instant::now();
        let source = vec![42; 1500];
        let frames = fragment(&source, 1, 1200).unwrap();
        assert!(assembler.push(&frames[0], now).is_none());
        let allocation = assembler.packets[&1].seen.as_ptr();
        assert_eq!(assembler.push(&frames[1], now).unwrap().as_ref(), source);
        assert_eq!(assembler.coverage.len(), 1);

        let frames = fragment(&vec![7; 9000], 2, 1200).unwrap();
        assert!(assembler.push(&frames[0], now).is_none());
        assert_eq!(assembler.packets[&2].seen.as_ptr(), allocation);
        assert_eq!(assembler.packets[&2].filled, 1200 - HEADER_LEN);
        assembler.expire(now + TIMEOUT);
        assert_eq!(assembler.coverage.len(), 1);
        assert!(assembler.packets.is_empty());

        let later = now + TIMEOUT;
        assert!(assembler.push(&frames[0], later).is_none());
        let mut conflict = frames[0].to_vec();
        conflict[HEADER_LEN] ^= 1;
        assert!(assembler.push(&conflict, later).is_none());
        assert_eq!(assembler.coverage.len(), 1);
        assert!(assembler.packets.is_empty());
        for frame in &frames[..frames.len() - 1] {
            assert!(assembler.push(frame, later).is_none());
        }
        assert_eq!(
            assembler
                .push(frames.last().unwrap(), later)
                .unwrap()
                .as_ref(),
            vec![7; 9000]
        );
    }

    #[test]
    fn bitmap_coverage_matches_byte_reference_with_overlaps_and_conflicts() {
        let mut seed = 42u64;
        let mut random = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed as usize
        };
        for total in [1, 63, 64, 65, 127, 128, 129, 1500, 9000] {
            let source: Vec<_> = (0..total).map(|i| (i % 251) as u8).collect();
            let mut partial = Partial {
                data: vec![0; total],
                seen: vec![0; total.div_ceil(64)].into_boxed_slice(),
                filled: 0,
                created: Instant::now(),
            };
            let mut expected = vec![0; total];
            let mut seen = vec![false; total];
            for iteration in 0..256 {
                let start = random() % total;
                let end = start + 1 + random() % (total - start);
                let mut payload = source[start..end].to_vec();
                if iteration % 7 == 0 {
                    payload[0] ^= 0xff;
                }
                let valid = payload
                    .iter()
                    .enumerate()
                    .all(|(index, &byte)| !seen[start + index] || expected[start + index] == byte);
                assert_eq!(partial.insert(start, &payload), valid);
                if valid {
                    expected[start..end].copy_from_slice(&payload);
                    seen[start..end].fill(true);
                }
                assert_eq!(partial.data, expected);
                assert_eq!(partial.filled, seen.iter().filter(|&&seen| seen).count());
            }
            assert_eq!(partial.seen.len(), total.div_ceil(64));
        }
    }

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

    #[test]
    fn owned_complete_packets_reuse_storage_and_validate_lengths() {
        let frame = fragment(&[7; 1280], 1, 1400).unwrap().remove(0);
        let payload = frame[HEADER_LEN..].as_ptr();
        let mut r = Reassembler::new(1280);
        let packet = r.push_owned(frame, Instant::now()).unwrap();
        assert_eq!(packet.as_ptr(), payload);
        assert_eq!(packet.as_ref(), &[7; 1280]);
        let oversize = fragment(&[7; 1281], 2, 1400).unwrap().remove(0);
        assert!(r.push_owned(oversize, Instant::now()).is_none());
        assert!(
            r.push_owned(mtu_announcement(1280), Instant::now())
                .is_none()
        );
    }

    #[test]
    fn partial_overlaps_only_count_new_bytes_and_conflicts_discard_everything() {
        fn frame(offset: u16, payload: &[u8]) -> Bytes {
            let mut frame = BytesMut::new();
            frame.put_u64(1);
            frame.put_u16(8);
            frame.put_u16(offset);
            frame.extend_from_slice(payload);
            frame.freeze()
        }
        let now = Instant::now();
        let mut r = Reassembler::new(1280);
        assert!(r.push_owned(frame(2, b"cdef"), now).is_none());
        assert!(r.push_owned(frame(0, b"abcd"), now).is_none());
        assert!(r.push_owned(frame(1, b"bcde"), now).is_none());
        assert_eq!(
            r.push_owned(frame(4, b"efgh"), now).unwrap(),
            &b"abcdefgh"[..]
        );
        assert_eq!(r.next_expiration(), None);

        assert!(r.push_owned(frame(2, b"cdef"), now).is_none());
        assert!(r.push_owned(frame(0, b"abXd"), now).is_none());
        assert!(r.packets.is_empty());
        assert_eq!(r.next_expiration(), None);
    }

    #[test]
    fn expiration_tracks_staggered_packets_and_does_not_extend_on_duplicates() {
        let now = Instant::now();
        let first = fragment(&[1; 1280], 1, 1100).unwrap();
        let second = fragment(&[2; 1280], 2, 1100).unwrap();
        let mut r = Reassembler::new(1280);
        r.push(&first[0], now);
        r.push(&second[0], now + Duration::from_secs(1));
        r.push(&first[0], now + Duration::from_secs(4));
        assert_eq!(r.next_expiration(), Some(now + TIMEOUT));
        r.expire(now + TIMEOUT - Duration::from_nanos(1));
        assert_eq!(r.packets.len(), 2);
        r.expire(now + TIMEOUT);
        assert!(!r.packets.contains_key(&1));
        assert_eq!(
            r.next_expiration(),
            Some(now + TIMEOUT + Duration::from_secs(1))
        );
        assert_eq!(
            r.push(&second[1], now + TIMEOUT).unwrap().as_ref(),
            &[2; 1280]
        );
        assert_eq!(r.next_expiration(), None);
        // The expired first fragment cannot complete a packet when its tail arrives.
        assert!(r.push(&first[1], now + TIMEOUT).is_none());
        r.expire(now + TIMEOUT * 2);
        assert!(r.packets.is_empty());
        assert_eq!(r.next_expiration(), None);
    }

    #[test]
    fn reusable_fragment_batches_preserve_packet_boundaries() {
        let mut frames = fragment(&[1; 1280], 1, 1400).unwrap();
        fragment_into(&[2; 3000], 2, 1100, &mut frames).unwrap();
        let mut r = Reassembler::new(9000);
        let packets: Vec<_> = frames
            .into_iter()
            .filter_map(|f| r.push_owned(f, Instant::now()))
            .collect();
        assert_eq!(
            packets,
            [Bytes::from(vec![1; 1280]), Bytes::from(vec![2; 3000])]
        );
    }

    #[test]
    fn fragmentation_handles_one_byte_payloads_and_exact_boundaries() {
        for (size, limit) in [
            (1280usize, HEADER_LEN + 1),
            (24, 24),
            (25, 24),
            (9000, usize::MAX),
        ] {
            let packet: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            let frames = fragment(&packet, u64::MAX, limit).unwrap();
            assert_eq!(frames.len(), size.div_ceil(limit - HEADER_LEN));
            let count = frames.len();
            let mut r = Reassembler::new(9000);
            for (i, frame) in frames.into_iter().enumerate() {
                assert!(frame.len() <= limit);
                let result = r.push_owned(frame, Instant::now());
                if i + 1 == count {
                    assert_eq!(result.unwrap().as_ref(), packet);
                } else {
                    assert!(result.is_none());
                }
            }
        }
    }
}
