use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Bytes, BytesMut};

use crate::{routing::Routes, transport::Packet, wire};

/// Private handoff types: packet contents and their route cannot change after
/// validation. Public tuple-based APIs still validate at their own boundary.
pub(crate) struct OutboundPacket {
    peer: usize,
    storage: OutboundStorage,
}

enum OutboundStorage {
    Framed(BytesMut),
    Raw(Bytes),
}

impl OutboundPacket {
    /// Read one extra byte so a truncated oversize TUN packet is still rejected.
    /// Spare capacity accommodates a second framing header without reallocating.
    #[cfg(any(not(windows), test))]
    pub(crate) fn read_buffer(mtu: u16) -> BytesMut {
        let length = wire::HEADER_LEN + usize::from(mtu) + 1;
        let mut buffer = BytesMut::with_capacity(length + wire::HEADER_LEN);
        buffer.resize(length, 0);
        buffer
    }

    /// On failure the read buffer remains reusable; on success its allocation
    /// follows the packet through the channel and into QUIC.
    #[cfg(any(not(windows), test))]
    pub(crate) fn take_read_buffer(
        buffer: &mut BytesMut,
        size: usize,
        routes: &Routes,
        mtu: u16,
    ) -> Option<Self> {
        if size > usize::from(mtu) {
            return None;
        }
        let peer = routes.destination(buffer.get(wire::HEADER_LEN..wire::HEADER_LEN + size)?)?;
        let mut frame = std::mem::take(buffer);
        frame.truncate(wire::HEADER_LEN + size);
        Some(Self {
            peer,
            storage: OutboundStorage::Framed(frame),
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn new(packet: &[u8], routes: &Routes, mtu: u16) -> Option<Self> {
        if packet.len() > usize::from(mtu) {
            return None;
        }
        let peer = routes.destination(packet)?;
        let mut frame = BytesMut::with_capacity(2 * wire::HEADER_LEN + packet.len());
        frame.resize(wire::HEADER_LEN, 0);
        frame.extend_from_slice(packet);
        Some(Self {
            peer,
            storage: OutboundStorage::Framed(frame),
        })
    }

    pub(crate) fn peer(&self) -> usize {
        self.peer
    }

    pub(crate) fn len(&self) -> usize {
        match &self.storage {
            OutboundStorage::Framed(frame) => frame.len() - wire::HEADER_LEN,
            OutboundStorage::Raw(packet) => packet.len(),
        }
    }

    pub(crate) fn into_frames(
        self,
        id: u64,
        max_datagram: usize,
        frames: &mut Vec<Bytes>,
    ) -> anyhow::Result<()> {
        match self.storage {
            OutboundStorage::Framed(frame) => {
                wire::fragment_owned_into(frame, id, max_datagram, frames)
            }
            OutboundStorage::Raw(packet) => wire::fragment_into(&packet, id, max_datagram, frames),
        }
    }
}

pub(crate) trait Outbound: Send + 'static {
    fn validate(self, routes: &Routes, mtu: u16) -> Option<OutboundPacket>;
}

impl Outbound for OutboundPacket {
    fn validate(self, _routes: &Routes, _mtu: u16) -> Option<Self> {
        Some(self)
    }
}

impl Outbound for Packet {
    fn validate(self, routes: &Routes, mtu: u16) -> Option<OutboundPacket> {
        if self.1.len() > usize::from(mtu) || routes.destination(&self.1) != Some(self.0) {
            return None;
        }
        Some(OutboundPacket {
            peer: self.0,
            storage: OutboundStorage::Raw(self.1),
        })
    }
}

impl From<OutboundPacket> for Packet {
    fn from(packet: OutboundPacket) -> Self {
        let payload = match packet.storage {
            OutboundStorage::Framed(frame) => frame.freeze().slice(wire::HEADER_LEN..),
            OutboundStorage::Raw(packet) => packet,
        };
        (packet.peer, payload)
    }
}

pub(crate) struct InboundPacket {
    peer: usize,
    packet: Bytes,
}

impl InboundPacket {
    pub(crate) fn new(peer: usize, packet: Bytes, routes: &Routes, mtu: u16) -> Option<Self> {
        (packet.len() <= usize::from(mtu) && routes.permits_source(peer, &packet))
            .then_some(Self { peer, packet })
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        self.packet
    }
}

pub(crate) trait Inbound: Send + 'static {
    fn validate(self, routes: &Routes, mtu: u16) -> Option<InboundPacket>;
}

impl Inbound for InboundPacket {
    fn validate(self, _routes: &Routes, _mtu: u16) -> Option<Self> {
        Some(self)
    }
}

impl Inbound for Packet {
    fn validate(self, routes: &Routes, mtu: u16) -> Option<InboundPacket> {
        InboundPacket::new(self.0, self.1, routes, mtu)
    }
}

impl From<InboundPacket> for Packet {
    fn from(packet: InboundPacket) -> Self {
        (packet.peer, packet.packet)
    }
}

/// Parse a complete L3 packet, rejecting truncation, trailing data and IPv6 jumbograms.
/// Fragmented IPv4 packets and IPv6 extension headers retain their ordinary IP semantics.
pub fn addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || header_len > packet.len() || total != packet.len() {
                return None;
            }
            Some((
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
            ))
        }
        6 if packet.len() >= 40 => {
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload + 40 != packet.len() {
                return None;
            }
            Some((
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn ipv4(src: [u8; 4], dst: [u8; 4], size: usize) -> Vec<u8> {
    let mut packet = vec![0; size];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 253;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    let sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    let checksum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> Routes {
        let config: crate::config::Config = toml::from_str(&format!(
            "secret_key_file = 'unused.key'\n[interface]\naddresses = ['10.0.0.1/32']\n[[peers]]\nname = 'remote'\nendpoint_id = '{}'\nallowed_ips = ['10.0.0.2/32']\n",
            iroh::SecretKey::from_bytes(&[1; 32]).public(),
        )).unwrap();
        Routes::new(&config.peers)
    }

    #[test]
    fn outbound_ownership_preserves_headroom_without_a_framing_copy() {
        let routes = routes();
        let mut source = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1280);
        let packet = OutboundPacket::new(&source, &routes, 1280).unwrap();
        assert_eq!(packet.peer(), 0);
        let OutboundStorage::Framed(frame) = &packet.storage else {
            panic!("missing headroom")
        };
        let allocation = frame.as_ptr();
        source[20] = 42;
        let mut frames = Vec::new();
        packet.into_frames(7, 1400, &mut frames).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].as_ptr(), allocation);
        let received = wire::Reassembler::new(1280)
            .push_owned(frames.pop().unwrap(), std::time::Instant::now())
            .unwrap();
        source[20] = 0;
        assert_eq!(received.as_ref(), source);
    }

    #[test]
    fn tun_buffer_moves_into_fragments_and_failed_validation_keeps_it_reusable() {
        let routes = routes();
        let mut buffer = OutboundPacket::read_buffer(1500);
        let allocation = buffer.as_ptr();
        assert!(OutboundPacket::take_read_buffer(&mut buffer, 1501, &routes, 1500).is_none());
        assert!(OutboundPacket::take_read_buffer(&mut buffer, 40, &routes, 1500).is_none());
        assert_eq!(buffer.as_ptr(), allocation);

        let source = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1500);
        buffer[wire::HEADER_LEN..wire::HEADER_LEN + source.len()].copy_from_slice(&source);
        let packet = OutboundPacket::take_read_buffer(&mut buffer, 1500, &routes, 1500).unwrap();
        assert!(buffer.is_empty());
        let mut frames = Vec::new();
        packet.into_frames(9, 1200, &mut frames).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].as_ptr(), allocation);
        assert_eq!(frames, wire::fragment(&source, 9, 1200).unwrap());
    }

    #[test]
    fn public_packets_require_valid_routes_sources_sizes_and_peer_labels() {
        let routes = routes();
        let outbound: Bytes = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1280).into();
        assert!(Outbound::validate((0, outbound.clone()), &routes, 1280).is_some());
        assert!(Outbound::validate((1, outbound.clone()), &routes, 1280).is_none());
        assert!(Outbound::validate((usize::MAX, outbound.clone()), &routes, 1280).is_none());
        assert!(OutboundPacket::new(&outbound, &routes, 1279).is_none());
        assert!(Outbound::validate((0, outbound.slice(..1279)), &routes, 1280).is_none());
        assert!(OutboundPacket::new(&[0; 40], &routes, 1280).is_none());
        let inbound: Bytes = ipv4([10, 0, 0, 2], [10, 0, 0, 1], 1280).into();
        assert!(Inbound::validate((0, inbound.clone()), &routes, 1280).is_some());
        assert!(Inbound::validate((1, inbound.clone()), &routes, 1280).is_none());
        assert!(Inbound::validate((0, inbound), &routes, 1279).is_none());
        assert!(Inbound::validate((0, outbound), &routes, 1280).is_none());
    }

    #[test]
    fn parses_ip_and_rejects_malformed_lengths() {
        let p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1280);
        assert_eq!(
            addresses(&p).unwrap().1,
            "10.0.0.2".parse::<IpAddr>().unwrap()
        );
        assert!(addresses(&p[..1279]).is_none());
        let mut bad = p.clone();
        bad[0] = 0x44;
        assert!(addresses(&bad).is_none());
        let mut v6 = vec![0; 40];
        v6[0] = 0x60;
        v6[23] = 1;
        v6[39] = 2;
        assert_eq!(
            addresses(&v6).unwrap(),
            ("::1".parse().unwrap(), "::2".parse().unwrap())
        );
        v6.push(0);
        assert!(addresses(&v6).is_none());
        for length in 0..20 {
            assert!(addresses(&p[..length]).is_none());
        }
    }
}
