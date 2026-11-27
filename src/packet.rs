use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
