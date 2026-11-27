use std::net::IpAddr;

use ipnet::IpNet;

use crate::{config::Peer, packet};

#[derive(Debug, Clone)]
pub struct Routes(Vec<(IpNet, usize)>);

impl Routes {
    pub fn new(peers: &[Peer]) -> Self {
        let mut entries: Vec<_> = peers
            .iter()
            .enumerate()
            .flat_map(|(i, peer)| peer.allowed_ips.iter().map(move |p| (*p, i)))
            .collect();
        entries.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.prefix_len()));
        Self(entries)
    }

    pub fn lookup(&self, address: IpAddr) -> Option<usize> {
        self.0
            .iter()
            .find(|(prefix, _)| prefix.contains(&address))
            .map(|(_, index)| *index)
    }

    pub fn destination(&self, packet: &[u8]) -> Option<usize> {
        self.lookup(packet::addresses(packet)?.1)
    }

    pub fn permits_source(&self, peer: usize, packet: &[u8]) -> bool {
        packet::addresses(packet).is_some_and(|(source, _)| self.lookup(source) == Some(peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_routing_also_prevents_source_spoofing() {
        let routes = Routes(vec![
            ("10.0.0.2/32".parse().unwrap(), 1),
            ("10.0.0.0/24".parse().unwrap(), 0),
            ("fd42::/64".parse().unwrap(), 2),
        ]);
        let p = packet::ipv4([10, 0, 0, 2], [10, 0, 0, 3], 20);
        assert_eq!(routes.destination(&p), Some(0));
        assert!(routes.permits_source(1, &p));
        assert!(!routes.permits_source(0, &p));
        assert_eq!(routes.lookup("fd42::1".parse().unwrap()), Some(2));
        assert_eq!(routes.lookup("192.0.2.1".parse().unwrap()), None);
        assert!(!routes.permits_source(0, &[0; 40]));
    }
}
