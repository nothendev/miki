use std::net::IpAddr;

use ipnet::IpNet;

use crate::{config::Peer, packet};

#[derive(Debug, Clone, Default)]
pub struct Routes {
    v4: PrefixTree,
    v6: PrefixTree,
}

/// A compressed binary trie. Each branch skips bits shared by all its descendants,
/// so lookup depends on address width rather than the number of allowed prefixes.
#[derive(Debug, Clone, Default)]
struct PrefixTree {
    nodes: Vec<Node>,
    root: Option<usize>,
}

#[derive(Debug, Clone)]
struct Node {
    prefix: u128,
    length: u8,
    peer: Option<usize>,
    children: [Option<usize>; 2],
}

fn mask(length: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0)
}

fn branch(address: u128, length: u8) -> usize {
    ((address >> (127 - length)) & 1) as usize
}

impl PrefixTree {
    fn insert(&mut self, root: Option<usize>, prefix: u128, length: u8, peer: usize) -> usize {
        let Some(index) = root else {
            let index = self.nodes.len();
            self.nodes.push(Node {
                prefix,
                length,
                peer: Some(peer),
                children: [None; 2],
            });
            return index;
        };
        let node = &self.nodes[index];
        let shared = ((prefix ^ node.prefix).leading_zeros() as u8)
            .min(length)
            .min(node.length);
        if shared < node.length {
            let mut children = [None; 2];
            children[branch(node.prefix, shared)] = Some(index);
            if length > shared {
                children[branch(prefix, shared)] = Some(self.insert(None, prefix, length, peer));
            }
            let parent = self.nodes.len();
            self.nodes.push(Node {
                prefix: prefix & mask(shared),
                length: shared,
                peer: (length == shared).then_some(peer),
                children,
            });
            parent
        } else {
            if length == node.length {
                // Validation rejects duplicates; keep the first entry if used independently.
                self.nodes[index].peer.get_or_insert(peer);
            } else {
                let side = branch(prefix, node.length);
                let child = self.insert(node.children[side], prefix, length, peer);
                self.nodes[index].children[side] = Some(child);
            }
            index
        }
    }

    fn lookup(&self, address: u128) -> Option<usize> {
        let mut next = self.root;
        let mut best = None;
        while let Some(index) = next {
            let node = &self.nodes[index];
            if address & mask(node.length) != node.prefix {
                break;
            }
            best = node.peer.or(best);
            if node.length == 128 {
                break;
            }
            next = node.children[branch(address, node.length)];
        }
        best
    }
}

impl Routes {
    pub fn new(peers: &[Peer]) -> Self {
        Self::from_entries(
            peers
                .iter()
                .enumerate()
                .flat_map(|(i, peer)| peer.allowed_ips.iter().map(move |p| (*p, i))),
        )
    }

    fn from_entries(entries: impl IntoIterator<Item = (IpNet, usize)>) -> Self {
        let mut routes = Self::default();
        for (prefix, peer) in entries {
            let (tree, address) = match prefix {
                IpNet::V4(net) => (&mut routes.v4, u128::from(u32::from(net.network())) << 96),
                IpNet::V6(net) => (&mut routes.v6, u128::from(net.network())),
            };
            tree.root = Some(tree.insert(tree.root, address, prefix.prefix_len(), peer));
        }
        routes
    }

    pub fn lookup(&self, address: IpAddr) -> Option<usize> {
        match address {
            IpAddr::V4(address) => self.v4.lookup(u128::from(u32::from(address)) << 96),
            IpAddr::V6(address) => self.v6.lookup(u128::from(address)),
        }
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
        let routes = Routes::from_entries([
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

    #[test]
    fn trie_matches_linear_lookup_for_both_families_and_insertion_orders() {
        let mut entries = vec![
            ("0.0.0.0/0".parse().unwrap(), 0),
            ("::/0".parse().unwrap(), 1),
            ("10.0.0.1/32".parse().unwrap(), 2),
            ("::1/128".parse().unwrap(), 3),
        ];
        let mut state = 42u128;
        let mut random = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state
        };
        // Include every prefix length, host routes, and overlapping broad prefixes.
        for length in 0..=128 {
            entries.push((
                IpNet::new(std::net::Ipv6Addr::from(random()).into(), length)
                    .unwrap()
                    .trunc(),
                entries.len(),
            ));
            if length <= 32 {
                entries.push((
                    IpNet::new(std::net::Ipv4Addr::from(random() as u32).into(), length)
                        .unwrap()
                        .trunc(),
                    entries.len(),
                ));
            }
        }
        for reverse in [false, true] {
            if reverse {
                entries.reverse();
            }
            let routes = Routes::from_entries(entries.iter().copied());
            let mut sorted = entries.clone();
            sorted.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.prefix_len()));
            let expected = |address| {
                sorted
                    .iter()
                    .find(|(net, _)| net.contains(&address))
                    .map(|(_, peer)| *peer)
            };
            for address in entries
                .iter()
                .map(|(net, _)| net.addr())
                .chain((0..5000).flat_map(|_| {
                    let bits = random();
                    [
                        IpAddr::V4(std::net::Ipv4Addr::from(bits as u32)),
                        IpAddr::V6(std::net::Ipv6Addr::from(bits)),
                    ]
                }))
            {
                assert_eq!(routes.lookup(address), expected(address), "{address}");
            }
        }
        assert_eq!(Routes::default().lookup("::1".parse().unwrap()), None);
    }
}
