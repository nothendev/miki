//! Interface MTU policy, independent of the TUN and Iroh implementations.
use crate::wire::{HEADER_LEN, MIN_MTU};

/// A connected peer's current datagram payload limit and advertised IP receive limit.
#[derive(Debug, Clone, Copy)]
pub struct PeerMtu {
    pub max_datagram: usize,
    pub receive_limit: Option<u16>,
}

/// One TUN serves all peers, so use the most restrictive live path. Unknown peer
/// limits and an empty connection set use the IPv6-safe startup MTU. Fragmentation
/// remains necessary if the outer path cannot carry 1280 bytes plus our header.
pub fn recommended(ceiling: u16, peers: impl IntoIterator<Item = PeerMtu>) -> u16 {
    peers
        .into_iter()
        .map(|peer| {
            (peer
                .max_datagram
                .saturating_sub(HEADER_LEN)
                .clamp(usize::from(MIN_MTU), usize::from(ceiling)) as u16)
                .min(peer.receive_limit.unwrap_or(MIN_MTU))
        })
        .min()
        .unwrap_or(MIN_MTU)
        .min(ceiling)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(max_datagram: usize, receive_limit: Option<u16>) -> PeerMtu {
        PeerMtu {
            max_datagram,
            receive_limit,
        }
    }

    #[test]
    fn tracks_decreases_increases_and_disconnected_paths() {
        assert_eq!(recommended(9000, []), 1280);
        assert_eq!(recommended(9000, [path(1472, None)]), 1280);
        assert_eq!(recommended(9000, [path(1472, Some(9000))]), 1460);
        assert_eq!(
            recommended(9000, [path(1472, Some(9000)), path(1372, Some(9000))]),
            1360
        );
        // Removing a small path allows the interface to grow again.
        assert_eq!(recommended(9000, [path(1472, Some(9000))]), 1460);
        assert_eq!(recommended(9000, [path(1312, Some(9000))]), 1300);
        assert_eq!(recommended(9000, [path(1472, Some(9000))]), 1460);
    }

    #[test]
    fn respects_peer_limit_local_ceiling_and_ipv6_floor() {
        assert_eq!(recommended(1500, [path(9000, Some(9000))]), 1500);
        assert_eq!(recommended(9000, [path(9000, Some(1400))]), 1400);
        assert_eq!(recommended(9000, [path(1200, Some(9000))]), 1280);
        assert_eq!(recommended(1280, [path(1500, Some(9000))]), 1280);
        assert_eq!(recommended(9000, [path(0, None)]), 1280);
    }
}
