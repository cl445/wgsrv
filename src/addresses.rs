use ipnetwork::{Ipv4Network, Ipv6Network};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SERVER_INDEX: u32 = 1;
pub const FIRST_PEER_INDEX: u32 = 2;

pub fn nth_ipv4(network: Ipv4Network, index: u32) -> Option<Ipv4Addr> {
    network.nth(index)
}

pub fn nth_ipv6(network: Ipv6Network, index: u32) -> Option<Ipv6Addr> {
    let index = u128::from(index);
    (index < network.size()).then(|| Ipv6Addr::from(u128::from(network.network()) + index))
}

pub fn last_peer_index(ipv4: Ipv4Network, ipv6: Ipv6Network) -> u32 {
    let last_ipv4 = ipv4.size().saturating_sub(2);
    let last_ipv6 = u32::try_from(ipv6.size().saturating_sub(1)).unwrap_or(u32::MAX);
    last_ipv4.min(last_ipv6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gets_indexed_addresses() {
        assert_eq!(
            nth_ipv4("10.0.0.0/24".parse().unwrap(), 42),
            Some("10.0.0.42".parse().unwrap())
        );
        assert_eq!(
            nth_ipv6("fd00::/120".parse().unwrap(), 42),
            Some("fd00::2a".parse().unwrap())
        );
    }

    #[test]
    fn rejects_out_of_range_index() {
        assert_eq!(nth_ipv4("192.0.2.0/31".parse().unwrap(), 2), None);
        assert_eq!(nth_ipv6("fd00::/127".parse().unwrap(), 2), None);
    }

    #[test]
    fn excludes_ipv4_broadcast_address() {
        assert_eq!(
            last_peer_index("10.0.0.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()),
            254
        );
    }

    #[test]
    fn limits_by_smaller_ipv6_network() {
        assert_eq!(
            last_peer_index(
                "10.0.0.0/24".parse().unwrap(),
                "fd00::/124".parse().unwrap()
            ),
            15
        );
    }
}
