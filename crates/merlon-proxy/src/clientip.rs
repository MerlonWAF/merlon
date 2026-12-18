// SPDX-License-Identifier: Apache-2.0

//! Working out the real client address behind load balancers.

use std::net::IpAddr;

use merlon_tier1::PrefixSet;

/// Picks the client address.
///
/// `X-Forwarded-For` is only believed when the TCP peer is a trusted proxy. The header
/// is then read from the right: each hop that is itself a trusted proxy is skipped, and
/// the first address that isn't is the client. Anything the client wrote to the left of
/// that is ignored, so a forged `X-Forwarded-For` can't pick the address we rate-limit.
pub fn client_ip(peer: IpAddr, xff: Option<&str>, trusted: &PrefixSet) -> IpAddr {
    if trusted.is_empty() || !trusted.contains(peer) {
        return peer;
    }
    let Some(xff) = xff else { return peer };
    let mut current = peer;
    for part in xff.rsplit(',') {
        let part = part.trim();
        let Some(ip) = parse_hop(part) else {
            // Unparsable hop: we can't vouch for anything left of it.
            return current;
        };
        current = ip;
        if !trusted.contains(ip) {
            return ip;
        }
    }
    current
}

/// Parses `1.2.3.4`, `1.2.3.4:80`, `::1`, `[::1]` or `[::1]:80`.
fn parse_hop(s: &str) -> Option<IpAddr> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
        return Some(sa.ip());
    }
    s.strip_prefix('[')?.split(']').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn trusted() -> PrefixSet {
        PrefixSet::parse("10.0.0.0/8\n192.168.0.1").0
    }

    #[test]
    fn direct_clients_keep_their_address() {
        assert_eq!(
            client_ip(ip("203.0.113.9"), Some("1.2.3.4"), &trusted()),
            ip("203.0.113.9")
        );
        assert_eq!(
            client_ip(ip("203.0.113.9"), Some("1.2.3.4"), &PrefixSet::default()),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn trusted_peer_uses_the_forwarded_address() {
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some("198.51.100.7"), &trusted()),
            ip("198.51.100.7")
        );
        assert_eq!(client_ip(ip("10.0.0.5"), None, &trusted()), ip("10.0.0.5"));
    }

    #[test]
    fn forged_left_hand_entries_are_ignored() {
        // The client claims to be 9.9.9.9; the edge proxy (10.0.0.9) saw 198.51.100.7.
        let got = client_ip(
            ip("10.0.0.5"),
            Some("9.9.9.9, 198.51.100.7, 10.0.0.9"),
            &trusted(),
        );
        assert_eq!(got, ip("198.51.100.7"));
    }

    #[test]
    fn all_trusted_chain_returns_the_leftmost() {
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some("10.0.0.1, 10.0.0.2"), &trusted()),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn garbage_hops_and_ports() {
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some("1.1.1.1, nonsense"), &trusted()),
            ip("10.0.0.5")
        );
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some("198.51.100.7:4711"), &trusted()),
            ip("198.51.100.7")
        );
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some("[2001:db8::1]:80"), &trusted()),
            ip("2001:db8::1")
        );
        assert_eq!(
            client_ip(ip("10.0.0.5"), Some(""), &trusted()),
            ip("10.0.0.5")
        );
    }
}
