// SPDX-License-Identifier: Apache-2.0

//! A binary prefix trie over IP addresses, for CIDR membership checks.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Debug, Default, Clone)]
struct Node {
    child: [u32; 2], // 0 = none (the root is index 0 and never a child)
    terminal: bool,
}

#[derive(Debug, Clone)]
struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn new() -> Self {
        Self {
            nodes: vec![Node::default()],
        }
    }

    fn insert(&mut self, bits: u128, width: u32, len: u32) {
        let mut at = 0usize;
        for i in 0..len {
            let bit = usize::from((bits >> (width - 1 - i)) & 1 == 1);
            let next = self.nodes[at].child[bit];
            at = if next == 0 {
                let idx = self.nodes.len();
                self.nodes.push(Node::default());
                // The arena stays far below u32::MAX: it is bounded by list size * 128.
                self.nodes[at].child[bit] = u32::try_from(idx).unwrap_or(u32::MAX);
                idx
            } else {
                next as usize
            };
        }
        self.nodes[at].terminal = true;
    }

    fn contains(&self, bits: u128, width: u32) -> bool {
        let mut at = 0usize;
        if self.nodes[at].terminal {
            return true;
        }
        for i in 0..width {
            let bit = usize::from((bits >> (width - 1 - i)) & 1 == 1);
            let next = self.nodes[at].child[bit];
            if next == 0 || next == u32::MAX {
                return false;
            }
            at = next as usize;
            if self.nodes[at].terminal {
                return true;
            }
        }
        false
    }
}

/// A set of IP prefixes.
#[derive(Debug, Clone)]
pub struct PrefixSet {
    v4: Tree,
    v6: Tree,
    len: usize,
}

impl Default for PrefixSet {
    fn default() -> Self {
        Self {
            v4: Tree::new(),
            v6: Tree::new(),
            len: 0,
        }
    }
}

impl PrefixSet {
    /// Adds a prefix (a bare address is a /32 or /128).
    pub fn insert(&mut self, net: IpNet) {
        self.len += 1;
        match net {
            IpNet::V4(n) => self.v4.insert(
                u128::from(u32::from(n.network())),
                32,
                u32::from(n.prefix_len()),
            ),
            IpNet::V6(n) => self
                .v6
                .insert(u128::from(n.network()), 128, u32::from(n.prefix_len())),
        }
    }

    /// Whether `ip` falls inside any prefix. IPv4-mapped IPv6 addresses are checked as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => self.v4.contains(u128::from(u32::from(a)), 32),
            IpAddr::V6(a) => self.v6.contains(u128::from(a), 128),
        }
    }

    /// Number of prefixes added.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Parses a list file's text: one IP or CIDR per line, `#` starts a comment.
    /// Returns the set and the lines that couldn't be parsed.
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut set = Self::default();
        let mut bad = Vec::new();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(net) = line.parse::<IpNet>() {
                set.insert(net);
            } else if let Ok(ip) = line.parse::<IpAddr>() {
                set.insert(IpNet::from(ip));
            } else {
                bad.push(line.to_owned());
            }
        }
        (set, bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn matches_prefixes_and_single_addresses() {
        let (set, bad) =
            PrefixSet::parse("# tor\n10.0.0.0/8\n192.168.1.5\n2001:db8::/32  # docs\n\n");
        assert!(bad.is_empty());
        assert_eq!(set.len(), 3);
        assert!(set.contains(ip("10.200.3.4")));
        assert!(set.contains(ip("192.168.1.5")));
        assert!(!set.contains(ip("192.168.1.6")));
        assert!(!set.contains(ip("11.0.0.1")));
        assert!(set.contains(ip("2001:db8:ffff::1")));
        assert!(!set.contains(ip("2001:db9::1")));
    }

    #[test]
    fn ipv4_mapped_v6_is_checked_as_v4() {
        let (set, _) = PrefixSet::parse("203.0.113.0/24");
        assert!(set.contains(ip("::ffff:203.0.113.9")));
    }

    #[test]
    fn reports_bad_lines_and_keeps_the_rest() {
        let (set, bad) = PrefixSet::parse("1.2.3.4\nnot-an-ip\n300.1.1.1\n5.6.7.0/24");
        assert_eq!(bad, ["not-an-ip", "300.1.1.1"]);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn default_route_matches_everything_and_empty_nothing() {
        let (all, _) = PrefixSet::parse("0.0.0.0/0");
        assert!(all.contains(ip("8.8.8.8")) && !all.contains(ip("2001::1")));
        assert!(!PrefixSet::default().contains(ip("8.8.8.8")));
    }
}
