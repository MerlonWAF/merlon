// SPDX-License-Identifier: Apache-2.0

//! Upstream address resolution with a small cache.
//!
//! Pingora's `HttpPeer::new` panics if a host name fails to resolve, so Merlon resolves
//! names itself (asynchronously, off the worker threads) and hands Pingora a socket
//! address. Results are cached for [`DEFAULT_TTL`]; if a refresh fails, the last good
//! address is used until it is [`MAX_STALE`] old.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use merlon_config::Upstream;

/// How long a resolved address is used before re-resolving.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30);
/// How long a stale address may be served when re-resolution fails.
pub const MAX_STALE: Duration = Duration::from_secs(300);

/// Upstream resolution failed.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ResolveError(pub String);

#[derive(Debug)]
struct Cached {
    addr: SocketAddr,
    at: Instant,
}

#[derive(Debug)]
struct Entry {
    host: String,
    port: u16,
    literal: Option<SocketAddr>,
    cached: ArcSwapOption<Cached>,
}

/// Resolves configured upstreams to socket addresses.
#[derive(Debug)]
pub struct UpstreamResolver {
    entries: HashMap<Arc<str>, Entry>,
    ttl: Duration,
    max_stale: Duration,
}

impl UpstreamResolver {
    /// Creates a resolver for the given upstreams with the default TTLs.
    pub fn new(upstreams: impl IntoIterator<Item = Upstream>) -> Self {
        Self::with_ttl(upstreams, DEFAULT_TTL, MAX_STALE)
    }

    /// Creates a resolver with explicit TTLs (used by tests).
    pub fn with_ttl(
        upstreams: impl IntoIterator<Item = Upstream>,
        ttl: Duration,
        max_stale: Duration,
    ) -> Self {
        let entries = upstreams
            .into_iter()
            .map(|u| {
                let literal = u
                    .host
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, u.port));
                let entry = Entry {
                    host: u.host,
                    port: u.port,
                    literal,
                    cached: ArcSwapOption::empty(),
                };
                (u.name, entry)
            })
            .collect();
        Self {
            entries,
            ttl,
            max_stale,
        }
    }

    /// Returns an address for a configured upstream.
    pub async fn resolve(&self, upstream: &Upstream) -> Result<SocketAddr, ResolveError> {
        let Some(entry) = self.entries.get(&upstream.name) else {
            // Upstream added by a config reload after startup: resolve without caching.
            return lookup(&upstream.host, upstream.port).await;
        };
        if let Some(addr) = entry.literal {
            return Ok(addr);
        }
        let cached = entry.cached.load_full();
        if let Some(c) = &cached
            && c.at.elapsed() < self.ttl
        {
            return Ok(c.addr);
        }
        match lookup(&entry.host, entry.port).await {
            Ok(addr) => {
                entry.cached.store(Some(Arc::new(Cached {
                    addr,
                    at: Instant::now(),
                })));
                Ok(addr)
            }
            Err(e) => match cached {
                Some(c) if c.at.elapsed() < self.max_stale => {
                    tracing::warn!(upstream = %upstream.name, error = %e, "re-resolution failed; using last good address");
                    Ok(c.addr)
                }
                _ => Err(e),
            },
        }
    }
}

async fn lookup(host: &str, port: u16) -> Result<SocketAddr, ResolveError> {
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ResolveError(format!("cannot resolve {host}:{port}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| ResolveError(format!("{host}:{port} resolved to no addresses")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(name: &str, host: &str, port: u16) -> Upstream {
        Upstream {
            name: Arc::from(name),
            host: host.to_owned(),
            port,
        }
    }

    #[tokio::test]
    async fn ip_literals_skip_dns() {
        let u = up("a", "127.0.0.1", 81);
        let r = UpstreamResolver::new([u.clone()]);
        assert_eq!(
            r.resolve(&u).await.unwrap(),
            "127.0.0.1:81".parse().unwrap()
        );
        let v6 = up("b", "::1", 82);
        let r = UpstreamResolver::new([v6.clone()]);
        assert_eq!(r.resolve(&v6).await.unwrap(), "[::1]:82".parse().unwrap());
    }

    #[tokio::test]
    async fn names_resolve_and_cache() {
        let u = up("a", "localhost", 8080);
        let r = UpstreamResolver::new([u.clone()]);
        let addr = r.resolve(&u).await.unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.port(), 8080);
        assert!(r.entries[&u.name].cached.load().is_some());
    }

    #[tokio::test]
    async fn unresolvable_is_an_error_not_a_panic() {
        // `.invalid` is reserved and never resolves (RFC 6761).
        let u = up("a", "merlon-test.invalid", 80);
        let r = UpstreamResolver::new([u.clone()]);
        assert!(r.resolve(&u).await.is_err());
    }

    #[tokio::test]
    async fn stale_address_is_served_when_refresh_fails() {
        let u = up("a", "merlon-test.invalid", 80);
        let r = UpstreamResolver::with_ttl([u.clone()], Duration::ZERO, Duration::from_secs(60));
        let good: SocketAddr = "10.0.0.1:80".parse().unwrap();
        r.entries[&u.name].cached.store(Some(Arc::new(Cached {
            addr: good,
            at: Instant::now(),
        })));
        assert_eq!(r.resolve(&u).await.unwrap(), good);

        let r = UpstreamResolver::with_ttl([u.clone()], Duration::ZERO, Duration::ZERO);
        r.entries[&u.name].cached.store(Some(Arc::new(Cached {
            addr: good,
            at: Instant::now(),
        })));
        assert!(r.resolve(&u).await.is_err(), "too stale to serve");
    }

    #[tokio::test]
    async fn unknown_upstream_resolves_uncached() {
        let r = UpstreamResolver::new([]);
        let u = up("later", "127.0.0.1", 9);
        assert_eq!(r.resolve(&u).await.unwrap(), "127.0.0.1:9".parse().unwrap());
    }
}
