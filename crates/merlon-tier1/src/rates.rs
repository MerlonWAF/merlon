// SPDX-License-Identifier: Apache-2.0

//! Rate counters: Redis sliding windows with a per-node in-memory fallback.
//!
//! Each counter is a fixed window whose previous window is blended in by how much of
//! the current one has elapsed (`cur + prev * (1 - elapsed)`), which approximates a
//! true sliding window with two keys. A request costs one Redis pipeline round trip.
//!
//! If Redis fails or is slower than the configured budget, the request is counted in
//! per-node memory instead and flagged `degraded`; after a failure Redis is skipped
//! for a short cool-down so a dead Redis doesn't add latency to every request.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use redis::aio::ConnectionManager;

const MINUTE: u64 = 60;
const FAILED_WINDOW: u64 = 900;
const BLOCK_TTL: u64 = 86_400;
/// How long to skip Redis after a failure.
const COOL_DOWN: Duration = Duration::from_secs(2);

/// What the counters say about one request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateSample {
    /// Requests from this IP in about the last minute, including this one.
    pub ip_per_min: u32,
    /// Requests to this route in about the last minute, including this one.
    pub route_per_min: u32,
    /// Failed authentications from this IP in about the last 15 minutes.
    pub failed_auth_15m: u32,
    /// Challenges and blocks against this IP in the last 24 hours.
    pub prior_blocks_24h: u32,
    /// The numbers come from per-node memory, not Redis.
    pub degraded: bool,
}

/// The in-memory fallback: `key -> (count, expires_at_secs)`.
#[derive(Debug, Default)]
struct Local {
    map: HashMap<String, (u32, u64)>,
    last_purge: u64,
}

impl Local {
    fn incr(&mut self, key: &str, ttl: u64, now: u64) -> u32 {
        if now >= self.last_purge + 60 {
            self.map.retain(|_, (_, exp)| *exp > now);
            self.last_purge = now;
        }
        let e = self.map.entry(key.to_owned()).or_insert((0, now + ttl));
        if e.1 <= now {
            *e = (0, now + ttl);
        }
        e.0 = e.0.saturating_add(1);
        e.0
    }

    fn get(&self, key: &str, now: u64) -> u32 {
        self.map
            .get(key)
            .filter(|(_, exp)| *exp > now)
            .map_or(0, |(c, _)| *c)
    }
}

/// Sliding-window counters.
#[derive(Debug)]
pub struct RateCounters {
    client: Option<redis::Client>,
    /// Connected on first use, inside whatever runtime serves requests (a connection
    /// manager spawns a background task and must not be created on a throwaway runtime).
    redis: std::sync::Arc<tokio::sync::OnceCell<ConnectionManager>>,
    /// A connect attempt is running in the background.
    connecting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    timeout: Duration,
    local: Mutex<Local>,
    started: Instant,
    down_until_ms: AtomicU64,
    /// Redis failed since the last successful round trip, so the next success is logged.
    failed: std::sync::atomic::AtomicBool,
}

/// Redis key prefix for reference-id records (see `remember_reference`).
const REF_PREFIX: &str = "merlon:ref:";
/// How long a reference id can be resolved: one week.
const REF_TTL: u64 = 7 * 86_400;
/// Sorted set of allowlisted `ip|route` members, scored by expiry (Unix seconds).
const ALLOWLIST_KEY: &str = "merlon:allowlist";

fn window(now: u64, size: u64) -> (u64, f64) {
    (now / size, (now % size) as f64 / size as f64)
}

fn blend(cur: u64, prev: u64, elapsed_frac: f64) -> u32 {
    let v = cur as f64 + prev as f64 * (1.0 - elapsed_frac);
    v.round().clamp(0.0, f64::from(u32::MAX)) as u32
}

fn key(kind: &str, id: &str, win: u64) -> String {
    format!("merlon:r:{kind}:{id}:{win}")
}

impl RateCounters {
    /// Counters backed only by per-node memory (for tests, or when no Redis is configured).
    pub fn in_memory() -> Self {
        Self {
            client: None,
            redis: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            connecting: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            timeout: Duration::from_millis(5),
            local: Mutex::new(Local::default()),
            started: Instant::now(),
            down_until_ms: AtomicU64::new(0),
            failed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Uses Redis for counters. Only the URL is checked here; the connection is made on
    /// first use, and while Redis is unreachable requests use the per-node fallback.
    pub fn with_redis(url: &str, timeout: Duration) -> Result<Self, String> {
        let client = redis::Client::open(url).map_err(|e| e.to_string())?;
        Ok(Self {
            client: Some(client),
            timeout,
            ..Self::in_memory()
        })
    }

    /// The Redis connection if it is up. If not, a connect attempt starts in the
    /// background and this returns `None` at once, so a request never waits for a
    /// connect: it uses the per-node counters until the connection exists.
    fn conn(&self) -> Option<ConnectionManager> {
        if let Some(c) = self.redis.get() {
            return Some(c.clone());
        }
        let client = self.client.clone()?;
        if !self.connecting.swap(true, Ordering::AcqRel) {
            let cell = std::sync::Arc::clone(&self.redis);
            let flag = std::sync::Arc::clone(&self.connecting);
            tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_secs(5), ConnectionManager::new(client))
                    .await
                {
                    Ok(Ok(c)) => {
                        let _ = cell.set(c);
                        tracing::info!("redis connected; rate counters are shared again");
                    }
                    Ok(Err(e)) => tracing::warn!(error = %e, "redis connection failed; will retry"),
                    Err(_) => tracing::warn!("redis connection timed out; will retry"),
                }
                // Let the next request after the cool-down try again.
                tokio::time::sleep(COOL_DOWN).await;
                flag.store(false, Ordering::Release);
            });
        }
        None
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn redis_usable(&self) -> bool {
        self.client.is_some() && self.now_ms() >= self.down_until_ms.load(Ordering::Relaxed)
    }

    fn mark_down(&self) {
        self.failed.store(true, Ordering::Relaxed);
        let until = self.now_ms() + u64::try_from(COOL_DOWN.as_millis()).unwrap_or(2000);
        self.down_until_ms.store(until, Ordering::Relaxed);
    }

    fn with_local<T>(&self, f: impl FnOnce(&mut Local) -> T) -> T {
        // A poisoned lock only means another thread panicked mid-update of plain counters.
        let mut g = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    /// Counts this request and returns the current rates.
    pub async fn record_request(&self, ip: &str, route: &str, now: u64) -> RateSample {
        if self.redis_usable()
            && let Some(sample) = self.redis_request(ip, route, now).await
        {
            return sample;
        }
        self.local_request(ip, route, now)
    }

    async fn redis_request(&self, ip: &str, route: &str, now: u64) -> Option<RateSample> {
        let mut conn = self.conn()?;
        let (w, frac) = window(now, MINUTE);
        let (fw, ffrac) = window(now, FAILED_WINDOW);
        let (ip_cur, ip_prev) = (key("ip", ip, w), key("ip", ip, w.wrapping_sub(1)));
        let (rt_cur, rt_prev) = (
            key("route", route, w),
            key("route", route, w.wrapping_sub(1)),
        );
        let (f_cur, f_prev) = (key("fail", ip, fw), key("fail", ip, fw.wrapping_sub(1)));
        let blocks = format!("merlon:blocks:{ip}");

        let mut pipe = redis::pipe();
        pipe.cmd("INCR")
            .arg(&ip_cur)
            .cmd("EXPIRE")
            .arg(&ip_cur)
            .arg(MINUTE * 2)
            .ignore()
            .cmd("GET")
            .arg(&ip_prev)
            .cmd("INCR")
            .arg(&rt_cur)
            .cmd("EXPIRE")
            .arg(&rt_cur)
            .arg(MINUTE * 2)
            .ignore()
            .cmd("GET")
            .arg(&rt_prev)
            .cmd("GET")
            .arg(&f_cur)
            .cmd("GET")
            .arg(&f_prev)
            .cmd("GET")
            .arg(&blocks);
        type Reply = (
            u64,
            Option<u64>,
            u64,
            Option<u64>,
            Option<u64>,
            Option<u64>,
            Option<u64>,
        );
        let res = tokio::time::timeout(self.timeout, pipe.query_async::<Reply>(&mut conn)).await;
        match res {
            Ok(Ok((ip_c, ip_p, rt_c, rt_p, f_c, f_p, b))) => {
                if self.failed.swap(false, Ordering::Relaxed) {
                    // The pair to the warning below, so operators see the outage end.
                    tracing::info!("redis rate counters recovered; counters are shared again");
                }
                Some(RateSample {
                    ip_per_min: blend(ip_c, ip_p.unwrap_or(0), frac),
                    route_per_min: blend(rt_c, rt_p.unwrap_or(0), frac),
                    failed_auth_15m: blend(f_c.unwrap_or(0), f_p.unwrap_or(0), ffrac),
                    prior_blocks_24h: u32::try_from(b.unwrap_or(0)).unwrap_or(u32::MAX),
                    degraded: false,
                })
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "redis rate counters failed; using per-node counters");
                self.mark_down();
                None
            }
            Err(_) => {
                tracing::warn!("redis rate counters timed out; using per-node counters");
                self.mark_down();
                None
            }
        }
    }

    fn local_request(&self, ip: &str, route: &str, now: u64) -> RateSample {
        let (w, frac) = window(now, MINUTE);
        let (fw, ffrac) = window(now, FAILED_WINDOW);
        self.with_local(|l| {
            let ip_c = l.incr(&key("ip", ip, w), MINUTE * 2, now);
            let rt_c = l.incr(&key("route", route, w), MINUTE * 2, now);
            let ip_p = l.get(&key("ip", ip, w.wrapping_sub(1)), now);
            let rt_p = l.get(&key("route", route, w.wrapping_sub(1)), now);
            let f_c = l.get(&key("fail", ip, fw), now);
            let f_p = l.get(&key("fail", ip, fw.wrapping_sub(1)), now);
            RateSample {
                ip_per_min: blend(u64::from(ip_c), u64::from(ip_p), frac),
                route_per_min: blend(u64::from(rt_c), u64::from(rt_p), frac),
                failed_auth_15m: blend(u64::from(f_c), u64::from(f_p), ffrac),
                prior_blocks_24h: l.get(&format!("merlon:blocks:{ip}"), now),
                degraded: true,
            }
        })
    }

    /// Counts a failed authentication (an upstream 401) from `ip`.
    pub async fn record_failed_auth(&self, ip: &str, now: u64) {
        let (fw, _) = window(now, FAILED_WINDOW);
        let k = key("fail", ip, fw);
        self.bump(&k, FAILED_WINDOW * 2, now).await;
    }

    /// Counts a challenge or block against `ip` (escalation memory, 24-hour decay).
    pub async fn record_block(&self, ip: &str, now: u64) {
        self.bump(&format!("merlon:blocks:{ip}"), BLOCK_TTL, now)
            .await;
    }

    /// Remembers who a rejected request's reference id belongs to, so a reviewer can
    /// resolve a false-positive report (the review UI reads `merlon:ref:<id>`). Best
    /// effort: nothing happens without Redis.
    pub async fn remember_reference(&self, request_id: &str, ip: &str, route: &str) {
        if !self.redis_usable() {
            return;
        }
        let Some(mut conn) = self.conn() else { return };
        let value = serde_json::json!({ "ip": ip, "route": route }).to_string();
        let mut cmd = redis::cmd("SET");
        cmd.arg(format!("{REF_PREFIX}{request_id}"))
            .arg(value)
            .arg("EX")
            .arg(REF_TTL);
        match tokio::time::timeout(self.timeout, cmd.query_async::<()>(&mut conn)).await {
            Ok(Ok(())) => {}
            _ => self.mark_down(),
        }
    }

    /// Whether a reviewer has allowlisted this client on this route (the review UI writes
    /// `ip|route` members of the `merlon:allowlist` sorted set, scored by expiry time).
    /// Fails closed: without Redis, or on any error, nobody is allowlisted.
    pub async fn is_allowlisted(&self, ip: &str, route: &str, now: u64) -> bool {
        if !self.redis_usable() {
            return false;
        }
        let Some(mut conn) = self.conn() else {
            return false;
        };
        let mut cmd = redis::cmd("ZSCORE");
        cmd.arg(ALLOWLIST_KEY).arg(format!("{ip}|{route}"));
        match tokio::time::timeout(self.timeout, cmd.query_async::<Option<f64>>(&mut conn)).await {
            Ok(Ok(score)) => score.is_some_and(|expires| expires > now as f64),
            _ => {
                self.mark_down();
                false
            }
        }
    }

    async fn bump(&self, k: &str, ttl: u64, now: u64) {
        if self.redis_usable()
            && let Some(mut conn) = self.conn()
        {
            let mut pipe = redis::pipe();
            pipe.cmd("INCR")
                .arg(k)
                .ignore()
                .cmd("EXPIRE")
                .arg(k)
                .arg(ttl)
                .ignore();
            match tokio::time::timeout(self.timeout, pipe.query_async::<()>(&mut conn)).await {
                Ok(Ok(())) => return,
                _ => self.mark_down(),
            }
        }
        self.with_local(|l| {
            l.incr(k, ttl, now);
        });
    }
}

#[cfg(test)]
mod tests;
