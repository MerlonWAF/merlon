// SPDX-License-Identifier: Apache-2.0

use super::*;

const T0: u64 = 6_000; // a multiple of 60 and 900: start of a window

#[tokio::test]
async fn counts_per_ip_and_route_in_memory() {
    let c = RateCounters::in_memory();
    let mut last = RateSample::default();
    for _ in 0..5 {
        last = c.record_request("1.1.1.1", "/api/login", T0).await;
    }
    assert_eq!((last.ip_per_min, last.route_per_min), (5, 5));
    assert!(last.degraded, "memory counters are flagged");
    let other = c.record_request("2.2.2.2", "/api/login", T0).await;
    assert_eq!((other.ip_per_min, other.route_per_min), (1, 6));
}

#[tokio::test]
async fn previous_window_fades_out() {
    let c = RateCounters::in_memory();
    for _ in 0..10 {
        c.record_request("1.1.1.1", "/r", T0).await;
    }
    // Halfway into the next window the old 10 count for half: 1 + 10 * 0.5 = 6.
    let s = c.record_request("1.1.1.1", "/r", T0 + 90).await;
    assert_eq!(s.ip_per_min, 6);
    // Two windows later nothing is left.
    let s = c.record_request("1.1.1.1", "/r", T0 + 200).await;
    assert_eq!(s.ip_per_min, 1);
}

#[tokio::test]
async fn failed_auth_and_blocks_accumulate() {
    let c = RateCounters::in_memory();
    for _ in 0..3 {
        c.record_failed_auth("9.9.9.9", T0).await;
    }
    c.record_block("9.9.9.9", T0).await;
    c.record_block("9.9.9.9", T0).await;
    let s = c.record_request("9.9.9.9", "/x", T0 + 1).await;
    assert_eq!(s.failed_auth_15m, 3);
    assert_eq!(s.prior_blocks_24h, 2);
    let s = c.record_request("9.9.9.9", "/x", T0 + 90_000).await;
    assert_eq!(s.prior_blocks_24h, 0, "blocks decay after 24 hours");
}

#[tokio::test]
async fn memory_is_purged() {
    let c = RateCounters::in_memory();
    for i in 0..100 {
        c.record_request(&format!("10.0.0.{i}"), "/r", T0).await;
    }
    c.record_request("10.1.1.1", "/r", T0 + 10_000).await;
    let n = c.with_local(|l| l.map.len());
    assert!(n <= 4, "old keys are purged, {n} left");
}

#[tokio::test]
async fn unreachable_redis_falls_back_without_stalling() {
    let c = RateCounters::with_redis("redis://127.0.0.1:1", Duration::from_millis(5)).unwrap();
    let start = Instant::now();
    for _ in 0..20 {
        let s = c.record_request("1.1.1.1", "/r", T0).await;
        assert!(s.degraded);
    }
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
    assert!(RateCounters::with_redis("not a url", Duration::from_millis(5)).is_err());
}

/// Needs a Redis: set `MERLON_TEST_REDIS=redis://host:6379` (CI does). Skipped otherwise
/// unless `MERLON_REQUIRE_REDIS` is set.
fn redis_url() -> Option<String> {
    let url = std::env::var("MERLON_TEST_REDIS").ok();
    assert!(
        url.is_some() || std::env::var_os("MERLON_REQUIRE_REDIS").is_none(),
        "MERLON_TEST_REDIS is required"
    );
    url
}

#[tokio::test]
async fn redis_counters_are_shared_and_not_degraded() {
    let Some(url) = redis_url() else { return };
    let a = RateCounters::with_redis(&url, Duration::from_millis(500)).unwrap();
    let b = RateCounters::with_redis(&url, Duration::from_millis(500)).unwrap();
    // The first request starts the connection in the background and is counted locally.
    for c in [&a, &b] {
        c.record_request("warmup", "/w", 0).await;
        for _ in 0..100 {
            if c.redis.get().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            c.redis.get().is_some(),
            "redis should connect in the background"
        );
    }
    let ip = format!("198.51.100.{}", std::process::id() % 250);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    a.record_request(&ip, "/shared", now).await;
    a.record_request(&ip, "/shared", now).await;
    let s = b.record_request(&ip, "/shared", now).await;
    assert!(!s.degraded);
    assert!(
        s.ip_per_min >= 3,
        "second node sees the first node's requests: {s:?}"
    );
    b.record_block(&ip, now).await;
    b.record_failed_auth(&ip, now).await;
    let s = a.record_request(&ip, "/shared", now).await;
    assert!(s.prior_blocks_24h >= 1 && s.failed_auth_15m >= 1, "{s:?}");
}

#[tokio::test]
async fn reference_records_and_allowlist_follow_the_redis_contract() {
    let Some(url) = redis_url() else { return };
    let c = RateCounters::with_redis(&url, Duration::from_millis(500)).unwrap();
    c.record_request("warmup", "/w", 0).await;
    for _ in 0..100 {
        if c.redis.get().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut raw = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let id = format!("ref-test-{}", std::process::id());
    c.remember_reference(&id, "203.0.113.9", "/api/login").await;
    let got: String = redis::cmd("GET")
        .arg(format!("merlon:ref:{id}"))
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&got).unwrap(),
        serde_json::json!({"ip": "203.0.113.9", "route": "/api/login"})
    );
    let ttl: i64 = redis::cmd("TTL")
        .arg(format!("merlon:ref:{id}"))
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(ttl > 0 && ttl <= 7 * 86_400);

    let ip = format!("203.0.113.{}", std::process::id() % 250);
    let member = format!("{ip}|/api/login");
    let now = 10_000u64;
    assert!(!c.is_allowlisted(&ip, "/api/login", now).await);
    let _: () = redis::cmd("ZADD")
        .arg("merlon:allowlist")
        .arg(now + 60)
        .arg(&member)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(c.is_allowlisted(&ip, "/api/login", now).await);
    assert!(
        !c.is_allowlisted(&ip, "/api/other", now).await,
        "scoped to the route"
    );
    assert!(
        !c.is_allowlisted(&ip, "/api/login", now + 61).await,
        "expired entries do not count"
    );
    let _: () = redis::cmd("ZREM")
        .arg("merlon:allowlist")
        .arg(&member)
        .query_async(&mut raw)
        .await
        .unwrap();
}

#[tokio::test]
async fn allowlist_fails_closed_without_redis() {
    let c = RateCounters::in_memory();
    assert!(!c.is_allowlisted("1.1.1.1", "/r", 0).await);
    c.remember_reference("x", "1.1.1.1", "/r").await; // a no-op, never panics
}
