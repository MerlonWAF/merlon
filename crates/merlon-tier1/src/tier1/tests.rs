// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use merlon_config::ReputationConfig;
use merlon_normalize::{NormalizeOptions, RawRequest, build_context};

use super::*;
use crate::signature::{RuleMatch, SigError, SigResult, StaticEngine};

fn ctx(ip: &str) -> RequestContext {
    build_context(
        &RawRequest {
            request_id: "r",
            method: "GET",
            target: "/x",
            headers: &[],
            body: b"",
            client_ip: ip.parse::<IpAddr>().unwrap(),
            route_template: None,
        },
        &NormalizeOptions::default(),
    )
}

fn tier1(sig: Arc<dyn SignatureEngine>, rep: ReputationConfig) -> Tier1 {
    Tier1::new(
        Tier1Config::default(),
        sig,
        Arc::new(RateCounters::in_memory()),
        Arc::new(Reputation::load(&rep).unwrap()),
    )
}

fn matches(ids: &[(u32, u8)]) -> SigResult {
    SigResult {
        matches: ids
            .iter()
            .map(|&(id, sev)| RuleMatch {
                id,
                severity: Some(sev),
            })
            .collect(),
    }
}

#[tokio::test]
async fn clean_request_is_clear() {
    let t = tier1(
        Arc::new(StaticEngine::default()),
        ReputationConfig::default(),
    );
    let mut c = ctx("203.0.113.9");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert_eq!(
        (o.risk, o.band, o.hard_rule, o.sig_error),
        (0, Band::Clear, None, false)
    );
    assert_eq!(c.rate.ip_per_min, 1);
}

#[tokio::test]
async fn crs_match_fills_context_and_triggers_hard_rule() {
    let t = tier1(
        Arc::new(StaticEngine(matches(&[(942_100, 2), (942_260, 3)]))),
        ReputationConfig::default(),
    );
    let mut c = ctx("203.0.113.9");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert_eq!(c.crs.anomaly_score, 9);
    assert_eq!(c.crs.matched_rule_ids, [942_100, 942_260]);
    assert_eq!(o.hard_rule, Some(HardRule::CrsCritical));
    assert_eq!(o.risk, 54);
    assert_eq!(o.band, Band::Grey);
}

#[tokio::test]
async fn non_critical_match_is_not_a_hard_rule() {
    let t = tier1(
        Arc::new(StaticEngine(matches(&[(920_350, 4)]))),
        ReputationConfig::default(),
    );
    let mut c = ctx("203.0.113.9");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert_eq!(o.hard_rule, None);
    assert_eq!(o.risk, 18);
}

#[derive(Debug)]
struct Failing(SigError);
#[async_trait::async_trait]
impl SignatureEngine for Failing {
    async fn inspect(&self, _: SigInput) -> Result<SigResult, SigError> {
        Err(self.0.clone())
    }
}

#[tokio::test]
async fn signature_failure_is_recorded_not_fatal() {
    for e in [
        SigError::Busy,
        SigError::Timeout,
        SigError::Engine("x".into()),
    ] {
        let t = tier1(Arc::new(Failing(e)), ReputationConfig::default());
        let mut c = ctx("203.0.113.9");
        let o = t
            .evaluate(SigInput::default(), &mut c, "default", 6000)
            .await;
        assert!(o.sig_error);
        assert_eq!(o.hard_rule, None);
        assert_eq!(c.crs.anomaly_score, 0);
    }
}

#[tokio::test]
async fn reputation_feeds_context_and_hard_rule() {
    let dir = std::env::temp_dir().join(format!("merlon-t1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("b.txt"), "198.51.100.0/24\n").unwrap();
    std::fs::write(dir.join("t.txt"), "203.0.113.50\n").unwrap();
    std::fs::write(dir.join("c.txt"), "192.0.2.0/24\n").unwrap();
    let rep = ReputationConfig {
        blocklist: Some(dir.join("b.txt")),
        tor_exits: Some(dir.join("t.txt")),
        cloud_ranges: Some(dir.join("c.txt")),
        reload_secs: 900,
    };
    let t = tier1(Arc::new(StaticEngine::default()), rep);

    let mut c = ctx("198.51.100.7");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert_eq!(o.hard_rule, Some(HardRule::Blocklist));
    assert!(c.reputation.ip_list_hit);

    let mut c = ctx("203.0.113.50");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert!(c.reputation.tor_exit);
    assert_eq!(o.risk, 15);

    let mut c = ctx("192.0.2.9");
    let o = t
        .evaluate(SigInput::default(), &mut c, "default", 6000)
        .await;
    assert_eq!(c.asn_type, AsnType::Cloud);
    assert_eq!(o.risk, 5);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn hard_rate_limit_fires() {
    let t = tier1(
        Arc::new(StaticEngine::default()),
        ReputationConfig::default(),
    );
    let mut last = None;
    for _ in 0..600 {
        let mut c = ctx("203.0.113.9");
        last = Some(
            t.evaluate(SigInput::default(), &mut c, "default", 6000)
                .await,
        );
    }
    assert_eq!(last.unwrap().hard_rule, Some(HardRule::RateLimit));
}
