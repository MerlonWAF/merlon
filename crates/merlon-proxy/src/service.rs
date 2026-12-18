// SPDX-License-Identifier: Apache-2.0

//! The Pingora `ProxyHttp` implementation.
//!
//! Every request is inspected in `request_filter`, before Pingora contacts the upstream. A
//! request with a body is read there first, up to the inspection limit, so a rejected request
//! never reaches the application: not its body, and not its request line or headers either
//! (ADR 0032). An allowed request's body is handed back to Pingora in `request_body_filter`,
//! followed by any rest beyond the limit, streamed as it arrives.
//!
//! When the policy decides to turn a request away (and the route is in `enforce` mode),
//! the response is written here: 403 for `block`, 429 for `rate_limit`, and a
//! configurable 401, 302 or proof-of-work page for `challenge`. Responses carry the request id
//! as a reference and nothing else about why.
//!
//! With proof-of-work challenges on (ADR 0028), Merlon also answers the paths under
//! [`challenge::PREFIX`] itself: the solver script and the endpoint that checks solutions and
//! hands out pass cookies. They are never forwarded.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use merlon_config::{ChallengeKind, Config, ConfigStore};
use merlon_policy::Action;
use merlon_tier1::PrefixSet;
use pingora::http::ResponseHeader;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorSource, ErrorType, Result};

use crate::challenge;
use crate::clientip::client_ip;
use crate::metrics::{DEFAULT_ROUTE, Metrics};
use crate::pipeline::{Pending, Pipeline, Verdict};
use crate::upstream::UpstreamResolver;

/// Per-request state.
#[derive(Debug)]
pub struct RequestCtx {
    start: Instant,
    /// One config snapshot for the whole request, so a reload can't mix versions.
    cfg: Option<Arc<Config>>,
    /// Matched route pattern, used as the metric label.
    route: Option<Arc<str>>,
    /// Body bytes read for inspection, forwarded ahead of the rest of the body.
    held: Option<Bytes>,
    /// `held` still has to be sent on the current upstream attempt.
    send_held: bool,
    /// The request has been inspected.
    decided: bool,
    /// The client address, for failed-login accounting.
    client_ip: Option<IpAddr>,
    /// Merlon wrote the response itself (a rejection or a challenge endpoint), so a 401 is
    /// not the application refusing a login.
    own_response: bool,
}

/// A response that turns a request away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    /// HTTP status.
    pub status: u16,
    /// Extra headers.
    pub headers: Vec<(&'static str, String)>,
    /// Body text.
    pub body: String,
    /// `Content-Type` of the body.
    pub content_type: &'static str,
}

const TEXT: &str = "text/plain; charset=utf-8";

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Reject {
    /// Builds the response for an enforced verdict. `request_id` is the reference the
    /// client can quote; the response says nothing about why.
    pub fn for_verdict(v: &Verdict, cfg: &Config, request_id: &str) -> Self {
        let mut headers = vec![("x-merlon-reference", request_id.to_owned())];
        let (status, body) = match v.action {
            Action::RateLimit => {
                headers.push(("retry-after", cfg.policy.retry_after_secs.to_string()));
                (429, format!("Too Many Requests\nReference: {request_id}\n"))
            }
            Action::Challenge => match (
                cfg.policy.challenge.kind,
                cfg.policy.challenge.url.as_deref(),
            ) {
                (ChallengeKind::Redirect, Some(url)) => {
                    let sep = if url.contains('?') { '&' } else { '?' };
                    headers.push(("location", format!("{url}{sep}ref={request_id}")));
                    (302, String::new())
                }
                _ => {
                    headers.push(("www-authenticate", "Merlon-Challenge".to_owned()));
                    headers.push(("x-merlon-challenge", request_id.to_owned()));
                    (
                        401,
                        format!("Challenge required\nReference: {request_id}\n"),
                    )
                }
            },
            // Block and anything else.
            _ => (403, format!("Forbidden\nReference: {request_id}\n")),
        };
        Self {
            status,
            headers,
            body,
            content_type: TEXT,
        }
    }

    /// A proof-of-work challenge (ADR 0028): an HTML page for a browser navigation, JSON for
    /// anything else. Falls back to the plain 401 challenge if no key is loaded (a validated
    /// `pow` config always has one).
    /// The difficulty follows the request's risk (`policy.challenge.harder`).
    pub fn pow_challenge(v: &Verdict, cfg: &Config, p: &Pending, now: u64) -> Self {
        let difficulty = cfg.policy.challenge.difficulty_for(v.risk);
        let Some(c) = challenge::issue(
            &cfg.challenge_keys.0,
            p.client_ip,
            &p.request_id,
            difficulty,
            now,
        ) else {
            let mut status_cfg = cfg.clone();
            status_cfg.policy.challenge.kind = ChallengeKind::Status;
            return Self::for_verdict(v, &status_cfg, &p.request_id);
        };
        let wants_html = p
            .headers
            .iter()
            .any(|(k, v)| k == "accept" && String::from_utf8_lossy(v).contains("text/html"));
        let mut headers = vec![
            ("x-merlon-reference", p.request_id.clone()),
            ("x-merlon-challenge", "pow".to_owned()),
        ];
        let (body, content_type) = if wants_html {
            headers.push(("content-security-policy", challenge::PAGE_CSP.to_owned()));
            let reload = p.method == "GET" || p.method == "HEAD";
            (
                challenge::page(&c, difficulty, &p.request_id, reload),
                "text/html; charset=utf-8",
            )
        } else {
            (
                challenge::json(&c, difficulty, &p.request_id),
                "application/json",
            )
        };
        Self {
            status: 403,
            headers,
            body,
            content_type,
        }
    }

    /// The response for an enforced verdict, with the configured kind of challenge.
    pub fn for_pending(v: &Verdict, p: &Pending) -> Self {
        if v.action == Action::Challenge && p.cfg.policy.challenge.kind == ChallengeKind::Pow {
            return Self::pow_challenge(v, &p.cfg, p, unix_secs());
        }
        Self::for_verdict(v, &p.cfg, &p.request_id)
    }

    async fn write(&self, session: &mut Session) -> Result<()> {
        let mut header = ResponseHeader::build(self.status, Some(self.headers.len() + 3))?;
        for (k, v) in &self.headers {
            header.insert_header(*k, v.as_str())?;
        }
        header.insert_header("content-type", self.content_type)?;
        header.insert_header("cache-control", "no-store")?;
        header.insert_header("content-length", self.body.len().to_string())?;
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(self.body.clone().into_bytes())), true)
            .await?;
        Ok(())
    }
}

/// Answers a request under [`challenge::PREFIX`]: the solver script, or a posted solution.
async fn serve_challenge_endpoint(
    session: &mut Session,
    cfg: &Config,
    metrics: &Metrics,
    ip: IpAddr,
) -> Result<()> {
    let path = session.req_header().uri.path().to_owned();
    let method = session.req_header().method.clone();
    let text = |status: u16, body: &str| Reject {
        status,
        headers: Vec::new(),
        body: body.to_owned(),
        content_type: TEXT,
    };
    let reply = if path == challenge::SCRIPT_PATH && method == http::Method::GET {
        Reject {
            status: 200,
            headers: vec![("x-content-type-options", "nosniff".to_owned())],
            body: challenge::SCRIPT.to_owned(),
            content_type: "text/javascript; charset=utf-8",
        }
    } else if path == challenge::VERIFY_PATH && method == http::Method::POST {
        let mut body = Vec::new();
        let mut too_big = false;
        while let Some(chunk) = session.read_request_body().await? {
            body.extend_from_slice(&chunk);
            if body.len() > challenge::MAX_VERIFY_BODY {
                too_big = true;
                // Close the connection rather than drain the rest of an oversized upload.
                session.set_keepalive(None);
                break;
            }
        }
        let now = unix_secs();
        let keys = &cfg.challenge_keys.0;
        let pc = &cfg.policy.challenge;
        let checked = if too_big {
            Err(challenge::Refused::Wrong)
        } else {
            challenge::parse_solution(&body).map_or(Err(challenge::Refused::Wrong), |(c, n)| {
                challenge::verify(keys, &c, &n, ip, now)
            })
        };
        match checked.map(|s| challenge::pass(keys, ip, s, pc.pass_secs)) {
            Ok(Some((pass, exp))) => {
                metrics.observe_challenge("solved");
                Reject {
                    status: 204,
                    headers: vec![(
                        "set-cookie",
                        challenge::set_cookie(&pass, exp.saturating_sub(now), pc.secure_cookie),
                    )],
                    body: String::new(),
                    content_type: TEXT,
                }
            }
            _ => {
                metrics.observe_challenge("failed");
                text(403, "Challenge not solved\n")
            }
        }
    } else {
        text(404, "Not Found\n")
    };
    reply.write(session).await
}

/// Whether the request asks for `100 Continue` before sending its body.
fn expects_continue(req: &pingora::http::RequestHeader) -> bool {
    req.headers
        .get_all("expect")
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

/// `held` followed by `rest` (if any), as one chunk.
fn prepend(held: &Bytes, rest: Option<Bytes>) -> Bytes {
    match rest {
        Some(rest) if !rest.is_empty() => {
            let mut out = Vec::with_capacity(held.len() + rest.len());
            out.extend_from_slice(held);
            out.extend_from_slice(&rest);
            Bytes::from(out)
        }
        _ => held.clone(),
    }
}

/// Forwards requests to their configured upstream, inspecting them on the way.
#[derive(Debug)]
pub struct MerlonProxy {
    store: Arc<ConfigStore>,
    resolver: UpstreamResolver,
    metrics: Arc<Metrics>,
    pipeline: Arc<Pipeline>,
    trusted_proxies: PrefixSet,
}

impl MerlonProxy {
    /// Creates the proxy.
    pub fn new(
        store: Arc<ConfigStore>,
        resolver: UpstreamResolver,
        metrics: Arc<Metrics>,
        pipeline: Arc<Pipeline>,
        trusted_proxies: PrefixSet,
    ) -> Self {
        Self {
            store,
            resolver,
            metrics,
            pipeline,
            trusted_proxies,
        }
    }

    /// The client address, after trusted-proxy handling of `X-Forwarded-For`.
    fn client_of(&self, session: &Session) -> IpAddr {
        let xff = session
            .req_header()
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect::<Vec<_>>()
            .join(",");
        let peer = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), std::net::SocketAddr::ip);
        client_ip(
            peer,
            (!xff.is_empty()).then_some(xff.as_str()),
            &self.trusted_proxies,
        )
    }

    fn observe_issued(&self, v: &Verdict, cfg: &Config) {
        if v.action == Action::Challenge && cfg.policy.challenge.kind == ChallengeKind::Pow {
            self.metrics.observe_challenge("issued");
        }
    }

    fn pending_for(&self, session: &Session, cfg: &Arc<Config>, ctx: &RequestCtx) -> Pending {
        let req = session.req_header();
        let headers: Vec<(String, Vec<u8>)> = req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        let ip = self.client_of(session);
        let challenge_pass = (cfg.policy.challenge.kind == ChallengeKind::Pow)
            .then(|| {
                challenge::has_pass(
                    &cfg.challenge_keys.0,
                    headers
                        .iter()
                        .filter(|(k, _)| k == "cookie")
                        .map(|(_, v)| v.as_slice()),
                    ip,
                    unix_secs(),
                )
            })
            .flatten();
        let matched = cfg.routes.lookup(req.uri.path());
        let route_cfg = matched.map(|m| m.config);
        Pending {
            request_id: self.pipeline.next_request_id(),
            method: req.method.as_str().to_owned(),
            target: req
                .uri
                .path_and_query()
                .map_or_else(|| req.uri.path().to_owned(), |pq| pq.as_str().to_owned()),
            version: match req.version {
                http::Version::HTTP_10 => "1.0",
                http::Version::HTTP_2 => "2.0",
                _ => "1.1",
            },
            headers,
            client_ip: ip,
            route: ctx.route.clone(),
            profile: route_cfg.map(|r| r.profile.clone()),
            sensitive: route_cfg.is_some_and(|r| r.sensitive),
            mode: cfg.mode_for(route_cfg),
            judge_shadow: cfg.shadow_for(route_cfg),
            body_limit: cfg.tier1.body_inspect_limit,
            value_budget: merlon_normalize::text::request_budget_for_tokens(cfg.judge.max_tokens),
            failure_mode: route_cfg.map_or(merlon_config::FailureMode::Allow, |r| r.failure_mode),
            rate_soft_per_min: cfg.tier1.rate.soft_per_min,
            challenge_pass,
            cfg: Arc::clone(cfg),
        }
    }
}

#[async_trait]
impl ProxyHttp for MerlonProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            start: Instant::now(),
            cfg: None,
            route: None,
            held: None,
            send_held: false,
            decided: false,
            client_ip: None,
            own_response: false,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let cfg = self.store.current();
        if cfg.policy.challenge.kind == ChallengeKind::Pow
            && session
                .req_header()
                .uri
                .path()
                .starts_with(challenge::PREFIX)
        {
            // Merlon's own challenge endpoints: answered here, never inspected or forwarded.
            ctx.decided = true;
            ctx.own_response = true;
            let ip = self.client_of(session);
            serve_challenge_endpoint(session, &cfg, &self.metrics, ip).await?;
            return Ok(true);
        }
        ctx.route = cfg
            .routes
            .lookup(session.req_header().uri.path())
            .map(|m| Arc::clone(m.pattern));
        let pending = self.pending_for(session, &cfg, ctx);
        ctx.client_ip = Some(pending.client_ip);
        ctx.cfg = Some(Arc::clone(&cfg));

        // Read the body before the upstream is contacted: Pingora sends the request line and
        // headers as soon as this filter returns, so inspecting the body later would let a
        // rejected request reach the application (ADR 0032).
        let mut body: Vec<u8> = Vec::new();
        if !session.is_body_done() {
            if expects_continue(session.req_header()) {
                // The client waits for this before sending the body. Merlon answers it, so the
                // upstream must not be asked to as well.
                session.write_continue_response().await?;
                session.req_header_mut().remove_header("expect");
            }
            while body.len() < pending.body_limit {
                match session.read_request_body().await? {
                    Some(chunk) => body.extend_from_slice(&chunk),
                    None => break,
                }
            }
        }
        let verdict = self.pipeline.inspect(&pending, &body).await;
        ctx.decided = true;
        if verdict.rejects() {
            ctx.own_response = true;
            self.observe_issued(&verdict, &cfg);
            if !session.is_body_done() {
                // Close the connection rather than drain the rest of a rejected upload.
                session.set_keepalive(None);
            }
            Reject::for_pending(&verdict, &pending)
                .write(session)
                .await?;
            return Ok(true);
        }
        if !body.is_empty() {
            ctx.held = Some(Bytes::from(body));
        }
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // The part read for inspection goes first, once per upstream attempt. Pingora calls this
        // with `None` at the end of the body when `request_filter` read all of it (the
        // vendored patch, vendor/pingora-proxy/MERLON-PATCH.md).
        if ctx.send_held {
            ctx.send_held = false;
            if let Some(held) = ctx.held.as_ref() {
                *body = Some(prepend(held, body.take()));
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        // Called once per upstream attempt, so a retry resends the held part as well.
        ctx.send_held = ctx.held.is_some();
        let Some(cfg) = ctx.cfg.as_ref() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "request was not initialised",
            ));
        };
        let route_cfg = ctx
            .route
            .as_deref()
            .and_then(|pattern| cfg.routes.by_pattern(pattern));
        let Some(upstream) = cfg.upstream_for(route_cfg) else {
            // Unreachable for a validated config; fail closed with a 502 rather than panic.
            return Err(Error::explain(
                ErrorType::InternalError,
                "route has no configured upstream",
            ));
        };
        let addr = self.resolver.resolve(upstream).await.map_err(|e| {
            Error::create(
                ErrorType::ConnectNoRoute,
                ErrorSource::Upstream,
                Some(e.to_string().into()),
                None,
            )
        })?;
        Ok(Box::new(HttpPeer::new(addr, false, String::new())))
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        _ctx: &mut Self::CTX,
    ) -> FailToProxy {
        // Same mapping as Pingora's default.
        let code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0
            && let Err(err) = session.respond_error(code).await
        {
            tracing::warn!(error = %err, "failed to send error response");
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session.response_written().map_or(0, |r| r.status.as_u16());
        let route = ctx.route.as_deref().unwrap_or(DEFAULT_ROUTE);
        self.metrics
            .observe(route, status, ctx.start.elapsed(), e.is_some());
        if !ctx.decided {
            self.metrics.observe_undecided();
        }
        // An upstream 401 counts toward the client's failed-authentication rate. Merlon's own
        // challenge responses don't: they are not a failed login.
        if status == 401
            && !ctx.own_response
            && let Some(ip) = ctx.client_ip
        {
            self.pipeline.record_failed_auth(ip).await;
        }
        if let Some(e) = e {
            // Error context holds upstream/connection details only, never request content.
            tracing::warn!(route, status, error = %e, "request ended with a proxy error");
        }
    }
}
