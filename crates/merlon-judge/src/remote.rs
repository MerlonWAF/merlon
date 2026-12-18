// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;

use crate::types::{Judge, JudgeError, JudgeRequest, JudgeResponse, Question, validate};

/// Connection settings for the Python judge service.
#[derive(Debug, Clone, Default)]
pub struct RemoteOptions {
    /// Base URL, e.g. `http://judge:8000` or `https://judge:8443`.
    pub url: String,
    /// PEM bundle of the CA that signed the server certificate (https only).
    pub ca_pem: Option<Vec<u8>>,
    /// PEM client certificate followed by its private key, for mTLS.
    pub client_identity_pem: Option<Vec<u8>>,
}

/// Talks to the Python service's `POST /v1/judge` over HTTP/2.
///
/// `http://` URLs use HTTP/2 with prior knowledge (h2c); `https://` negotiates it through
/// ALPN. Any translation to a backend's own format happens in the Python service, never in
/// this client.
#[derive(Debug, Clone)]
pub struct RemoteJudge {
    client: reqwest::Client,
    endpoint: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireRequest<'a> {
    state: &'a str,
    profile: &'a str,
    deadline_ms: u64,
    questions: &'a [Question],
}

impl RemoteJudge {
    /// Builds the client. Fails on unreadable certificates or a bad URL.
    pub fn new(opts: &RemoteOptions) -> Result<Self, String> {
        let mut builder = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_millis(500))
            .no_proxy();
        if opts.url.starts_with("http://") {
            builder = builder.http2_prior_knowledge();
        } else if opts.url.starts_with("https://") {
            builder = builder.https_only(true).use_rustls_tls();
        } else {
            return Err("judge url must start with http:// or https://".to_owned());
        }
        if let Some(ca) = &opts.ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(ca).map_err(|e| format!("CA: {e}"))? {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let Some(id) = &opts.client_identity_pem {
            builder = builder.identity(
                reqwest::Identity::from_pem(id).map_err(|e| format!("client identity: {e}"))?,
            );
        }
        let client = builder.build().map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            client,
            endpoint: format!("{}/v1/judge", opts.url.trim_end_matches('/')),
        })
    }
}

#[async_trait]
impl Judge for RemoteJudge {
    async fn judge(
        &self,
        req: JudgeRequest,
        deadline: Duration,
    ) -> Result<JudgeResponse, JudgeError> {
        let started = Instant::now();
        let body = WireRequest {
            state: &req.state,
            profile: &req.profile,
            deadline_ms: u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            questions: &req.questions,
        };
        let call = self.client.post(&self.endpoint).json(&body).send();
        let resp = match tokio::time::timeout(deadline, call).await {
            Err(_) => return Err(JudgeError::Timeout),
            Ok(Err(e)) if e.is_timeout() => return Err(JudgeError::Timeout),
            Ok(Err(e)) => return Err(JudgeError::Unavailable(describe(&e))),
            Ok(Ok(r)) => r,
        };
        if !resp.status().is_success() {
            return Err(JudgeError::Unavailable(format!("status {}", resp.status())));
        }
        // The body counts against the same deadline.
        let remaining = deadline.saturating_sub(started.elapsed());
        let parsed = match tokio::time::timeout(remaining, resp.json::<JudgeResponse>()).await {
            Err(_) => return Err(JudgeError::Timeout),
            Ok(Err(e)) if e.is_timeout() => return Err(JudgeError::Timeout),
            Ok(Err(e)) => return Err(JudgeError::BadResponse(describe(&e))),
            Ok(Ok(p)) => p,
        };
        validate(&req.questions, &parsed)?;
        Ok(parsed)
    }
}

/// An error message without the URL (which can carry deployment details) or any body.
fn describe(e: &reqwest::Error) -> String {
    let kind = if e.is_connect() {
        "connection failed"
    } else if e.is_decode() {
        "undecodable response"
    } else if e.is_request() {
        "request failed"
    } else {
        "error"
    };
    kind.to_owned()
}
