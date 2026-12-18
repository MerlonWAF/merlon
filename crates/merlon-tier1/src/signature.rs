// SPDX-License-Identifier: Apache-2.0

//! The signature engine boundary.
//!
//! [`SignatureEngine`] lets a Rust-native engine replace libmodsecurity later without
//! touching the rest of Tier 1. [`ModSecAdapter`] runs ModSecurity on a bounded blocking
//! pool with a per-request timeout; a failure, timeout or overload is a Tier 1 error
//! the caller records, never a crash.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use merlon_modsec_sys::{ModSecEngine, SigRequest};
use tokio::sync::Semaphore;

pub use merlon_modsec_sys::{RuleMatch, SigResult};

/// A request for the signature engine, owned so it can move to a worker thread.
#[derive(Debug, Clone, Default)]
pub struct SigInput {
    /// HTTP method.
    pub method: String,
    /// Raw request target.
    pub uri: String,
    /// HTTP version, e.g. `1.1`.
    pub http_version: String,
    /// Client address.
    pub client_ip: String,
    /// Headers in wire order.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Request body, already limited to the inspection size.
    pub body: Vec<u8>,
}

/// Why the signature check didn't produce a result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    /// All workers were busy; the request skipped the check rather than queueing.
    #[error("signature engine busy")]
    Busy,
    /// The check ran past its time budget.
    #[error("signature engine timed out")]
    Timeout,
    /// The engine reported an error.
    #[error("signature engine error: {0}")]
    Engine(String),
}

/// Something that can look for known attack signatures in a request.
#[async_trait]
pub trait SignatureEngine: Send + Sync + std::fmt::Debug {
    /// Inspects a request.
    async fn inspect(&self, input: SigInput) -> Result<SigResult, SigError>;
}

/// libmodsecurity with the CRS, behind a bounded worker pool.
#[derive(Debug)]
pub struct ModSecAdapter {
    engine: Arc<ModSecEngine>,
    permits: Arc<Semaphore>,
    timeout: Duration,
}

impl ModSecAdapter {
    /// `workers` requests may be in flight at once; each gets `timeout`.
    pub fn new(engine: ModSecEngine, workers: usize, timeout: Duration) -> Self {
        Self {
            engine: Arc::new(engine),
            permits: Arc::new(Semaphore::new(workers.max(1))),
            timeout,
        }
    }
}

#[async_trait]
impl SignatureEngine for ModSecAdapter {
    async fn inspect(&self, input: SigInput) -> Result<SigResult, SigError> {
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| SigError::Busy)?;
        let engine = Arc::clone(&self.engine);
        let job = tokio::task::spawn_blocking(move || {
            // The permit is held until the work finishes, even if the caller timed out,
            // so timed-out requests still count against the pool.
            let _permit = permit;
            let headers: Vec<(&[u8], &[u8])> = input
                .headers
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice()))
                .collect();
            engine.inspect(&SigRequest {
                method: &input.method,
                uri: &input.uri,
                http_version: &input.http_version,
                client_ip: &input.client_ip,
                headers: &headers,
                body: &input.body,
            })
        });
        match tokio::time::timeout(self.timeout, job).await {
            Ok(Ok(Ok(r))) => Ok(r),
            Ok(Ok(Err(e))) => Err(SigError::Engine(e.to_string())),
            Ok(Err(e)) => Err(SigError::Engine(format!("worker failed: {e}"))),
            Err(_) => Err(SigError::Timeout),
        }
    }
}

/// An engine that returns a fixed result. For tests and for running without CRS.
#[derive(Debug, Clone, Default)]
pub struct StaticEngine(pub SigResult);

#[async_trait]
impl SignatureEngine for StaticEngine {
    async fn inspect(&self, _: SigInput) -> Result<SigResult, SigError> {
        Ok(self.0.clone())
    }
}
