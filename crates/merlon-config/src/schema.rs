// SPDX-License-Identifier: Apache-2.0

//! The on-disk schema (`Raw*` types) and its validation into [`Config`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;

use crate::routes::RouteTable;
use crate::{Config, ValidationErrors};

/// Whether decisions are enforced or only logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Decide and log, never enforce.
    Monitor,
    /// Enforce decisions.
    Enforce,
}

/// Whether the policy sees Tier 2 answers on a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JudgeMode {
    /// Tier 2 is called and logged; the policy does not see it.
    Shadow,
    /// The policy acts on Tier 2 answers (rules P2 to P5).
    Live,
}

/// What a route does when Tier 2 times out or fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    /// Fall back to allowing the request (Tier 1 still applies).
    Allow,
    /// Allow and flag the request in the decision log.
    Log,
    /// Ask the client to prove itself.
    Challenge,
    /// Reject the request.
    Block,
}

/// Tier 2 backend kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// In-process ONNX model.
    Onnx,
    /// The Python judge service over HTTP.
    Remote,
    /// Deterministic fake, for tests.
    Stub,
}

/// Listener and process settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the proxy listens on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Address for `/healthz`, `/readyz` and `/metrics`. Keep it off the public network.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    /// Worker threads for the proxy service.
    #[serde(default = "default_threads")]
    pub threads: usize,
    /// Seconds to keep serving in-flight requests after a shutdown signal.
    #[serde(default = "default_grace_secs")]
    pub grace_period_secs: u64,
    /// Load balancers and proxies in front of Merlon (IPs or CIDR prefixes). The client
    /// address is taken from `X-Forwarded-For` only when the request comes from one of
    /// these. Leave empty if clients connect directly.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            admin_listen: default_admin_listen(),
            threads: default_threads(),
            grace_period_secs: default_grace_secs(),
            trusted_proxies: Vec::new(),
        }
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}
fn default_admin_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9090))
}
fn default_threads() -> usize {
    2
}
fn default_grace_secs() -> u64 {
    5
}

/// An upstream as written in the config file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Base URL, e.g. `http://app:8080`. Only `http` is supported.
    pub url: String,
}

/// A validated upstream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// Upstream name from the config.
    pub name: Arc<str>,
    /// Host name or IP literal.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

/// Redis connection settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// Connection URL, e.g. `redis://redis:6379`.
    pub url: String,
}

/// Tier 1 settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier1Config {
    /// OWASP CRS paranoia level (1 or 2).
    #[serde(default = "default_paranoia")]
    pub paranoia: u8,
    /// `t1Risk` below this skips Tier 2 on non-sensitive routes.
    #[serde(default = "default_clear_below")]
    pub clear_below: u8,
    /// `t1Risk` above this is the hot band.
    #[serde(default = "default_hot_above")]
    pub hot_above: u8,
    /// Directory holding the CRS `rules/` files.
    #[serde(default = "default_crs_dir")]
    pub crs_dir: PathBuf,
    /// Bytes of request body inspected by the signature engine and the normaliser.
    #[serde(default = "default_body_limit")]
    pub body_inspect_limit: usize,
    /// Time allowed for the signature engine per request, in milliseconds.
    #[serde(default = "default_sig_timeout_ms")]
    pub sig_timeout_ms: u64,
    /// Signature engine requests allowed in flight. Beyond this, requests skip the
    /// signature check (counted as a Tier 1 error) instead of queueing.
    #[serde(default = "default_sig_workers")]
    pub sig_workers: usize,
    /// Risk score weights.
    #[serde(default)]
    pub weights: RiskWeights,
    /// Rate limits and counter settings.
    #[serde(default)]
    pub rate: RateConfig,
    /// Reputation list files.
    #[serde(default)]
    pub reputation: ReputationConfig,
}

impl Default for Tier1Config {
    fn default() -> Self {
        Self {
            paranoia: default_paranoia(),
            clear_below: default_clear_below(),
            hot_above: default_hot_above(),
            crs_dir: default_crs_dir(),
            body_inspect_limit: default_body_limit(),
            sig_timeout_ms: default_sig_timeout_ms(),
            sig_workers: default_sig_workers(),
            weights: RiskWeights::default(),
            rate: RateConfig::default(),
            reputation: ReputationConfig::default(),
        }
    }
}

fn default_paranoia() -> u8 {
    1
}
fn default_clear_below() -> u8 {
    20
}
fn default_hot_above() -> u8 {
    70
}
fn default_crs_dir() -> PathBuf {
    PathBuf::from("crs/rules")
}
fn default_body_limit() -> usize {
    1 << 20
}
fn default_sig_timeout_ms() -> u64 {
    50
}
fn default_sig_workers() -> usize {
    8
}

/// The `t1Risk` formula. Change the numbers and bump `version`; the version is logged
/// with each decision so scores can be compared across changes.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskWeights {
    /// Formula version, for the audit trail.
    #[serde(default = "default_weights_version")]
    pub version: String,
    /// Points of risk per CRS anomaly point.
    #[serde(default = "default_crs_per_point")]
    pub crs_per_point: u32,
    /// Cap on the CRS contribution.
    #[serde(default = "default_crs_cap")]
    pub crs_cap: u32,
    /// Added when requests per minute from the IP exceed `rate.soft_per_min`.
    #[serde(default = "default_rate_over_soft")]
    pub rate_over_soft: u32,
    /// Added when they exceed twice that.
    #[serde(default = "default_rate_over_double")]
    pub rate_over_double: u32,
    /// Added at 5 failed authentications in 15 minutes.
    #[serde(default = "default_failed_auth_5")]
    pub failed_auth_5: u32,
    /// Added at 10 failed authentications in 15 minutes.
    #[serde(default = "default_failed_auth_10")]
    pub failed_auth_10: u32,
    /// Added for a Tor exit.
    #[serde(default = "default_tor_exit")]
    pub tor_exit: u32,
    /// Added for an address in a cloud or hosting range.
    #[serde(default = "default_cloud_asn")]
    pub cloud_asn: u32,
    /// Added per prior challenge or block in 24 hours.
    #[serde(default = "default_per_prior_block")]
    pub per_prior_block: u32,
    /// Cap on the prior-block contribution.
    #[serde(default = "default_prior_block_cap")]
    pub prior_block_cap: u32,
    /// Added when text needed 3 decode passes (stacked encodings).
    #[serde(default = "default_decode_deep")]
    pub decode_deep: u32,
    /// Added when text needed 2 decode passes.
    #[serde(default = "default_decode_double")]
    pub decode_double: u32,
    /// Added for NUL bytes.
    #[serde(default = "default_null_bytes")]
    pub null_bytes: u32,
    /// Added for other control characters.
    #[serde(default = "default_control_chars")]
    pub control_chars: u32,
    /// Added when the request was truncated or too deep to inspect fully.
    #[serde(default = "default_oversize")]
    pub oversize: u32,
}

fn default_weights_version() -> String {
    "v1".to_owned()
}
fn default_crs_per_point() -> u32 {
    6
}
fn default_crs_cap() -> u32 {
    60
}
fn default_rate_over_soft() -> u32 {
    10
}
fn default_rate_over_double() -> u32 {
    20
}
fn default_failed_auth_5() -> u32 {
    10
}
fn default_failed_auth_10() -> u32 {
    20
}
fn default_tor_exit() -> u32 {
    15
}
fn default_cloud_asn() -> u32 {
    5
}
fn default_per_prior_block() -> u32 {
    10
}
fn default_prior_block_cap() -> u32 {
    20
}
fn default_decode_deep() -> u32 {
    15
}
fn default_decode_double() -> u32 {
    5
}
fn default_null_bytes() -> u32 {
    15
}
fn default_control_chars() -> u32 {
    5
}
fn default_oversize() -> u32 {
    5
}

impl Default for RiskWeights {
    fn default() -> Self {
        Self {
            version: default_weights_version(),
            crs_per_point: default_crs_per_point(),
            crs_cap: default_crs_cap(),
            rate_over_soft: default_rate_over_soft(),
            rate_over_double: default_rate_over_double(),
            failed_auth_5: default_failed_auth_5(),
            failed_auth_10: default_failed_auth_10(),
            tor_exit: default_tor_exit(),
            cloud_asn: default_cloud_asn(),
            per_prior_block: default_per_prior_block(),
            prior_block_cap: default_prior_block_cap(),
            decode_deep: default_decode_deep(),
            decode_double: default_decode_double(),
            null_bytes: default_null_bytes(),
            control_chars: default_control_chars(),
            oversize: default_oversize(),
        }
    }
}

/// Rate limits.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateConfig {
    /// Requests per minute from one IP above which risk starts to rise.
    #[serde(default = "default_soft_rate")]
    pub soft_per_min: u32,
    /// Requests per minute from one IP that trigger the hard rate-limit rule.
    #[serde(default = "default_hard_rate")]
    pub hard_per_min: u32,
    /// Redis round-trip budget in milliseconds. Slower calls fall back to the per-node
    /// counters.
    #[serde(default = "default_redis_timeout_ms")]
    pub redis_timeout_ms: u64,
}

impl Default for RateConfig {
    fn default() -> Self {
        Self {
            soft_per_min: default_soft_rate(),
            hard_per_min: default_hard_rate(),
            redis_timeout_ms: default_redis_timeout_ms(),
        }
    }
}

fn default_soft_rate() -> u32 {
    120
}
fn default_hard_rate() -> u32 {
    600
}
fn default_redis_timeout_ms() -> u64 {
    5
}

/// Reputation lists: files of IPs and CIDR prefixes, one per line, `#` for comments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationConfig {
    /// Operator's own blocklist. A hit is a hard rule.
    pub blocklist: Option<PathBuf>,
    /// Tor exit nodes.
    pub tor_exits: Option<PathBuf>,
    /// Cloud and hosting ranges.
    pub cloud_ranges: Option<PathBuf>,
    /// How often the files are re-read, in seconds.
    #[serde(default = "default_reload_secs")]
    pub reload_secs: u64,
}

impl Default for ReputationConfig {
    fn default() -> Self {
        Self {
            blocklist: None,
            tor_exits: None,
            cloud_ranges: None,
            reload_secs: default_reload_secs(),
        }
    }
}

fn default_reload_secs() -> u64 {
    900
}

/// Where decision events go.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsConfig {
    /// Sinks to write to: `stdout`, `file`, `redis`.
    #[serde(default = "default_sinks")]
    pub sinks: Vec<String>,
    /// Queue length before events are dropped.
    #[serde(default = "default_queue")]
    pub queue: usize,
    /// File sink path.
    #[serde(default = "default_event_file")]
    pub file: PathBuf,
    /// Rotate the file at this size in bytes.
    #[serde(default = "default_file_max_bytes")]
    pub file_max_bytes: u64,
    /// Rotated files to keep.
    #[serde(default = "default_file_keep")]
    pub file_keep: u32,
    /// Redis stream key.
    #[serde(default = "default_stream")]
    pub redis_stream: String,
    /// Approximate stream length cap.
    #[serde(default = "default_stream_len")]
    pub redis_stream_maxlen: usize,
    /// Attach the masked model state to the event when Tier 2 ran, so the review UI can show
    /// it. The state is masked (section 7) but still sensitive to retain, so this is off by
    /// default. Requests that did not reach Tier 2 carry no context.
    #[serde(default)]
    pub include_context: bool,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            sinks: default_sinks(),
            queue: default_queue(),
            file: default_event_file(),
            file_max_bytes: default_file_max_bytes(),
            file_keep: default_file_keep(),
            redis_stream: default_stream(),
            redis_stream_maxlen: default_stream_len(),
            include_context: false,
        }
    }
}

fn default_sinks() -> Vec<String> {
    vec!["stdout".to_owned()]
}
fn default_queue() -> usize {
    8192
}
fn default_event_file() -> PathBuf {
    PathBuf::from("events.jsonl")
}
fn default_file_max_bytes() -> u64 {
    100 * 1024 * 1024
}
fn default_file_keep() -> u32 {
    5
}
fn default_stream() -> String {
    "merlon:events".to_owned()
}
fn default_stream_len() -> usize {
    100_000
}

/// Tier 2 judge settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeConfig {
    /// Backend used by profiles that don't choose one.
    #[serde(default = "default_backend")]
    pub default_backend: Backend,
    /// Deadline for one judge call, in milliseconds.
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    /// Tokens the model reads (the `max_len` of its `card.json`). Sets how much request text
    /// goes into the model state. A model whose card says fewer is refused at load.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: usize,
    /// Directory holding the active ONNX model version.
    #[serde(default = "default_registry")]
    pub registry: PathBuf,
    /// Remote (Python) judge service.
    pub remote: Option<RemoteJudgeConfig>,
    /// In-process ONNX model. Present means the model in `registry` is loaded at startup.
    pub onnx: Option<OnnxConfig>,
    /// Call Tier 2 at all. Off by default; turn it on once a judge is running.
    #[serde(default)]
    pub enabled: bool,
    /// Shadow mode: Tier 2 is called and its answers are logged, but the policy doesn't
    /// see them, so they change no decision. Turn off to let P2 to P5 act on the model.
    /// A route's own `judge` setting overrides this, which is how canary routes go live.
    #[serde(default = "default_true")]
    pub shadow: bool,
    /// `calibration.json` applied to every backend's answers (optional).
    pub calibration: Option<PathBuf>,
    /// Limits on Tier 2 calls.
    #[serde(default)]
    pub quota: QuotaConfig,
}

/// Where the in-process ONNX model runs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnnxConfig {
    /// `cpu` or `cuda`.
    #[serde(default)]
    pub provider: OnnxProvider,
    /// CUDA device index.
    #[serde(default)]
    pub device_id: i32,
    /// Path to the ONNX Runtime shared library (default: `ORT_DYLIB_PATH`, then the system's).
    pub library: Option<PathBuf>,
    /// Worker threads, each with its own session (and copy of the weights on GPU).
    #[serde(default = "default_onnx_workers")]
    pub workers: usize,
    /// Intra-op threads per CPU session (0 = ONNX Runtime's default).
    #[serde(default)]
    pub intra_threads: usize,
    /// Requests allowed to wait for a worker; beyond this they skip Tier 2.
    #[serde(default = "default_onnx_queue")]
    pub queue: usize,
    /// Inferences run on a new model before it takes traffic.
    #[serde(default = "default_onnx_warmup")]
    pub warmup: usize,
    /// How often to look for a new model version in the registry, in seconds (0 = never).
    #[serde(default = "default_onnx_watch")]
    pub watch_secs: u64,
}

fn default_onnx_workers() -> usize {
    1
}
fn default_onnx_queue() -> usize {
    64
}
fn default_onnx_warmup() -> usize {
    5
}
fn default_onnx_watch() -> u64 {
    15
}

/// Execution provider for the ONNX model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnnxProvider {
    /// CPU.
    #[default]
    Cpu,
    /// NVIDIA GPU (CUDA).
    Cuda,
}

/// Limits on Tier 2 calls. Over the limit, requests skip Tier 2 and are decided from
/// Tier 1 (the lowest-risk grey traffic is shed first as the global limit nears).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    /// Tier 2 calls per minute across all clients.
    #[serde(default = "default_global_quota")]
    pub global_per_min: u32,
    /// Tier 2 calls per minute for one client address.
    #[serde(default = "default_key_quota")]
    pub per_key_per_min: u32,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            global_per_min: default_global_quota(),
            per_key_per_min: default_key_quota(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_global_quota() -> u32 {
    6000
}
fn default_key_quota() -> u32 {
    60
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            default_backend: default_backend(),
            deadline_ms: default_deadline_ms(),
            max_tokens: default_max_tokens(),
            registry: default_registry(),
            remote: None,
            onnx: None,
            enabled: false,
            shadow: true,
            calibration: None,
            quota: QuotaConfig::default(),
        }
    }
}

fn default_backend() -> Backend {
    Backend::Onnx
}
fn default_max_tokens() -> usize {
    1024
}
fn default_deadline_ms() -> u64 {
    25
}
fn default_registry() -> PathBuf {
    PathBuf::from("models/current")
}

/// Remote judge service settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteJudgeConfig {
    /// Base URL of the Python judge service.
    pub url: String,
    /// PEM file with the CA that signed the service's certificate (https only).
    pub ca: Option<PathBuf>,
    /// PEM file with the client certificate followed by its key, for mTLS.
    pub client_identity: Option<PathBuf>,
}

/// Per-route settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Profile name (`config/profiles/<profile>.toml`).
    pub profile: String,
    /// Sensitive routes always go to Tier 2 and get a larger model budget.
    #[serde(default)]
    pub sensitive: bool,
    /// Decision when Tier 2 times out or errors.
    #[serde(default = "default_failure_mode")]
    pub failure_mode: FailureMode,
    /// Upstream override; defaults to the global default upstream.
    pub upstream: Option<String>,
    /// Mode override; defaults to the global mode.
    pub mode: Option<Mode>,
    /// Whether the policy acts on Tier 2 answers on this route (`live`) or only logs them
    /// (`shadow`); defaults to `judge.shadow`. Set `live` on canary routes first.
    pub judge: Option<JudgeMode>,
}

fn default_failure_mode() -> FailureMode {
    FailureMode::Log
}

/// How a `challenge` decision is delivered. Merlon builds no image CAPTCHA: either the
/// application (or an external service) handles the challenge, or Merlon serves its own
/// proof-of-work check (ADR 0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    /// Respond 401 with `WWW-Authenticate: Merlon-Challenge` and an `X-Merlon-Challenge`
    /// header carrying the reference id, for the application to act on.
    Status,
    /// Respond 302 to `challenge.url`, with the reference id in a `ref` query parameter.
    Redirect,
    /// Serve Merlon's own proof-of-work check. A client that solves it gets a signed,
    /// short-lived pass cookie, and isn't challenged again while it lasts (ADR 0028).
    Pow,
}

/// Challenge delivery settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeConfig {
    /// Delivery method.
    #[serde(default = "default_challenge_kind")]
    pub kind: ChallengeKind,
    /// Redirect target (required for `redirect`; must be an absolute http(s) URL or a
    /// path starting with `/`).
    pub url: Option<String>,
    /// Proof-of-work difficulty in leading zero bits of a SHA-256 hash. Each extra bit doubles
    /// the expected work (16 is about 65,000 hashes: around a second in a browser).
    #[serde(default = "default_pow_difficulty")]
    pub difficulty: u8,
    /// Harder puzzles for riskier requests: each step raises the difficulty from its `risk`
    /// up. Empty (the default) keeps `difficulty` for everyone. See
    /// [`ChallengeConfig::difficulty_for`].
    #[serde(default)]
    pub harder: Vec<DifficultyStep>,
    /// How long a pass cookie lasts, in seconds.
    #[serde(default = "default_pass_secs")]
    pub pass_secs: u64,
    /// Mark the pass cookie `Secure` (sent over HTTPS only). Turn off only for local testing
    /// over plain HTTP.
    #[serde(default = "default_true")]
    pub secure_cookie: bool,
    /// File holding the key that signs challenges and pass cookies (at least 32 bytes; for
    /// example 64 random hex characters). Required for `pow`. Never put the key in this file.
    pub secret_file: Option<PathBuf>,
    /// The previous key, still accepted while passes signed with it expire. For rotation.
    pub previous_secret_file: Option<PathBuf>,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            kind: default_challenge_kind(),
            url: None,
            difficulty: default_pow_difficulty(),
            harder: Vec::new(),
            pass_secs: default_pass_secs(),
            secure_cookie: true,
            secret_file: None,
            previous_secret_file: None,
        }
    }
}

/// One step of `policy.challenge.harder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DifficultyStep {
    /// The request's risk (0-100) from which this step applies.
    pub risk: u8,
    /// Proof-of-work difficulty for requests at or above `risk`.
    pub difficulty: u8,
}

impl ChallengeConfig {
    /// The proof-of-work difficulty for a request with this risk (0-100): the difficulty of
    /// the highest step whose `risk` it reaches, or the base `difficulty` below every step.
    pub fn difficulty_for(&self, risk: u8) -> u8 {
        self.harder
            .iter()
            .rev()
            .find(|s| risk >= s.risk)
            .map_or(self.difficulty, |s| s.difficulty)
    }
}

/// Checks `policy.challenge.harder`: risks rise from step to step, and so does the
/// difficulty, starting above the base and staying within the allowed range.
fn check_harder(c: &ChallengeConfig, errs: &mut Vec<String>) {
    let (mut risk, mut difficulty) = (0, c.difficulty);
    for (i, step) in c.harder.iter().enumerate() {
        let at = format!("policy.challenge.harder[{i}]");
        if step.risk <= risk || step.risk > 100 {
            errs.push(format!(
                "{at}.risk must be above the previous step's (or 0) and at most 100"
            ));
        }
        if step.difficulty <= difficulty || step.difficulty > 24 {
            errs.push(format!(
                "{at}.difficulty must be above the previous step's (or the base difficulty) \
                 and at most 24"
            ));
        }
        (risk, difficulty) = (step.risk, step.difficulty);
    }
}

fn default_pow_difficulty() -> u8 {
    16
}
fn default_pass_secs() -> u64 {
    1800
}

/// Shortest accepted challenge key, in bytes.
const MIN_CHALLENGE_KEY_BYTES: usize = 32;

/// The keys that sign proof-of-work challenges and pass cookies: the current one first, then
/// the previous one if set. Loaded from files at validation, so a reload picks up a rotated
/// key. `Debug` never shows them.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ChallengeKeys(pub Vec<Vec<u8>>);

impl std::fmt::Debug for ChallengeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChallengeKeys({} key(s))", self.0.len())
    }
}

/// Reads one challenge key file, trimming surrounding whitespace.
fn read_challenge_key(field: &str, path: &Path, errs: &mut Vec<String>) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let key = bytes.trim_ascii().to_vec();
            if key.len() < MIN_CHALLENGE_KEY_BYTES {
                errs.push(format!(
                    "policy.challenge.{field}: the key must be at least {MIN_CHALLENGE_KEY_BYTES} bytes"
                ));
                return None;
            }
            Some(key)
        }
        Err(e) => {
            // The error names the path, never the contents.
            errs.push(format!(
                "policy.challenge.{field}: cannot read {}: {e}",
                path.display()
            ));
            None
        }
    }
}

fn default_challenge_kind() -> ChallengeKind {
    ChallengeKind::Status
}

/// Policy engine settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Directory of profile files (`<name>.toml`).
    #[serde(default = "default_profiles_dir")]
    pub profiles_dir: PathBuf,
    /// Directory of JDM decision tables.
    #[serde(default = "default_policies_dir")]
    pub policies_dir: PathBuf,
    /// Let model scores alone produce `block` (docs/design.md 5.5 invariant 2). Off by default.
    #[serde(default)]
    pub allow_model_block: bool,
    /// Seconds in `Retry-After` on rate-limit responses.
    #[serde(default = "default_retry_after")]
    pub retry_after_secs: u32,
    /// Challenge delivery.
    #[serde(default)]
    pub challenge: ChallengeConfig,
    /// Threads evaluating decision tables.
    #[serde(default = "default_policy_workers")]
    pub workers: usize,
    /// How often to check config and policy files for changes, in seconds (0 = off;
    /// SIGHUP always reloads).
    #[serde(default = "default_watch_secs")]
    pub watch_secs: u64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profiles_dir: default_profiles_dir(),
            policies_dir: default_policies_dir(),
            allow_model_block: false,
            retry_after_secs: default_retry_after(),
            challenge: ChallengeConfig::default(),
            workers: default_policy_workers(),
            watch_secs: default_watch_secs(),
        }
    }
}

fn default_profiles_dir() -> PathBuf {
    PathBuf::from("config/profiles")
}
fn default_policies_dir() -> PathBuf {
    PathBuf::from("config/policies")
}
fn default_retry_after() -> u32 {
    60
}
fn default_policy_workers() -> usize {
    2
}
fn default_watch_secs() -> u64 {
    5
}

/// The file as deserialised, before semantic validation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfig {
    mode: Mode,
    #[serde(default)]
    server: ServerConfig,
    #[serde(default)]
    upstreams: BTreeMap<String, UpstreamConfig>,
    default_upstream: Option<String>,
    redis: Option<RedisConfig>,
    #[serde(default)]
    tier1: Tier1Config,
    #[serde(default)]
    judge: JudgeConfig,
    #[serde(default)]
    events: EventsConfig,
    #[serde(default)]
    policy: PolicyConfig,
    #[serde(default)]
    routes: BTreeMap<String, RouteConfig>,
}

impl RawConfig {
    pub(crate) fn validate(self) -> Result<Config, ValidationErrors> {
        let mut errs = Vec::new();

        if self.server.threads == 0 {
            errs.push("server.threads must be at least 1".to_owned());
        }
        if self.server.listen == self.server.admin_listen {
            errs.push("server.listen and server.admin_listen must differ".to_owned());
        }

        for p in &self.server.trusted_proxies {
            let ok = p.parse::<std::net::IpAddr>().is_ok() || {
                p.split_once('/').is_some_and(|(a, n)| {
                    a.parse::<std::net::IpAddr>().is_ok() && n.parse::<u8>().is_ok()
                })
            };
            if !ok {
                errs.push(format!(
                    "server.trusted_proxies: \"{p}\" is not an IP or CIDR prefix"
                ));
            }
        }

        let mut upstreams = BTreeMap::new();
        for (name, u) in &self.upstreams {
            match parse_http_url(&u.url) {
                Ok((host, port)) => {
                    upstreams.insert(
                        name.clone(),
                        Upstream {
                            name: Arc::from(name.as_str()),
                            host,
                            port,
                        },
                    );
                }
                Err(e) => errs.push(format!("upstreams.{name}.url: {e}")),
            }
        }

        let default_upstream = match (&self.default_upstream, self.upstreams.len()) {
            (Some(name), _) => {
                if !self.upstreams.contains_key(name) {
                    errs.push(format!(
                        "default_upstream \"{name}\" is not defined in [upstreams]"
                    ));
                }
                name.clone()
            }
            (None, 1) => self.upstreams.keys().next().cloned().unwrap_or_default(),
            (None, 0) => {
                errs.push("at least one [upstreams.<name>] entry is required".to_owned());
                String::new()
            }
            (None, _) => {
                errs.push(
                    "default_upstream is required when more than one upstream is defined"
                        .to_owned(),
                );
                String::new()
            }
        };

        if let Some(r) = &self.redis
            && !(r.url.starts_with("redis://") || r.url.starts_with("rediss://"))
        {
            errs.push("redis.url must start with redis:// or rediss://".to_owned());
        }

        let t1 = &self.tier1;
        if !(1..=2).contains(&t1.paranoia) {
            errs.push("tier1.paranoia must be 1 or 2".to_owned());
        }
        if t1.hot_above > 100 {
            errs.push("tier1.hot_above must be at most 100".to_owned());
        }
        if t1.clear_below > t1.hot_above {
            errs.push("tier1.clear_below must not exceed tier1.hot_above".to_owned());
        }

        if t1.sig_workers == 0 {
            errs.push("tier1.sig_workers must be at least 1".to_owned());
        }
        if t1.sig_timeout_ms == 0 || t1.sig_timeout_ms > 1_000 {
            errs.push("tier1.sig_timeout_ms must be between 1 and 1000".to_owned());
        }
        if t1.body_inspect_limit == 0 || t1.body_inspect_limit > (64 << 20) {
            errs.push("tier1.body_inspect_limit must be between 1 and 64 MiB".to_owned());
        }
        if t1.rate.hard_per_min < t1.rate.soft_per_min {
            errs.push("tier1.rate.hard_per_min must not be below soft_per_min".to_owned());
        }
        if t1.reputation.reload_secs == 0 {
            errs.push("tier1.reputation.reload_secs must be at least 1".to_owned());
        }
        for sink in &self.events.sinks {
            match sink.as_str() {
                "stdout" | "file" => {}
                "redis" if self.redis.is_none() => {
                    errs.push("events sink \"redis\" needs a [redis] section".to_owned());
                }
                "redis" => {}
                other => errs.push(format!(
                    "unknown events sink \"{other}\" (use stdout, file, redis)"
                )),
            }
        }
        if self.events.queue == 0 {
            errs.push("events.queue must be at least 1".to_owned());
        }

        let j = &self.judge;
        if !(16..=8192).contains(&j.max_tokens) {
            errs.push("judge.max_tokens must be between 16 and 8192".to_owned());
        }
        if j.deadline_ms == 0 || j.deadline_ms > 1_000 {
            errs.push("judge.deadline_ms must be between 1 and 1000".to_owned());
        }
        if let Some(remote) = &j.remote
            && let Err(e) = parse_http_url(&remote.url)
        {
            errs.push(format!("judge.remote.url: {e}"));
        }
        if j.enabled && j.default_backend == Backend::Onnx && j.onnx.is_none() {
            errs.push("judge.default_backend = \"onnx\" needs a [judge.onnx] section".to_owned());
        }
        if let Some(o) = &j.onnx {
            if o.workers == 0 || o.workers > 16 {
                errs.push("judge.onnx.workers must be between 1 and 16".to_owned());
            }
            if o.queue == 0 {
                errs.push("judge.onnx.queue must be at least 1".to_owned());
            }
            if o.warmup > 100 {
                errs.push("judge.onnx.warmup must be at most 100".to_owned());
            }
            if o.device_id < 0 {
                errs.push("judge.onnx.device_id must not be negative".to_owned());
            }
        }
        if j.quota.global_per_min == 0 || j.quota.per_key_per_min == 0 {
            errs.push("judge.quota limits must be at least 1".to_owned());
        }
        if j.default_backend == Backend::Remote && j.remote.is_none() {
            errs.push(
                "judge.default_backend = \"remote\" needs a [judge.remote] section".to_owned(),
            );
        }

        let pc = &self.policy;
        if pc.workers == 0 || pc.workers > 64 {
            errs.push("policy.workers must be between 1 and 64".to_owned());
        }
        if pc.retry_after_secs == 0 || pc.retry_after_secs > 86_400 {
            errs.push("policy.retry_after_secs must be between 1 and 86400".to_owned());
        }
        if pc.challenge.kind == ChallengeKind::Redirect {
            match pc.challenge.url.as_deref() {
                None => {
                    errs.push("policy.challenge.url is required for kind = \"redirect\"".to_owned())
                }
                Some(u) if u.contains(['\r', '\n']) => {
                    errs.push("policy.challenge.url must not contain line breaks".to_owned());
                }
                Some(u) if u.starts_with('/') && !u.starts_with("//") => {}
                Some(u) if u.starts_with("http://") || u.starts_with("https://") => {}
                Some(_) => errs.push(
                    "policy.challenge.url must be an http(s) URL or a path starting with /"
                        .to_owned(),
                ),
            }
        }
        let mut challenge_keys = ChallengeKeys::default();
        if pc.challenge.kind == ChallengeKind::Pow {
            if !(8..=24).contains(&pc.challenge.difficulty) {
                errs.push("policy.challenge.difficulty must be between 8 and 24".to_owned());
            }
            check_harder(&pc.challenge, &mut errs);
            if !(60..=86_400).contains(&pc.challenge.pass_secs) {
                errs.push("policy.challenge.pass_secs must be between 60 and 86400".to_owned());
            }
            match pc.challenge.secret_file.as_deref() {
                None => errs
                    .push("policy.challenge.secret_file is required for kind = \"pow\"".to_owned()),
                Some(path) => {
                    if let Some(k) = read_challenge_key("secret_file", path, &mut errs) {
                        challenge_keys.0.push(k);
                    }
                }
            }
            if let Some(path) = pc.challenge.previous_secret_file.as_deref()
                && let Some(k) = read_challenge_key("previous_secret_file", path, &mut errs)
            {
                challenge_keys.0.push(k);
            }
        }

        for (pattern, route) in &self.routes {
            if route.profile.is_empty() {
                errs.push(format!("routes.\"{pattern}\".profile must not be empty"));
            }
            if let Some(name) = &route.upstream
                && !self.upstreams.contains_key(name)
            {
                errs.push(format!(
                    "routes.\"{pattern}\".upstream \"{name}\" is not defined in [upstreams]"
                ));
            }
        }
        let routes = match RouteTable::new(self.routes) {
            Ok(t) => t,
            Err(mut e) => {
                errs.append(&mut e);
                RouteTable::default()
            }
        };

        if !errs.is_empty() {
            return Err(ValidationErrors(errs));
        }
        Ok(Config {
            mode: self.mode,
            server: self.server,
            upstreams,
            default_upstream: Arc::from(default_upstream),
            redis: self.redis,
            tier1: self.tier1,
            judge: self.judge,
            events: self.events,
            policy: self.policy,
            challenge_keys,
            routes,
        })
    }
}

/// Parses an `http://host[:port][/]` URL into host and port.
fn parse_http_url(url: &str) -> Result<(String, u16), String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("not a valid URL ({e})"))?;
    match uri.scheme_str() {
        Some("http") => {}
        Some("https") => {
            return Err("https upstreams are not supported yet; use http".to_owned());
        }
        _ => return Err("URL must start with http://".to_owned()),
    }
    let host = uri
        .host()
        .filter(|h| !h.is_empty())
        .ok_or("URL has no host")?;
    if uri.path_and_query().is_some_and(|pq| pq.as_str() != "/") {
        return Err("URL must not have a path or query".to_owned());
    }
    // IPv6 literals come back bracketed; strip them so the host resolves as an address.
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    Ok((host, uri.port_u16().unwrap_or(80)))
}
