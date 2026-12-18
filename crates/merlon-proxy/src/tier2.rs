// SPDX-License-Identifier: Apache-2.0

//! Tier 2 routing: decide whether a request goes to the judge, call it under a deadline,
//! and reduce its answers to the few numbers the policy and the events need.
//!
//! A request goes to Tier 2 only if Tier 1 hasn't already decided it (no hard rule) and it
//! is either in the grey/hot band or on a sensitive route. Quotas cap the calls; as the
//! global cap nears, the lowest-risk grey requests are shed first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use merlon_config::{Backend, Config, OnnxConfig, OnnxProvider, QuotaConfig};
use merlon_judge::{
    Calibrated, Calibration, Judge, JudgeRequest, JudgeResponse, OnnxJudge, OnnxOptions, Provider,
    Question, QuestionKind, RemoteJudge, RemoteOptions, StubJudge, default_questions,
};
use merlon_policy::Profile;
use merlon_tier1::Band;

/// What Tier 2 produced for one request.
#[derive(Debug, Clone, PartialEq)]
pub enum T2Outcome {
    /// Not needed (disabled, clear band, or Tier 1 already decided).
    NotNeeded,
    /// Skipped because of a quota; the reason is `global`, `key` or `load`.
    Shed(&'static str),
    /// The judge answered.
    Answered(T2Answer),
    /// The call failed. `label` is a [`merlon_judge::JudgeError::label`].
    Failed {
        /// Why.
        label: &'static str,
        /// Wall time spent.
        ms: f32,
    },
}

/// The numbers taken from a judge response.
#[derive(Debug, Clone, PartialEq)]
pub struct T2Answer {
    /// P(malicious), calibrated.
    pub p_malicious: f32,
    /// Most likely category (`none` if the profile doesn't ask).
    pub category: String,
    /// Severity 1 to 5.
    pub severity: u8,
    /// Confidence in the `malicious` answer.
    pub confidence: f32,
    /// Model name.
    pub model: String,
    /// Calibration version.
    pub cal: String,
    /// Wall time of the call.
    pub ms: f32,
}

/// Reduces a response to the policy's inputs.
pub fn summarise(resp: &JudgeResponse, ms: f32) -> Option<T2Answer> {
    let mal = resp.answers.get("malicious")?;
    let p_malicious = *mal.dist.get("true")?;
    let category = resp
        .answers
        .get("category")
        .and_then(|a| a.top())
        .map_or("none", |(k, _)| k)
        .to_owned();
    let severity = resp
        .answers
        .get("severity")
        .and_then(|a| {
            a.expected
                .or_else(|| a.top().and_then(|(k, _)| k.parse().ok()))
        })
        .map_or(1, |v| v.round().clamp(1.0, 5.0) as u8);
    Some(T2Answer {
        p_malicious,
        category,
        severity,
        confidence: mal.confidence,
        model: resp.model.clone(),
        cal: resp.calibration.clone(),
        ms,
    })
}

#[derive(Debug, Default)]
struct QuotaState {
    minute: u64,
    global: u32,
    keys: HashMap<IpAddr, u32>,
}

/// Fixed-window (one minute) counters for Tier 2 calls.
#[derive(Debug, Default)]
pub struct Quota {
    state: Mutex<QuotaState>,
}

/// Remember at most this many client addresses per window; past it the table is reset
/// (the global cap still holds).
const MAX_KEYS: usize = 50_000;

impl Quota {
    #[allow(clippy::too_many_arguments)] // plain values keep the call sites and tests simple
    /// Tries to admit one call. `risk` is `t1Risk`; sensitive routes are never shed for
    /// load, only for the hard caps.
    pub fn admit(
        &self,
        now_secs: u64,
        key: IpAddr,
        risk: u8,
        sensitive: bool,
        q: &QuotaConfig,
        clear_below: u8,
        hot_above: u8,
    ) -> Result<(), &'static str> {
        let minute = now_secs / 60;
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.minute != minute {
            *s = QuotaState {
                minute,
                ..QuotaState::default()
            };
        }
        if s.global >= q.global_per_min {
            return Err("global");
        }
        if !sensitive {
            // Above half load, raise the minimum risk that gets a call: from `clear_below`
            // at 50% load up to `hot_above` at 100%.
            let load = f64::from(s.global) / f64::from(q.global_per_min);
            if load > 0.5 {
                let span = f64::from(hot_above.saturating_sub(clear_below));
                let needed = f64::from(clear_below) + span * (load - 0.5) * 2.0;
                if f64::from(risk) < needed {
                    return Err("load");
                }
            }
        }
        if s.keys.len() >= MAX_KEYS && !s.keys.contains_key(&key) {
            s.keys.clear();
        }
        let used = s.keys.entry(key).or_insert(0);
        if *used >= q.per_key_per_min {
            return Err("key");
        }
        *used += 1;
        s.global += 1;
        Ok(())
    }
}

/// The in-process model's slot. Empty until a model is loaded: the proxy starts without one
/// when the registry is still empty, and the registry watcher fills the slot later.
pub type OnnxSlot = Arc<ArcSwapOption<OnnxJudge>>;

/// Where the in-process model comes from, so the registry watcher can load it later.
#[derive(Debug, Clone)]
pub struct OnnxSource {
    pub registry: PathBuf,
    pub options: OnnxOptions,
    /// Tier 2 is off, or was just switched on and the model is not loaded yet. Requests for
    /// the in-process model skip Tier 2 meanwhile, as if it were still off, rather than
    /// failing over to the route's failure mode. Shared by every clone.
    warming: Arc<AtomicBool>,
}

impl OnnxSource {
    fn new(cfg: &Config, o: &OnnxConfig) -> Self {
        Self {
            registry: cfg.judge.registry.clone(),
            options: OnnxOptions {
                library: o.library.clone(),
                provider: match o.provider {
                    OnnxProvider::Cpu => Provider::Cpu,
                    OnnxProvider::Cuda => Provider::Cuda {
                        device_id: o.device_id,
                    },
                },
                workers: o.workers,
                intra_threads: o.intra_threads,
                queue: o.queue,
                warmup: o.warmup,
                min_model_tokens: cfg.judge.max_tokens,
            },
            warming: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether the model is held back or still loading after Tier 2 was switched on.
    pub fn is_warming(&self) -> bool {
        self.warming.load(Ordering::Relaxed)
    }

    /// Marks the model as held back (Tier 2 off) or settled (loaded, or found missing).
    pub fn set_warming(&self, warming: bool) {
        self.warming.store(warming, Ordering::Relaxed);
    }

    /// Loads the model, or `Ok(None)` if the registry path does not exist yet (for example
    /// before the model-pull Job has run). A registry that exists but does not load is an
    /// error. Blocking: the model loads and warms up.
    pub fn load_if_present(&self) -> Result<Option<OnnxJudge>, String> {
        match std::fs::metadata(&self.registry) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => OnnxJudge::load(self.registry.clone(), self.options.clone()).map(Some),
        }
    }
}

/// The judge backends and the routing around them.
pub struct Tier2 {
    onnx: OnnxSlot,
    onnx_source: Option<OnnxSource>,
    remote: Option<Arc<dyn Judge>>,
    stub: Arc<dyn Judge>,
    quota: Quota,
}

impl std::fmt::Debug for Tier2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tier2")
            .field("onnx", &self.onnx.load().is_some())
            .field("remote", &self.remote.is_some())
            .finish_non_exhaustive()
    }
}

impl Tier2 {
    /// Builds the backends the config describes. Backends are built even while
    /// `judge.enabled` is false so it can be switched on by a reload. The in-process model is
    /// the exception: while Tier 2 is off and the registry is watched, it is not loaded (it
    /// costs memory for nothing); the watcher loads it once a reload switches Tier 2 on.
    /// Changing URLs, certificates or the calibration file needs a restart.
    pub fn new(cfg: &Config) -> Result<Self, String> {
        let wrap = |j: Arc<dyn Judge>| -> Result<Arc<dyn Judge>, String> {
            match &cfg.judge.calibration {
                Some(path) => Ok(Arc::new(Calibrated::new(j, Calibration::from_file(path)?))),
                None => Ok(j),
            }
        };
        let read =
            |p: &std::path::Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let remote = match &cfg.judge.remote {
            Some(r) => {
                let opts = RemoteOptions {
                    url: r.url.clone(),
                    ca_pem: r.ca.as_deref().map(read).transpose()?,
                    client_identity_pem: r.client_identity.as_deref().map(read).transpose()?,
                };
                Some(wrap(Arc::new(RemoteJudge::new(&opts)?))?)
            }
            None => None,
        };
        // The model carries its own calibration (calibration.json next to it), applied inside
        // the judge so a hot swap changes both together.
        let (onnx, onnx_source) = match &cfg.judge.onnx {
            Some(o) => {
                let source = OnnxSource::new(cfg, o);
                // Without a watcher nothing could load it later, so load it now regardless.
                let deferred = !cfg.judge.enabled && o.watch_secs > 0;
                source.set_warming(deferred);
                if deferred {
                    tracing::info!(
                        "Tier 2 is off: the onnx model is not loaded until a reload switches it on"
                    );
                }
                let judge = match (!deferred)
                    .then(|| source.load_if_present())
                    .transpose()
                    .map(Option::flatten)
                    .map_err(|e| format!("judge.onnx: {e}"))?
                {
                    Some(judge) => {
                        tracing::info!(
                            model = %judge.version(),
                            calibration = %judge.calibration_version(),
                            "onnx judge loaded"
                        );
                        Some(Arc::new(judge))
                    }
                    None if deferred => None,
                    // No model yet: start anyway so clean traffic flows. Tier 2 answers
                    // "unavailable" (the route's failure mode applies) until the watcher
                    // finds a model in the registry.
                    None if o.watch_secs > 0 => {
                        tracing::warn!(
                            registry = %source.registry.display(),
                            "no onnx model in the registry yet; Tier 2 is unavailable until one \
                             appears"
                        );
                        None
                    }
                    None => {
                        return Err(format!(
                            "judge.onnx: {} does not exist, and judge.onnx.watch_secs is 0, so \
                             a model added later would never be loaded",
                            source.registry.display()
                        ));
                    }
                };
                (Arc::new(ArcSwapOption::new(judge)), Some(source))
            }
            None => (Arc::new(ArcSwapOption::empty()), None),
        };
        Ok(Self {
            onnx,
            onnx_source,
            remote,
            stub: wrap(Arc::new(StubJudge))?,
            quota: Quota::default(),
        })
    }

    /// The in-process model currently loaded, if any.
    pub fn onnx(&self) -> Option<Arc<OnnxJudge>> {
        self.onnx.load_full()
    }

    /// The model slot and where to load from, for the registry watcher. `None` when no
    /// in-process model is configured.
    pub fn onnx_watch(&self) -> Option<(OnnxSlot, OnnxSource)> {
        self.onnx_source
            .clone()
            .map(|source| (Arc::clone(&self.onnx), source))
    }

    /// Whether Tier 2 should look at this request, and the quota decision.
    #[allow(clippy::too_many_arguments)]
    pub fn route(
        &self,
        cfg: &Config,
        band: Band,
        hard_rule: bool,
        sensitive: bool,
        risk: u8,
        client: IpAddr,
        now_secs: u64,
    ) -> Result<bool, &'static str> {
        if !cfg.judge.enabled || hard_rule || (band == Band::Clear && !sensitive) {
            return Ok(false);
        }
        self.quota
            .admit(
                now_secs,
                client,
                risk,
                sensitive,
                &cfg.judge.quota,
                cfg.tier1.clear_below,
                cfg.tier1.hot_above,
            )
            .map(|()| true)
    }

    /// Calls the judge for `profile`, under the configured deadline.
    pub async fn call(
        &self,
        cfg: &Config,
        profile_name: &str,
        profile: Option<&Profile>,
        state: String,
    ) -> T2Outcome {
        let backend = match profile.and_then(|p| p.backend.as_deref()) {
            Some("stub") => Backend::Stub,
            Some("remote") => Backend::Remote,
            Some("onnx") => Backend::Onnx,
            _ => cfg.judge.default_backend,
        };
        let onnx: Option<Arc<dyn Judge>> = self.onnx.load_full().map(|j| j as Arc<dyn Judge>);
        if backend == Backend::Onnx
            && onnx.is_none()
            && self
                .onnx_source
                .as_ref()
                .is_some_and(OnnxSource::is_warming)
        {
            // Just switched on and the model is still loading: behave as if Tier 2 were still
            // off for this request.
            return T2Outcome::NotNeeded;
        }
        let judge: Option<&Arc<dyn Judge>> = match backend {
            Backend::Stub => Some(&self.stub),
            Backend::Remote => self.remote.as_ref(),
            Backend::Onnx => onnx.as_ref(),
        };
        let started = Instant::now();
        let Some(judge) = judge else {
            return T2Outcome::Failed {
                label: "unavailable",
                ms: 0.0,
            };
        };
        let req = JudgeRequest {
            state,
            questions: questions_for(profile),
            profile: profile_name.to_owned(),
        };
        let deadline = Duration::from_millis(cfg.judge.deadline_ms);
        // The deadline is enforced here as well as inside the backend, as a backstop.
        let result = tokio::time::timeout(deadline, judge.judge(req, deadline)).await;
        let ms = started.elapsed().as_secs_f32() * 1000.0;
        match result {
            Err(_) => T2Outcome::Failed {
                label: "timeout",
                ms,
            },
            Ok(Err(e)) => T2Outcome::Failed {
                label: e.label(),
                ms,
            },
            Ok(Ok(resp)) => match summarise(&resp, ms) {
                Some(a) => T2Outcome::Answered(a),
                None => T2Outcome::Failed {
                    label: "bad_response",
                    ms,
                },
            },
        }
    }
}

/// The profile's questions, or the three defaults.
pub fn questions_for(profile: Option<&Profile>) -> Vec<Question> {
    let Some(p) = profile.filter(|p| !p.questions.is_empty()) else {
        return default_questions();
    };
    p.questions
        .iter()
        .map(|q| Question {
            id: q.id.clone(),
            text: q.text.clone(),
            kind: match q.kind.as_str() {
                "choice" => QuestionKind::Choice {
                    options: q.options.clone(),
                },
                "scale" => QuestionKind::Scale {
                    options: q.options.clone(),
                },
                _ => QuestionKind::Boolean,
            },
        })
        .collect()
}

#[cfg(test)]
mod tests;
