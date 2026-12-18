// SPDX-License-Identifier: Apache-2.0

//! Worker threads that own the ZEN engines.
//!
//! ZEN's evaluation futures and decision graphs use `Rc` internally, so they are not
//! `Send` and can't be awaited from Pingora's multi-threaded request path. Instead a few
//! plain threads, each with its own single-threaded runtime, own the engines and take
//! jobs over a bounded channel. Callers await a oneshot reply, which is `Send`.
//! A full queue or a dead worker never blocks a request: the caller falls back to a
//! decision from Tier 1 alone.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::oneshot;

use crate::engine::{Decision, PolicyEngine};
use crate::input::{HardRuleKind, PolicyInput, RouteIn, T1In, T2In, T2Status};
use crate::store::{PolicyError, Snapshot};

const QUEUE: usize = 4096;

pub(crate) enum Job {
    Decide {
        snapshot: Arc<Snapshot>,
        profile: String,
        input: Box<PolicyInput>,
        reply: oneshot::Sender<Option<Decision>>,
    },
    Validate {
        json: Vec<u8>,
        allow_model_block: bool,
        reply: oneshot::Sender<Result<(), PolicyError>>,
    },
}

/// Handle to the worker threads.
#[derive(Debug)]
pub(crate) struct Pool {
    tx: SyncSender<Job>,
}

impl Pool {
    pub(crate) fn spawn(threads: usize) -> std::io::Result<Self> {
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..threads.max(1) {
            let rx = Arc::clone(&rx);
            std::thread::Builder::new()
                .name(format!("merlon-policy-{i}"))
                .spawn(move || run(&rx))?;
        }
        Ok(Self { tx })
    }

    /// Queues a job. Returns false if the queue is full or the workers are gone.
    pub(crate) fn submit(&self, job: Job) -> bool {
        match self.tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                tracing::warn!("policy queue full; deciding from Tier 1 alone");
                false
            }
            Err(TrySendError::Disconnected(_)) => {
                tracing::error!("policy workers are not running");
                false
            }
        }
    }
}

struct Cache {
    snapshot_id: u64,
    engines: HashMap<String, PolicyEngine>,
}

fn run(rx: &Mutex<Receiver<Job>>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "policy worker could not start a runtime");
            return;
        }
    };
    let mut cache = Cache {
        snapshot_id: u64::MAX,
        engines: HashMap::new(),
    };
    loop {
        // Hold the lock only while waiting for a job, not while evaluating it.
        let job = {
            let guard = rx.lock().unwrap_or_else(PoisonError::into_inner);
            guard.recv()
        };
        let Ok(job) = job else { return };
        match job {
            Job::Decide {
                snapshot,
                profile,
                input,
                reply,
            } => {
                if cache.snapshot_id != snapshot.id {
                    cache = rebuild(&snapshot);
                }
                let engine = cache
                    .engines
                    .get(&profile)
                    .or_else(|| cache.engines.get("default"));
                let decision = engine.map(|e| rt.block_on(e.evaluate(&input)));
                let _ = reply.send(decision);
            }
            Job::Validate {
                json,
                allow_model_block,
                reply,
            } => {
                let result = rt.block_on(validate(&json, allow_model_block));
                let _ = reply.send(result);
            }
        }
    }
}

fn rebuild(snapshot: &Snapshot) -> Cache {
    let mut engines = HashMap::new();
    for (name, table) in &snapshot.tables {
        match PolicyEngine::from_json(&table.json, snapshot.allow_model_block) {
            Ok(e) => {
                engines.insert(name.clone(), e);
            }
            // Tables were validated when loaded, so this only happens on a bug.
            Err(e) => tracing::error!(profile = %name, error = %e, "policy table failed to build"),
        }
    }
    Cache {
        snapshot_id: snapshot.id,
        engines,
    }
}

async fn validate(json: &[u8], allow_model_block: bool) -> Result<(), PolicyError> {
    let engine = PolicyEngine::from_json(json, allow_model_block)?;
    for input in smoke_inputs() {
        engine.evaluate_table(&input).await?;
    }
    Ok(())
}

/// Inputs a table must handle without error and with a valid action. Catches tables
/// that load but fail on real traffic (a missing default row, a typo in a field name).
fn smoke_inputs() -> Vec<PolicyInput> {
    let mut v = Vec::new();
    for hard in [
        HardRuleKind::None,
        HardRuleKind::CrsCritical,
        HardRuleKind::Blocklist,
        HardRuleKind::RateLimit,
    ] {
        for (status, p, sev, conf) in [
            (T2Status::Skipped, 0.0, 1, 1.0),
            (T2Status::Ok, 0.99, 5, 0.9),
            (T2Status::Ok, 0.85, 3, 0.9),
            (T2Status::Ok, 0.65, 2, 0.9),
            (T2Status::Ok, 0.10, 1, 0.3),
            (T2Status::Failed, 0.0, 1, 1.0),
        ] {
            for sensitive in [false, true] {
                v.push(PolicyInput {
                    t1: T1In {
                        risk: 30,
                        crs_score: 0,
                        hard_rule: hard,
                    },
                    t2: T2In {
                        status,
                        p_malicious: p,
                        category: "credential_stuffing".to_owned(),
                        severity: sev,
                        confidence: conf,
                    },
                    route: RouteIn {
                        sensitive,
                        failure_mode: "challenge".to_owned(),
                    },
                    second_signal: sensitive,
                });
            }
        }
    }
    v
}
