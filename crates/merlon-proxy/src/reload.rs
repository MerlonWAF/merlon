// SPDX-License-Identifier: Apache-2.0

//! Hot reload of the config file and the policy files.
//!
//! A reload is triggered by SIGHUP or by a change in a watched file (checked every
//! `policy.watch_secs`). Policies reload first, then the config, which is only accepted
//! if every route's profile exists. Anything invalid leaves the previous version
//! active and is logged and counted.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use merlon_config::{Config, ConfigStore};
use merlon_policy::PolicySet;
use pingora::server::ShutdownWatch;

use crate::metrics::Metrics;

/// Files whose change triggers a reload: path, modification time and size.
type Fingerprint = Vec<(PathBuf, Option<(SystemTime, u64)>)>;

/// Reloads config and policies.
#[derive(Debug)]
pub struct Reloader {
    store: Arc<ConfigStore>,
    policies: Arc<PolicySet>,
    metrics: Arc<Metrics>,
    profiles_dir: PathBuf,
    policies_dir: PathBuf,
}

/// Checks that every profile a config's routes name has a loaded decision table.
pub fn check_profiles(cfg: &Config, policies: &PolicySet) -> Result<(), String> {
    let missing: Vec<String> = cfg
        .routes
        .profiles()
        .into_iter()
        .filter(|p| !policies.has_profile(p))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "routes use profiles with no policy: {}",
            missing.join(", ")
        ))
    }
}

impl Reloader {
    /// Creates a reloader. The policy directories are fixed at startup.
    pub fn new(store: Arc<ConfigStore>, policies: Arc<PolicySet>, metrics: Arc<Metrics>) -> Self {
        let cfg = store.current();
        Self {
            profiles_dir: cfg.policy.profiles_dir.clone(),
            policies_dir: cfg.policy.policies_dir.clone(),
            store,
            policies,
            metrics,
        }
    }

    /// Reloads policies, then the config. Never panics; failures keep the old versions.
    pub async fn reload(&self) {
        match self.policies.reload().await {
            Ok(()) => {
                self.metrics.observe_reload("policy", true);
                tracing::info!("policies reloaded");
            }
            Err(e) => {
                self.metrics.observe_reload("policy", false);
                tracing::error!(error = %e, "policy reload rejected; keeping the previous version");
            }
        }
        let policies = &self.policies;
        match self
            .store
            .reload_checked(|cfg| check_profiles(cfg, policies))
        {
            Ok(cfg) => {
                self.metrics.observe_reload("config", true);
                tracing::info!(mode = ?cfg.mode, "config reloaded");
            }
            Err(e) => {
                self.metrics.observe_reload("config", false);
                tracing::error!(error = %e, "config reload rejected; keeping the previous version");
            }
        }
    }

    fn fingerprint(&self) -> Fingerprint {
        let mut paths = vec![self.store.path().to_path_buf()];
        for dir in [&self.profiles_dir, &self.policies_dir] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                paths.extend(entries.filter_map(Result::ok).map(|e| e.path()));
            }
        }
        paths.sort();
        paths
            .into_iter()
            .map(|p| {
                let meta = std::fs::metadata(&p)
                    .ok()
                    .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
                (p, meta)
            })
            .collect()
    }

    /// Runs until shutdown: reload on SIGHUP or when a watched file changes.
    pub async fn run(self: Arc<Self>, mut shutdown: ShutdownWatch) {
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGHUP; file watching still works");
                None
            }
        };
        let mut seen = self.fingerprint();
        loop {
            let watch = self.store.current().policy.watch_secs;
            let tick = async {
                if watch == 0 {
                    std::future::pending::<()>().await;
                } else {
                    tokio::time::sleep(Duration::from_secs(watch)).await;
                }
            };
            let signalled = async {
                match hup.as_mut() {
                    Some(s) => {
                        s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                () = signalled => {
                    tracing::info!("SIGHUP received");
                    self.reload().await;
                    seen = self.fingerprint();
                }
                () = tick => {
                    let now = self.fingerprint();
                    if now != seen {
                        tracing::info!("config or policy files changed");
                        seen = now;
                        self.reload().await;
                    }
                }
            }
        }
    }
}
