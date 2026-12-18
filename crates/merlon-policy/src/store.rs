// SPDX-License-Identifier: Apache-2.0

//! Profiles and decision tables on disk, with validated hot reload.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::Deserialize;

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::oneshot;

use crate::engine::Decision;
use crate::input::{Action, PolicyInput};
use crate::worker::{Job, Pool};

/// Why policy loading failed.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// A file couldn't be read.
    #[error("{path}: {message}")]
    Io {
        /// The file.
        path: String,
        /// What went wrong.
        message: String,
    },
    /// A profile file is malformed.
    #[error("profile {0}")]
    Profile(String),
    /// A decision table is malformed or misbehaves.
    #[error("decision table: {0}")]
    Table(String),
}

/// `config/profiles/<name>.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Decision table file name in the policies directory.
    pub policy: String,
    /// Tier 2 backend for this profile (`onnx`, `remote` or `stub`); the global default if unset.
    #[serde(default)]
    pub backend: Option<String>,
    /// Questions for Tier 2. Empty means the three defaults (malicious, category,
    /// severity). If set, it must include a boolean question with id `malicious`.
    #[serde(default)]
    pub questions: Vec<ProfileQuestion>,
}

/// A Tier 2 question as written in a profile file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileQuestion {
    /// Answer key.
    pub id: String,
    /// `boolean`, `choice` or `scale`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The question in words.
    pub text: Option<String>,
    /// Options, for `choice` and `scale`.
    #[serde(default)]
    pub options: Vec<String>,
}

impl Profile {
    fn validate(&self) -> Result<(), String> {
        if let Some(b) = &self.backend
            && !matches!(b.as_str(), "onnx" | "remote" | "stub")
        {
            return Err(format!("backend \"{b}\" must be onnx, remote or stub"));
        }
        if self.questions.is_empty() {
            return Ok(());
        }
        let mut seen = std::collections::HashSet::new();
        for q in &self.questions {
            if !seen.insert(q.id.as_str()) {
                return Err(format!("question \"{}\" is listed twice", q.id));
            }
            match q.kind.as_str() {
                "boolean" if q.options.is_empty() => {}
                "boolean" => return Err(format!("boolean question \"{}\" takes no options", q.id)),
                "choice" | "scale" if (1..=20).contains(&q.options.len()) => {}
                "choice" | "scale" => {
                    return Err(format!("question \"{}\" needs 1 to 20 options", q.id));
                }
                other => return Err(format!("question \"{}\": unknown type \"{other}\"", q.id)),
            }
        }
        match self.questions.iter().find(|q| q.id == "malicious") {
            Some(q) if q.kind == "boolean" => Ok(()),
            _ => Err("questions must include a boolean question with id \"malicious\"".to_owned()),
        }
    }
}

/// One validated decision table.
pub(crate) struct Table {
    pub(crate) profile: Arc<Profile>,
    pub(crate) version: String,
    pub(crate) json: Vec<u8>,
}

/// A consistent set of tables. Workers rebuild their engines when the id changes.
pub(crate) struct Snapshot {
    pub(crate) id: u64,
    pub(crate) allow_model_block: bool,
    pub(crate) tables: HashMap<String, Table>,
}

static SNAPSHOT_IDS: AtomicU64 = AtomicU64::new(0);

/// All profiles, each with its decision table.
pub struct PolicySet {
    profiles_dir: PathBuf,
    policies_dir: PathBuf,
    allow_model_block: bool,
    current: ArcSwap<Snapshot>,
    pool: Pool,
}

impl std::fmt::Debug for PolicySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicySet")
            .field("profiles", &self.profile_names())
            .finish_non_exhaustive()
    }
}

fn io_err(path: &Path, e: &std::io::Error) -> PolicyError {
    PolicyError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    }
}

/// FNV-1a over the file bytes: a short, stable version label (not a security hash).
fn version_of(profile: &str, bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{profile}@{:08x}", h & 0xffff_ffff)
}

impl PolicySet {
    /// Loads and validates every profile. Fails if anything is wrong, so a typo is
    /// caught at startup rather than on the first request.
    pub async fn load(
        profiles_dir: impl Into<PathBuf>,
        policies_dir: impl Into<PathBuf>,
        allow_model_block: bool,
        workers: usize,
    ) -> Result<Self, PolicyError> {
        let pool = Pool::spawn(workers)
            .map_err(|e| PolicyError::Table(format!("cannot start policy workers: {e}")))?;
        let set = Self {
            profiles_dir: profiles_dir.into(),
            policies_dir: policies_dir.into(),
            allow_model_block,
            current: ArcSwap::from_pointee(Snapshot {
                id: SNAPSHOT_IDS.fetch_add(1, Ordering::Relaxed),
                allow_model_block,
                tables: HashMap::new(),
            }),
            pool,
        };
        let loaded = set.read().await?;
        set.current.store(Arc::new(loaded));
        Ok(set)
    }

    async fn read(&self) -> Result<Snapshot, PolicyError> {
        let mut out = HashMap::new();
        let entries =
            std::fs::read_dir(&self.profiles_dir).map_err(|e| io_err(&self.profiles_dir, &e))?;
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        paths.sort();
        for path in paths {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_owned();
            let text = std::fs::read_to_string(&path).map_err(|e| io_err(&path, &e))?;
            let profile: Profile = toml::from_str(&text)
                .map_err(|e| PolicyError::Profile(format!("{}: {e}", path.display())))?;
            let table_path = self.policies_dir.join(&profile.policy);
            profile
                .validate()
                .map_err(|e| PolicyError::Profile(format!("{}: {e}", path.display())))?;
            // Table names come from the config; keep them inside the policies directory.
            if profile.policy.contains(['/', '\\']) || profile.policy.starts_with('.') {
                return Err(PolicyError::Profile(format!(
                    "{}: policy \"{}\" must be a plain file name",
                    path.display(),
                    profile.policy
                )));
            }
            let bytes = std::fs::read(&table_path).map_err(|e| io_err(&table_path, &e))?;
            self.validate(&bytes)
                .await
                .map_err(|e| PolicyError::Table(format!("{}: {e}", table_path.display())))?;
            out.insert(
                name.clone(),
                Table {
                    profile: Arc::new(profile),
                    version: version_of(&name, &bytes),
                    json: bytes,
                },
            );
        }
        if out.is_empty() {
            return Err(PolicyError::Profile(format!(
                "no profiles (*.toml) in {}",
                self.profiles_dir.display()
            )));
        }
        Ok(Snapshot {
            id: SNAPSHOT_IDS.fetch_add(1, Ordering::Relaxed),
            allow_model_block: self.allow_model_block,
            tables: out,
        })
    }

    async fn validate(&self, json: &[u8]) -> Result<(), PolicyError> {
        let (reply, rx) = oneshot::channel();
        let job = Job::Validate {
            json: json.to_vec(),
            allow_model_block: self.allow_model_block,
            reply,
        };
        if !self.pool.submit(job) {
            return Err(PolicyError::Table(
                "policy workers are unavailable".to_owned(),
            ));
        }
        rx.await
            .map_err(|_| PolicyError::Table("policy worker stopped".to_owned()))?
    }

    /// Re-reads everything. On any error the previous tables stay active.
    pub async fn reload(&self) -> Result<(), PolicyError> {
        let loaded = self.read().await?;
        self.current.store(Arc::new(loaded));
        Ok(())
    }

    /// Profile names currently loaded.
    pub fn profile_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.current.load().tables.keys().cloned().collect();
        v.sort();
        v
    }

    /// A profile's settings, falling back to `default`.
    pub fn profile(&self, name: &str) -> Option<Arc<Profile>> {
        let snap = self.current.load();
        snap.tables
            .get(name)
            .or_else(|| snap.tables.get("default"))
            .map(|t| Arc::clone(&t.profile))
    }

    /// Whether a profile exists.
    pub fn has_profile(&self, name: &str) -> bool {
        self.current.load().tables.contains_key(name)
    }

    /// Version label of a profile's table, e.g. `login@1a2b3c4d`.
    pub fn version(&self, profile: &str) -> Option<String> {
        self.current
            .load()
            .tables
            .get(profile)
            .map(|t| t.version.clone())
    }

    /// Decides for `profile`, falling back to `default` if it is unknown. Returns the
    /// decision and the version label of the table used. Never fails: if the workers
    /// are saturated or gone, the answer comes from the Tier 1 hard rule alone (`E1`).
    pub async fn decide(&self, profile: &str, input: &PolicyInput) -> (Decision, String) {
        let snapshot = self.current.load_full();
        let name = if snapshot.tables.contains_key(profile) {
            profile
        } else {
            "default"
        };
        let version = snapshot
            .tables
            .get(name)
            .map_or_else(|| "none".to_owned(), |t| t.version.clone());
        let (reply, rx) = oneshot::channel();
        let job = Job::Decide {
            snapshot,
            profile: name.to_owned(),
            input: Box::new(input.clone()),
            reply,
        };
        if self.pool.submit(job)
            && let Ok(Some(decision)) = rx.await
        {
            return (decision, version);
        }
        (
            Decision {
                action: input.t1.hard_rule.action().unwrap_or(Action::Log),
                rule_id: "E1".to_owned(),
                reason: "policy unavailable; deciding from Tier 1 alone".to_owned(),
            },
            version,
        )
    }
}

#[cfg(test)]
mod tests;
