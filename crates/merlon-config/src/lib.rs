// SPDX-License-Identifier: Apache-2.0

//! Typed Merlon configuration.
//!
//! [`Config::from_toml_str`] parses and validates a whole config in one step, so a
//! [`Config`] value is always valid. [`ConfigStore`] holds the active config behind an
//! atomic pointer; [`ConfigStore::reload`] swaps in a new version only if it validates
//! and otherwise keeps the previous one.

mod routes;
mod schema;
mod store;

pub use routes::{RouteMatch, RouteTable};
pub use schema::{
    Backend, ChallengeConfig, ChallengeKeys, ChallengeKind, DifficultyStep, EventsConfig,
    FailureMode, JudgeConfig, JudgeMode, Mode, OnnxConfig, OnnxProvider, PolicyConfig, QuotaConfig,
    RateConfig, RedisConfig, RemoteJudgeConfig, ReputationConfig, RiskWeights, RouteConfig,
    ServerConfig, Tier1Config, Upstream, UpstreamConfig,
};
pub use store::ConfigStore;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// A loaded and validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Global enforcement mode. Routes may override it.
    pub mode: Mode,
    /// Listener and process settings. Changes here need a restart.
    pub server: ServerConfig,
    /// Upstreams by name, with parsed targets.
    pub upstreams: BTreeMap<String, Upstream>,
    /// Name of the upstream used by routes that don't name one.
    pub default_upstream: Arc<str>,
    /// Redis connection settings (used from M1).
    pub redis: Option<RedisConfig>,
    /// Tier 1 bands and paranoia level.
    pub tier1: Tier1Config,
    /// Tier 2 judge settings.
    pub judge: JudgeConfig,
    /// Decision event sinks.
    pub events: EventsConfig,
    /// Policy engine, enforcement and challenge settings.
    pub policy: PolicyConfig,
    /// Keys for proof-of-work challenges and pass cookies (empty unless `policy.challenge.kind`
    /// is `pow`).
    pub challenge_keys: ChallengeKeys,
    /// Per-route settings, compiled for lookup.
    pub routes: RouteTable,
}

/// Why a configuration was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config file {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the schema.
    #[error("invalid config syntax: {0}")]
    Parse(#[from] toml::de::Error),
    /// The file parsed but broke one or more semantic rules.
    #[error("invalid config: {0}")]
    Invalid(ValidationErrors),
}

/// All semantic problems found in a config, reported together.
#[derive(Debug, Default)]
pub struct ValidationErrors(pub Vec<String>);

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

impl Config {
    /// Reads, parses and validates a config file.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&text)
    }

    /// Parses and validates a config from TOML text.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let raw: schema::RawConfig = toml::from_str(text)?;
        raw.validate().map_err(ConfigError::Invalid)
    }

    /// The upstream a route should be forwarded to.
    pub fn upstream_for(&self, route: Option<&RouteConfig>) -> Option<&Upstream> {
        let name = route
            .and_then(|r| r.upstream.as_deref())
            .unwrap_or(&self.default_upstream);
        self.upstreams.get(name)
    }

    /// Whether Tier 2 answers are only logged (shadow) for a route: the route's `judge`
    /// setting, else the global `judge.shadow`.
    pub fn shadow_for(&self, route: Option<&RouteConfig>) -> bool {
        match route.and_then(|r| r.judge) {
            Some(JudgeMode::Live) => false,
            Some(JudgeMode::Shadow) => true,
            None => self.judge.shadow,
        }
    }

    /// The effective mode for a route: the route's override, else the global mode.
    pub fn mode_for(&self, route: Option<&RouteConfig>) -> Mode {
        route.and_then(|r| r.mode).unwrap_or(self.mode)
    }
}

#[cfg(test)]
mod tests;
