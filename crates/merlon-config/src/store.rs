// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::{Config, ConfigError};

/// Holds the active configuration and swaps it atomically on reload.
///
/// Readers call [`ConfigStore::current`] once per request and use that snapshot for
/// the whole request, so a reload never changes settings halfway through.
#[derive(Debug)]
pub struct ConfigStore {
    path: PathBuf,
    current: ArcSwap<Config>,
}

impl ConfigStore {
    /// Loads the initial config. Fails if it is missing or invalid.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        let cfg = Config::from_file(&path)?;
        Ok(Self {
            path,
            current: ArcSwap::from_pointee(cfg),
        })
    }

    /// The active config.
    pub fn current(&self) -> Arc<Config> {
        self.current.load_full()
    }

    /// Path the config is loaded from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-reads the file. On success the new config becomes active; on failure the
    /// previous config stays active and the error is returned for alerting.
    ///
    /// `[server]` settings (listeners, threads) only take effect after a restart.
    pub fn reload(&self) -> Result<Arc<Config>, ConfigError> {
        self.reload_checked(|_| Ok(()))
    }

    /// Like [`ConfigStore::reload`], but `check` can veto the new config (for example
    /// because it references a policy profile that doesn't exist). A veto is reported
    /// as a validation error and the previous config stays active.
    pub fn reload_checked(
        &self,
        check: impl FnOnce(&Config) -> Result<(), String>,
    ) -> Result<Arc<Config>, ConfigError> {
        let cfg = Config::from_file(&self.path)?;
        check(&cfg).map_err(|e| ConfigError::Invalid(crate::ValidationErrors(vec![e])))?;
        let cfg = Arc::new(cfg);
        self.current.store(Arc::clone(&cfg));
        Ok(cfg)
    }
}
