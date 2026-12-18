// SPDX-License-Identifier: Apache-2.0

//! Reputation lists loaded from files and reloaded on a timer.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use merlon_config::ReputationConfig;

use crate::trie::PrefixSet;

#[derive(Debug, Default)]
struct Lists {
    blocklist: PrefixSet,
    tor_exits: PrefixSet,
    cloud: PrefixSet,
}

/// What the lists say about an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpVerdict {
    /// On the operator's blocklist.
    pub blocklisted: bool,
    /// A Tor exit.
    pub tor_exit: bool,
    /// In a cloud or hosting range.
    pub cloud: bool,
}

/// The reputation lists. Cheap to share; reads are lock-free.
#[derive(Debug)]
pub struct Reputation {
    lists: ArcSwap<Lists>,
    cfg: ReputationConfig,
}

fn load_one(path: Option<&PathBuf>) -> Result<PrefixSet, String> {
    let Some(path) = path else {
        return Ok(PrefixSet::default());
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (set, bad) = PrefixSet::parse(&text);
    if !bad.is_empty() {
        tracing::warn!(file = %path.display(), skipped = bad.len(), first = %bad[0], "ignored unparsable lines in reputation list");
    }
    Ok(set)
}

impl Reputation {
    /// Loads all configured lists. Fails if a configured file can't be read, so a typo
    /// in a path is caught at startup.
    pub fn load(cfg: &ReputationConfig) -> Result<Self, String> {
        let lists = Self::read(cfg)?;
        Ok(Self {
            lists: ArcSwap::from_pointee(lists),
            cfg: cfg.clone(),
        })
    }

    fn read(cfg: &ReputationConfig) -> Result<Lists, String> {
        Ok(Lists {
            blocklist: load_one(cfg.blocklist.as_ref())?,
            tor_exits: load_one(cfg.tor_exits.as_ref())?,
            cloud: load_one(cfg.cloud_ranges.as_ref())?,
        })
    }

    /// Re-reads the files. On failure the previous lists stay in use.
    pub fn reload(&self) -> Result<(), String> {
        let lists = Self::read(&self.cfg)?;
        self.lists.store(Arc::new(lists));
        Ok(())
    }

    /// Looks an address up in all lists.
    pub fn check(&self, ip: IpAddr) -> IpVerdict {
        let l = self.lists.load();
        IpVerdict {
            blocklisted: l.blocklist.contains(ip),
            tor_exit: l.tor_exits.contains(ip),
            cloud: l.cloud.contains(ip),
        }
    }

    /// Starts the periodic reload. Call inside a Tokio runtime.
    pub fn spawn_reloader(self: &Arc<Self>) {
        let me = Arc::clone(self);
        let every = Duration::from_secs(me.cfg.reload_secs.max(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await; // the first tick fires immediately; we just loaded
            loop {
                tick.tick().await;
                let me2 = Arc::clone(&me);
                // File reads and trie builds are blocking work.
                match tokio::task::spawn_blocking(move || me2.reload()).await {
                    Ok(Ok(())) => tracing::info!("reputation lists reloaded"),
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "reputation reload failed; keeping previous lists")
                    }
                    Err(e) => tracing::warn!(error = %e, "reputation reload task failed"),
                }
            }
        });
    }
}

/// Convenience for tests and tools: a file path as `Path`.
pub fn exists(p: &Path) -> bool {
    p.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_checks_and_reloads() {
        let dir = std::env::temp_dir().join(format!("merlon-rep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let block = dir.join("block.txt");
        let tor = dir.join("tor.txt");
        std::fs::write(&block, "198.51.100.0/24\n").unwrap();
        std::fs::write(&tor, "203.0.113.7\n").unwrap();
        let cfg = ReputationConfig {
            blocklist: Some(block.clone()),
            tor_exits: Some(tor),
            cloud_ranges: None,
            reload_secs: 900,
        };
        let rep = Reputation::load(&cfg).unwrap();
        let v = rep.check("198.51.100.20".parse().unwrap());
        assert!(v.blocklisted && !v.tor_exit && !v.cloud);
        assert!(rep.check("203.0.113.7".parse().unwrap()).tor_exit);
        assert_eq!(rep.check("8.8.8.8".parse().unwrap()), IpVerdict::default());

        std::fs::write(&block, "8.8.8.0/24\n").unwrap();
        rep.reload().unwrap();
        assert!(rep.check("8.8.8.8".parse().unwrap()).blocklisted);
        assert!(!rep.check("198.51.100.20".parse().unwrap()).blocklisted);

        std::fs::remove_file(&block).unwrap();
        assert!(rep.reload().is_err());
        assert!(
            rep.check("8.8.8.8".parse().unwrap()).blocklisted,
            "old lists survive a failed reload"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_file_fails_at_startup() {
        let cfg = ReputationConfig {
            blocklist: Some(PathBuf::from("/nonexistent/list.txt")),
            tor_exits: None,
            cloud_ranges: None,
            reload_secs: 900,
        };
        assert!(Reputation::load(&cfg).is_err());
        assert!(!exists(Path::new("/nonexistent")));
    }
}
