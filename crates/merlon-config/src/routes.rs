// SPDX-License-Identifier: Apache-2.0

//! Route patterns and lookup.
//!
//! A pattern is either an exact path (`/api/login`) or a prefix ending in `/*`
//! (`/admin/*`, which matches `/admin` and everything below it). Exact matches win,
//! then the longest prefix.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::RouteConfig;

/// Compiled route patterns.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    exact: HashMap<String, (Arc<str>, RouteConfig)>,
    /// `(prefix without the trailing '*', bare prefix without '/', pattern, config)`,
    /// longest prefix first.
    prefixes: Vec<(String, String, Arc<str>, RouteConfig)>,
}

/// A route matched for a request path.
#[derive(Debug, Clone, Copy)]
pub struct RouteMatch<'a> {
    /// The pattern as written in the config, e.g. `/admin/*`. Safe as a metric label.
    pub pattern: &'a Arc<str>,
    /// The route's settings.
    pub config: &'a RouteConfig,
}

impl RouteTable {
    pub(crate) fn new(routes: BTreeMap<String, RouteConfig>) -> Result<Self, Vec<String>> {
        let mut table = Self::default();
        let mut errs = Vec::new();
        for (pattern, cfg) in routes {
            if !pattern.starts_with('/') {
                errs.push(format!("route \"{pattern}\" must start with '/'"));
                continue;
            }
            let label: Arc<str> = Arc::from(pattern.as_str());
            if let Some(prefix) = pattern.strip_suffix('*') {
                if !prefix.ends_with('/') || prefix.contains('*') {
                    errs.push(format!(
                        "route \"{pattern}\": '*' is only allowed as a final \"/*\" segment"
                    ));
                    continue;
                }
                let bare = prefix.trim_end_matches('/').to_owned();
                table.prefixes.push((prefix.to_owned(), bare, label, cfg));
            } else if pattern.contains('*') {
                errs.push(format!(
                    "route \"{pattern}\": '*' is only allowed as a final \"/*\" segment"
                ));
            } else {
                table.exact.insert(pattern, (label, cfg));
            }
        }
        table.prefixes.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        if errs.is_empty() {
            Ok(table)
        } else {
            Err(errs)
        }
    }

    /// Finds the route for a request path (without query string).
    pub fn lookup(&self, path: &str) -> Option<RouteMatch<'_>> {
        if let Some((pattern, config)) = self.exact.get(path) {
            return Some(RouteMatch { pattern, config });
        }
        self.prefixes
            .iter()
            .find(|(prefix, bare, _, _)| path.starts_with(prefix.as_str()) || path == bare)
            .map(|(_, _, pattern, config)| RouteMatch { pattern, config })
    }

    /// Finds a route by its pattern string, as returned in [`RouteMatch::pattern`].
    pub fn by_pattern(&self, pattern: &str) -> Option<&RouteConfig> {
        if let Some((_, cfg)) = self.exact.get(pattern) {
            return Some(cfg);
        }
        self.prefixes
            .iter()
            .find(|(_, _, p, _)| &**p == pattern)
            .map(|(_, _, _, cfg)| cfg)
    }

    /// The distinct profile names used by the configured routes, sorted.
    pub fn profiles(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .exact
            .values()
            .map(|(_, c)| c.profile.clone())
            .chain(self.prefixes.iter().map(|p| p.3.profile.clone()))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Number of configured routes.
    pub fn len(&self) -> usize {
        self.exact.len() + self.prefixes.len()
    }

    /// Whether no routes are configured.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
