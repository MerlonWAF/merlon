// SPDX-License-Identifier: Apache-2.0

//! Path normalisation.

use crate::decode::decode_iterative;
use crate::text::{CleanFlags, clean};

/// A normalised request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormPath {
    /// The canonical path: decoded, `.`/`..` resolved, `//` collapsed, no trailing `/`
    /// (except the root).
    pub path: String,
    /// Decode passes that changed the path.
    pub decode_passes: u8,
    /// Cleaning flags.
    pub flags: CleanFlags,
}

/// Normalises a raw request path (no query string).
pub fn normalize_path(raw: &str, lowercase: bool) -> NormPath {
    let decoded = decode_iterative(raw, false);
    let (text, flags) = clean(&decoded.text);
    // IIS and some proxies treat `\` as `/`, so traversal can hide behind it.
    let text = text.replace('\\', "/");

    let mut parts: Vec<&str> = Vec::new();
    for seg in text.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let mut path = String::with_capacity(text.len() + 1);
    path.push('/');
    path.push_str(&parts.join("/"));
    if lowercase {
        path = path.to_lowercase();
    }
    NormPath {
        path,
        decode_passes: decoded.passes,
        flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> String {
        normalize_path(s, false).path
    }

    #[test]
    fn resolves_dots_and_slashes() {
        assert_eq!(p("/a/b/../c/./d//e/"), "/a/c/d/e");
        assert_eq!(p("/"), "/");
        assert_eq!(p(""), "/");
        assert_eq!(p("/../../etc/passwd"), "/etc/passwd");
    }

    #[test]
    fn decodes_before_resolving() {
        assert_eq!(p("/a/%2e%2e/b"), "/b");
        assert_eq!(p("/a/%252e%252e/b"), "/b");
        assert_eq!(p("/a/..%2f..%2fetc/passwd"), "/etc/passwd");
        assert_eq!(normalize_path("/a/%252e%252e/b", false).decode_passes, 2);
    }

    #[test]
    fn backslashes_count_as_slashes() {
        assert_eq!(p("/a\\..\\b"), "/b");
    }

    #[test]
    fn nul_is_stripped_and_flagged() {
        let n = normalize_path("/a%00/b.php", false);
        assert_eq!(n.path, "/a/b.php");
        assert!(n.flags.null_bytes);
    }

    #[test]
    fn lowercase_is_optional() {
        assert_eq!(normalize_path("/Admin/X", true).path, "/admin/x");
        assert_eq!(normalize_path("/Admin/X", false).path, "/Admin/X");
    }

    #[test]
    fn unicode_lookalike_slashes_fold() {
        // U+FF0F FULLWIDTH SOLIDUS folds to '/' under NFKC.
        assert_eq!(p("/a\u{ff0f}..\u{ff0f}b"), "/b");
    }
}
