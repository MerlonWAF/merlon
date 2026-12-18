// SPDX-License-Identifier: Apache-2.0

//! Attack-aware sampling of oversized fields.
//!
//! A field longer than its byte budget used to keep only its head and tail, so an attack in
//! the middle never reached the model. This module finds short indicator strings (SQL
//! keywords, script tags, traversal sequences, shell commands, internal URLs) in the part
//! that would be dropped and keeps a small window around the best few.
//!
//! It is a cheap deterministic pre-filter, not a detector: the model still judges what it
//! sees. Windows are chosen so that stuffing one kind of indicator cannot crowd out the
//! others: the best hit of every class is taken first.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

/// Most hits collected from one field (bounds the work on adversarial input).
const MAX_HITS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Sql,
    Script,
    Traversal,
    Command,
    Internal,
}

const CLASSES: [Class; 5] = [
    Class::Sql,
    Class::Script,
    Class::Traversal,
    Class::Command,
    Class::Internal,
];

/// Indicator, class, weight (higher is stronger). Matching is ASCII case-insensitive on the
/// decoded, NFKC-folded text.
const NEEDLES: &[(&str, Class, u8)] = &[
    ("union select", Class::Sql, 9),
    ("union all select", Class::Sql, 9),
    ("information_schema", Class::Sql, 9),
    ("' or '", Class::Sql, 8),
    ("' or 1=1", Class::Sql, 9),
    (" or 1=1", Class::Sql, 9),
    ("sleep(", Class::Sql, 8),
    ("benchmark(", Class::Sql, 8),
    ("waitfor delay", Class::Sql, 9),
    ("drop table", Class::Sql, 9),
    ("insert into", Class::Sql, 6),
    ("union/**/select", Class::Sql, 9),
    ("load_file(", Class::Sql, 8),
    ("xp_cmdshell", Class::Sql, 9),
    ("select ", Class::Sql, 4),
    ("'--", Class::Sql, 6),
    ("';", Class::Sql, 5),
    ("/*", Class::Sql, 3),
    ("<script", Class::Script, 9),
    ("javascript:", Class::Script, 8),
    ("onerror=", Class::Script, 8),
    ("onload=", Class::Script, 8),
    ("onmouseover=", Class::Script, 7),
    ("<iframe", Class::Script, 7),
    ("<svg", Class::Script, 7),
    ("<img", Class::Script, 5),
    ("<a href", Class::Script, 5),
    ("&#x", Class::Script, 4),
    ("alert(", Class::Script, 6),
    ("document.cookie", Class::Script, 8),
    ("../", Class::Traversal, 7),
    ("..\\", Class::Traversal, 7),
    ("/etc/passwd", Class::Traversal, 9),
    ("/etc/shadow", Class::Traversal, 9),
    ("boot.ini", Class::Traversal, 8),
    ("win.ini", Class::Traversal, 8),
    ("/bin/sh", Class::Command, 9),
    ("/bin/bash", Class::Command, 9),
    ("cmd.exe", Class::Command, 9),
    ("{{", Class::Command, 5),
    ("${", Class::Command, 5),
    ("|| ", Class::Command, 5),
    ("| id", Class::Command, 6),
    ("; id", Class::Command, 6),
    ("ping ", Class::Command, 6),
    ("base64 -d", Class::Command, 8),
    ("powershell", Class::Command, 8),
    ("wget ", Class::Command, 8),
    ("curl ", Class::Command, 7),
    ("nc -e", Class::Command, 9),
    ("$(", Class::Command, 6),
    ("`", Class::Command, 4),
    ("; cat ", Class::Command, 8),
    ("| cat ", Class::Command, 8),
    ("&& ", Class::Command, 3),
    ("system(", Class::Command, 7),
    ("eval(", Class::Command, 7),
    ("exec(", Class::Command, 7),
    ("169.254.169.254", Class::Internal, 9),
    ("metadata.google", Class::Internal, 9),
    ("file://", Class::Internal, 8),
    ("gopher://", Class::Internal, 8),
    ("localhost", Class::Internal, 6),
    ("127.0.0.1", Class::Internal, 6),
    ("http://", Class::Internal, 3),
    ("https://", Class::Internal, 2),
];

fn engine() -> Option<&'static AhoCorasick> {
    static ENGINE: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    ENGINE
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostLongest)
                .build(NEEDLES.iter().map(|n| n.0))
                .ok()
        })
        .as_ref()
}

#[derive(Debug, Clone, Copy)]
struct Hit {
    start: usize,
    class: Class,
    weight: u8,
}

/// A hit is better when it is heavier, then when it comes earlier.
fn better(a: &Hit, b: &Hit) -> bool {
    a.weight > b.weight || (a.weight == b.weight && a.start < b.start)
}

/// Byte ranges of `s` (all inside `from..to`, on char boundaries, ascending, not overlapping)
/// worth keeping, each at most `window` bytes. Empty when nothing suspicious is found.
pub(crate) fn windows(
    s: &str,
    from: usize,
    to: usize,
    window: usize,
    max_windows: usize,
) -> Vec<(usize, usize)> {
    let (Some(ac), Some(middle)) = (engine(), s.get(from..to)) else {
        return Vec::new();
    };
    // Tabs, newlines and the like stand in for spaces in obfuscated payloads ("UNION\tSELECT").
    // The replacement keeps every byte offset, so hits map straight back onto `s`.
    let folded: Vec<u8> = middle
        .bytes()
        .map(|b| {
            if matches!(b, b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                b' '
            } else {
                b
            }
        })
        .collect();
    let mut hits: Vec<Hit> = Vec::new();
    for m in ac.find_iter(&folded) {
        let (_, class, weight) = NEEDLES[m.pattern().as_usize()];
        hits.push(Hit {
            start: from + m.start(),
            class,
            weight,
        });
        if hits.len() >= MAX_HITS {
            break;
        }
    }
    if hits.is_empty() {
        return Vec::new();
    }

    // The best hit of each class first, then the best of what is left.
    let mut order: Vec<Hit> = Vec::new();
    for class in CLASSES {
        let mut best: Option<Hit> = None;
        for h in hits.iter().filter(|h| h.class == class) {
            if best.as_ref().is_none_or(|b| better(h, b)) {
                best = Some(*h);
            }
        }
        order.extend(best);
    }
    order.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.start.cmp(&b.start)));
    let mut rest = hits.clone();
    rest.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.start.cmp(&b.start)));
    order.extend(rest);

    let before = window / 4;
    let mut chosen: Vec<(usize, usize)> = Vec::new();
    for h in order {
        if chosen.len() >= max_windows {
            break;
        }
        if chosen.iter().any(|&(a, b)| h.start >= a && h.start < b) {
            continue;
        }
        let mut start = h.start.saturating_sub(before).max(from);
        while !s.is_char_boundary(start) {
            start += 1;
        }
        let mut end = (start + window).min(to);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        if chosen.iter().any(|&(a, b)| start < b && end > a) {
            continue;
        }
        chosen.push((start, end));
    }
    chosen.sort_unstable();
    chosen
}
