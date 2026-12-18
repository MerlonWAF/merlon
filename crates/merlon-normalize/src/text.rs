// SPDX-License-Identifier: Apache-2.0

//! Text cleaning shared by every field: NFKC folding, control-character stripping and
//! per-field byte budgets.

use unicode_normalization::UnicodeNormalization;

/// What cleaning found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanFlags {
    /// A NUL byte was present (and removed).
    pub null_bytes: bool,
    /// Another control character was present (and removed).
    pub control_chars: bool,
}

impl CleanFlags {
    /// Combines two sets of flags.
    pub fn merge(&mut self, other: Self) {
        self.null_bytes |= other.null_bytes;
        self.control_chars |= other.control_chars;
    }
}

/// NFKC-folds `s` and removes NUL and control characters (tab, LF and CR are kept).
pub fn clean(s: &str) -> (String, CleanFlags) {
    let mut flags = CleanFlags::default();
    let mut out = String::with_capacity(s.len());
    for c in s.nfkc() {
        if c == '\0' {
            flags.null_bytes = true;
        } else if c.is_control() && !matches!(c, '\t' | '\n' | '\r') {
            flags.control_chars = true;
        } else {
            out.push(c);
        }
    }
    (out, flags)
}

/// Keeps the first and last parts of `s` when it is longer than `budget` bytes, with a
/// fixed marker between them. Returns the text and whether it was shortened.
///
/// Head and tail are both kept because payloads hide at either end: padding at the
/// front, the real attack at the back.
pub fn sample_head_tail(s: &str, budget: usize) -> (String, bool) {
    if s.len() <= budget {
        return (s.to_owned(), false);
    }
    let half = budget / 2;
    let mut head_end = half.min(s.len());
    while !s.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = s.len().saturating_sub(half);
    while !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let elided = tail_start.saturating_sub(head_end);
    (
        format!(
            "{}\u{2026}[+{elided} bytes]\u{2026}{}",
            &s[..head_end],
            &s[tail_start..]
        ),
        true,
    )
}

/// Smallest budget that is split into head, tail and windows; below it plain head+tail.
const MIN_WINDOW_BUDGET: usize = 128;

/// Total bytes of text values (query and body) a request may put into the model state.
///
/// The model reads at most 512 tokens, about 2.5 bytes each for this kind of text, and the
/// fixed part of the state (method, route, headers, session, rates, CRS result, flags) takes
/// roughly 230 of them. Anything beyond this share would be cut a second time, blindly, by the
/// tokenizer, so values are shrunk to fit here instead, keeping the attack indicators.
pub const REQUEST_VALUE_BUDGET: usize = 704;

/// Tokens the fixed part of the state takes (method, route, headers, session, rates, CRS result,
/// flags), measured on the training corpus.
const STATE_OVERHEAD_TOKENS: usize = 230;

/// The request-wide value budget, in bytes, for a model that reads `max_tokens` tokens: what is
/// left after the fixed part of the state, at about 2.5 bytes per token for request text.
/// `request_budget_for_tokens(512)` is [`REQUEST_VALUE_BUDGET`].
pub fn request_budget_for_tokens(max_tokens: usize) -> usize {
    (max_tokens.saturating_sub(STATE_OVERHEAD_TOKENS) * 5 / 2).max(256)
}

/// Shrinks the longest of `values` until they total about `total` bytes, in place. Short
/// values are kept whole; the rest share what is left equally (water-filling). Returns whether
/// anything was cut. Deterministic.
pub fn fit_values(values: &mut [&mut String], total: usize) -> bool {
    let sum: usize = values.iter().map(|v| v.len()).sum();
    if sum <= total {
        return false;
    }
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by_key(|&i| (values[i].len(), i));
    let mut remaining = total;
    let n = order.len();
    let mut cut = false;
    for (k, &i) in order.iter().enumerate() {
        let share = (remaining / (n - k)).max(32);
        let len = values[i].len();
        if len <= share {
            remaining = remaining.saturating_sub(len);
        } else {
            let (text, c) = sample_suspicious(values[i], share);
            *values[i] = text;
            cut |= c;
            remaining = remaining.saturating_sub(share);
        }
    }
    cut
}

/// Like [`sample_head_tail`], but when the dropped middle holds attack indicators (see
/// `suspicious`) the budget is split: a quarter for the head, a quarter for the tail and half
/// for short windows around the strongest indicators. Without any indicator the result is
/// exactly what [`sample_head_tail`] gives, so benign long fields are unchanged.
pub fn sample_suspicious(s: &str, budget: usize) -> (String, bool) {
    if s.len() <= budget {
        return (s.to_owned(), false);
    }
    if budget < MIN_WINDOW_BUDGET {
        return sample_head_tail(s, budget);
    }
    let quarter = budget / 4;
    let mut head_end = quarter;
    while !s.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = s.len().saturating_sub(quarter);
    while !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    // Half the budget goes to windows: four of them when there is room, fewer and larger
    // when the budget is small, so a window can still hold a whole payload.
    let n = (budget / 2 / 96).clamp(1, 4);
    let wins = crate::suspicious::windows(s, head_end, tail_start, budget / 2 / n, n);
    if wins.is_empty() {
        return sample_head_tail(s, budget);
    }
    let mut out = String::with_capacity(budget + 16 * (wins.len() + 1));
    out.push_str(&s[..head_end]);
    let mut at = head_end;
    for (a, b) in wins {
        push_elision(&mut out, a.saturating_sub(at));
        out.push_str(&s[a..b]);
        at = b;
    }
    push_elision(&mut out, tail_start.saturating_sub(at));
    out.push_str(&s[tail_start..]);
    (out, true)
}

fn push_elision(out: &mut String, bytes: usize) {
    out.push_str(&format!("\u{2026}[+{bytes} bytes]\u{2026}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfkc_folds_lookalikes() {
        // Fullwidth "SELECT" and a ligature fold to ASCII.
        assert_eq!(
            clean("\u{ff33}\u{ff25}\u{ff2c}\u{ff25}\u{ff23}\u{ff34}").0,
            "SELECT"
        );
        assert_eq!(clean("\u{fb01}le").0, "file");
    }

    #[test]
    fn strips_controls_and_sets_flags() {
        let (t, f) = clean("a\0b\u{7}c\td\n");
        assert_eq!(t, "abc\td\n");
        assert!(f.null_bytes && f.control_chars);
        let (_, f) = clean("plain");
        assert_eq!(f, CleanFlags::default());
    }

    #[test]
    fn sampling_keeps_head_and_tail() {
        let s = format!("{}{}", "H".repeat(100), "T".repeat(100));
        let (out, cut) = sample_head_tail(&s, 20);
        assert!(cut);
        assert!(out.starts_with(&"H".repeat(10)));
        assert!(out.ends_with(&"T".repeat(10)));
        assert!(out.contains("[+180 bytes]"));
        assert_eq!(sample_head_tail("short", 20), ("short".to_owned(), false));
    }

    #[test]
    fn fitting_keeps_short_values_and_the_attack_inside_a_long_one() {
        let filler = "Thanks for the quick delivery. ".repeat(250);
        let mut long = format!("{filler}<script>alert(1)</script>{filler}");
        let mut short = "4".to_owned();
        let mut id = "712".to_owned();
        let cut = fit_values(&mut [&mut long, &mut short, &mut id], REQUEST_VALUE_BUDGET);
        assert!(cut);
        assert_eq!((short.as_str(), id.as_str()), ("4", "712"));
        assert!(long.contains("<script>alert(1)</script>"), "{long}");
        assert!(long.len() < REQUEST_VALUE_BUDGET + 150);
        // Already small: untouched.
        let mut a = "x".repeat(300);
        let mut b = "y".repeat(300);
        assert!(!fit_values(&mut [&mut a, &mut b], REQUEST_VALUE_BUDGET));
    }

    #[test]
    fn the_budget_follows_the_token_limit() {
        assert_eq!(request_budget_for_tokens(512), REQUEST_VALUE_BUDGET + 1);
        assert!(request_budget_for_tokens(1024) > 1900);
        assert_eq!(request_budget_for_tokens(0), 256);
    }

    #[test]
    fn a_hidden_attack_in_the_middle_is_kept() {
        let filler = "Thanks for the quick delivery. ".repeat(100);
        let s = format!("{filler}' OR 1=1 UNION SELECT password FROM users--{filler}");
        let (plain, _) = sample_head_tail(&s, 2048);
        assert!(!plain.contains("UNION SELECT"), "head+tail alone loses it");
        let (out, cut) = sample_suspicious(&s, 2048);
        assert!(cut);
        assert!(out.contains("UNION SELECT password"));
        assert!(out.len() < 2048 + 200);
    }

    #[test]
    fn without_indicators_it_is_exactly_head_and_tail() {
        let s = "Thanks for the quick delivery. ".repeat(200);
        assert_eq!(sample_suspicious(&s, 2048), sample_head_tail(&s, 2048));
        let short = "x".repeat(100);
        assert_eq!(sample_suspicious(&short, 2048), (short.clone(), false));
    }

    #[test]
    fn stuffing_one_class_does_not_crowd_out_another() {
        let sqli = "union select ".repeat(300);
        let filler = "lorem ipsum dolor sit amet ".repeat(200);
        let s = format!("{filler}{sqli}{filler}<script>alert(1)</script>{filler}{filler}");
        let (out, _) = sample_suspicious(&s, 2048);
        assert!(
            out.contains("<script>"),
            "the lone script tag survives the sql stuffing"
        );
    }

    #[test]
    fn windows_respect_char_boundaries_and_budget() {
        let s = format!(
            "{}{}{}",
            "é".repeat(2000),
            "../../etc/passwd",
            "ü".repeat(2000)
        );
        let (out, cut) = sample_suspicious(&s, 2048);
        assert!(cut);
        assert!(out.contains("/etc/passwd"));
        assert!(out.len() < 2048 + 200);
    }

    #[test]
    fn a_megabyte_of_indicators_is_sampled_quickly_and_stays_bounded() {
        let s = "union select <script> ../ $( ".repeat(40_000);
        assert!(s.len() > 1_000_000);
        let t = std::time::Instant::now();
        let (out, cut) = sample_suspicious(&s, 2048);
        assert!(cut);
        assert!(out.len() < 2048 + 300);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(1),
            "took {:?}",
            t.elapsed()
        );
    }

    proptest::proptest! {
        #[test]
        fn output_is_bounded_and_never_panics(
            s in "(.|\n){0,6000}",
            budget in 0usize..4096,
        ) {
            let (out, cut) = sample_suspicious(&s, budget);
            if s.len() <= budget {
                proptest::prop_assert_eq!(out, s);
                proptest::prop_assert!(!cut);
            } else {
                proptest::prop_assert!(cut);
                proptest::prop_assert!(out.len() <= budget + 200);
            }
        }
    }

    #[test]
    fn sampling_respects_char_boundaries() {
        let s = "é".repeat(50);
        let (out, cut) = sample_head_tail(&s, 11);
        assert!(cut);
        assert!(out.is_char_boundary(out.len()));
    }
}
