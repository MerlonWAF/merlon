// SPDX-License-Identifier: Apache-2.0

//! Iterative decoding: percent-encoding, `%uXXXX`, `\uXXXX`, HTML entities.
//!
//! Attackers stack encodings (`%2527`, `&#x25;27`) so a single pass isn't enough.
//! We decode until the text stops changing, at most [`MAX_PASSES`] times.

use std::borrow::Cow;

/// Maximum decode passes. Text that still changes after this many is left in its last
/// decoded form; the pass count tells the policy that something odd is going on.
pub const MAX_PASSES: u8 = 3;

/// Result of decoding a string to a fixed point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The decoded text.
    pub text: String,
    /// How many passes changed the text (0 to [`MAX_PASSES`]).
    pub passes: u8,
}

/// Decodes `input` until stable. `plus_is_space` is true for query strings and forms.
pub fn decode_iterative(input: &str, plus_is_space: bool) -> Decoded {
    let mut text = input.to_owned();
    let mut passes = 0;
    while passes < MAX_PASSES {
        let next = decode_once(&text, plus_is_space);
        if next == text {
            break;
        }
        text = next;
        passes += 1;
    }
    Decoded { text, passes }
}

fn decode_once(s: &str, plus_is_space: bool) -> String {
    let s = percent_decode(s, plus_is_space);
    let s = js_escapes(&s);
    match html_escape::decode_html_entities(&s) {
        Cow::Borrowed(_) => s,
        Cow::Owned(o) => o,
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Four hex digits at the start of `b`, as a code point.
fn hex4(b: &[u8]) -> Option<u32> {
    let [a, c, d, e] = *b.first_chunk::<4>()?;
    Some(
        u32::from(hex(a)?) << 12
            | u32::from(hex(c)?) << 8
            | u32::from(hex(d)?) << 4
            | u32::from(hex(e)?),
    )
}

fn push_char(out: &mut Vec<u8>, cp: u32) {
    let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

/// `%XX` and `%uXXXX`. Invalid sequences stay as written. Bytes that don't form valid
/// UTF-8 become U+FFFD, so nothing here can fail.
fn percent_decode(s: &str, plus_is_space: bool) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if matches!(b.get(i + 1), Some(b'u' | b'U'))
                    && let Some(cp) = b.get(i + 2..).and_then(hex4)
                {
                    push_char(&mut out, cp);
                    i += 6;
                } else if let (Some(h), Some(l)) = (
                    b.get(i + 1).copied().and_then(hex),
                    b.get(i + 2).copied().and_then(hex),
                ) {
                    out.push(h << 4 | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `\uXXXX` and `\xHH`, as used to hide payloads inside JSON and JavaScript strings.
fn js_escapes(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_owned();
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            match b.get(i + 1) {
                Some(b'u') => {
                    if let Some(cp) = b.get(i + 2..).and_then(hex4) {
                        push_char(&mut out, cp);
                        i += 6;
                        continue;
                    }
                }
                Some(b'x') => {
                    if let (Some(h), Some(l)) = (
                        b.get(i + 2).copied().and_then(hex),
                        b.get(i + 3).copied().and_then(hex),
                    ) {
                        push_char(&mut out, u32::from(h << 4 | l));
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decoded {
        decode_iterative(s, false)
    }

    #[test]
    fn plain_text_is_untouched() {
        assert_eq!(
            d("hello world"),
            Decoded {
                text: "hello world".into(),
                passes: 0
            }
        );
    }

    #[test]
    fn single_and_double_percent_encoding() {
        assert_eq!(
            d("%27%20OR%201%3D1"),
            Decoded {
                text: "' OR 1=1".into(),
                passes: 1
            }
        );
        assert_eq!(d("%2527").text, "'");
        assert_eq!(d("%2527").passes, 2);
    }

    #[test]
    fn mixed_layers() {
        // %26%2339%3B -> &#39; -> '
        let r = d("%26%2339%3B");
        assert_eq!(r.text, "'");
        // One pass undoes percent-encoding and the entity it revealed.
        assert_eq!(r.passes, 1);
    }

    #[test]
    fn unicode_forms() {
        assert_eq!(d("%u0027").text, "'");
        assert_eq!(d(r"<script>").text, "<script>");
        assert_eq!(d(r"\x3cb\x3e").text, "<b>");
        assert_eq!(d("&lt;img&gt;").text, "<img>");
    }

    #[test]
    fn stops_after_max_passes() {
        let r = d("%252525252527");
        assert_eq!(r.passes, MAX_PASSES);
        assert_eq!(r.text, "%252527");
    }

    #[test]
    fn invalid_sequences_stay_literal() {
        assert_eq!(d("100%").text, "100%");
        assert_eq!(d("%zz%4").text, "%zz%4");
        assert_eq!(d("%u12").text, "%u12");
        assert_eq!(d(r"\u12").text, r"\u12");
    }

    #[test]
    fn invalid_utf8_becomes_replacement_char() {
        assert_eq!(d("%ff%fe").text, "\u{fffd}\u{fffd}");
    }

    #[test]
    fn plus_handling() {
        assert_eq!(decode_iterative("a+b", true).text, "a b");
        assert_eq!(decode_iterative("a+b", false).text, "a+b");
    }

    #[test]
    fn encoded_nul_survives_for_the_caller_to_flag() {
        assert_eq!(d("a%00b").text, "a\0b");
    }
}
