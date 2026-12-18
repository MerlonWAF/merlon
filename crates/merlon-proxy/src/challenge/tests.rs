// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

const NOW: u64 = 1_800_000_000;

fn keys() -> Vec<Vec<u8>> {
    vec![b"k".repeat(32)]
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A solved challenge of `bits`, issued at `NOW`.
fn solved(bits: u8) -> Solved {
    Solved { bits, issued: NOW }
}

/// A pass for `ip` as a cookie header value.
fn pass_header(keys: &[Vec<u8>], bits: u8, secs: u64) -> String {
    let (p, _) = pass(keys, ip("203.0.113.7"), solved(bits), secs).unwrap();
    format!("{COOKIE}={p}")
}

/// What the browser script does.
pub(crate) fn solve(challenge: &str) -> String {
    let bits: u32 = challenge.split('.').nth(2).unwrap().parse().unwrap();
    (0u64..)
        .map(|n| n.to_string())
        .find(|n| {
            let mut h = Sha256::new();
            h.update(format!("{challenge}:{n}").as_bytes());
            leading_zero_bits(&h.finalize()) >= bits
        })
        .unwrap()
}

#[test]
fn a_solved_challenge_verifies() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 8, NOW).unwrap();
    let n = solve(&c);
    // The pass's lifetime counts from when the challenge was issued, not from the solve.
    assert_eq!(
        verify(&keys(), &c, &n, ip("203.0.113.7"), NOW + 10),
        Ok(solved(8))
    );
}

#[test]
fn a_wrong_answer_is_refused() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 12, NOW).unwrap();
    let right = solve(&c);
    let wrong = (0u64..)
        .map(|n| n.to_string())
        .find(|n| *n != right && verify(&keys(), &c, n, ip("203.0.113.7"), NOW).is_err())
        .unwrap();
    assert_eq!(
        verify(&keys(), &c, &wrong, ip("203.0.113.7"), NOW),
        Err(Refused::Wrong)
    );
    for junk in ["", "-1", "1e5", "12345678901234567890123", "0x10"] {
        assert_eq!(
            verify(&keys(), &c, junk, ip("203.0.113.7"), NOW),
            Err(Refused::Wrong),
            "{junk}"
        );
    }
}

#[test]
fn a_challenge_is_bound_to_the_client_that_got_it() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 8, NOW).unwrap();
    let n = solve(&c);
    assert_eq!(
        verify(&keys(), &c, &n, ip("198.51.100.1"), NOW),
        Err(Refused::Forged)
    );
}

#[test]
fn a_challenge_expires() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 8, NOW).unwrap();
    let n = solve(&c);
    assert_eq!(
        verify(&keys(), &c, &n, ip("203.0.113.7"), NOW + SOLVE_SECS + 1),
        Err(Refused::Expired)
    );
}

#[test]
fn a_tampered_challenge_is_refused() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 16, NOW).unwrap();
    // Lower the difficulty or extend the expiry: the signature no longer matches.
    let easier = c.replacen(".16.", ".1.", 1);
    let later = c.replacen(
        &(NOW + SOLVE_SECS).to_string(),
        &(NOW + 999_999).to_string(),
        1,
    );
    for forged in [easier, later, "1.2.3".to_owned(), String::new()] {
        assert_eq!(
            verify(&keys(), &forged, "0", ip("203.0.113.7"), NOW),
            Err(Refused::Forged),
            "{forged}"
        );
    }
    // Signed with another key.
    let other = issue(&[b"x".repeat(32)], ip("203.0.113.7"), "abc-1", 8, NOW).unwrap();
    let n = solve(&other);
    assert_eq!(
        verify(&keys(), &other, &n, ip("203.0.113.7"), NOW),
        Err(Refused::Forged)
    );
}

#[test]
fn salt_cannot_break_the_format() {
    let c = issue(&keys(), ip("203.0.113.7"), "a.b.c", 8, NOW).unwrap();
    assert_eq!(c.split('.').count(), 5, "{c}");
    let n = solve(&c);
    assert_eq!(
        verify(&keys(), &c, &n, ip("203.0.113.7"), NOW),
        Ok(solved(8))
    );
}

#[test]
fn a_pass_is_accepted_for_its_client_until_it_expires() {
    let header = format!("theme=dark; {}; other=1", pass_header(&keys(), 16, 1800));
    let headers = [header.as_bytes()];
    assert_eq!(
        has_pass(&keys(), headers, ip("203.0.113.7"), NOW + 1800),
        Some(16)
    );
    assert_eq!(
        has_pass(&keys(), headers, ip("203.0.113.7"), NOW + 1801),
        None
    );
    assert_eq!(has_pass(&keys(), headers, ip("198.51.100.1"), NOW), None);
    // Without the configured key, or with another key, nothing passes.
    assert_eq!(has_pass(&[], headers, ip("203.0.113.7"), NOW), None);
    assert_eq!(
        has_pass(&[b"x".repeat(32)], headers, ip("203.0.113.7"), NOW),
        None
    );
}

#[test]
fn posting_a_solution_again_does_not_extend_the_pass() {
    let c = issue(&keys(), ip("203.0.113.7"), "abc-1", 8, NOW).unwrap();
    let n = solve(&c);
    let expiry = |at| {
        let s = verify(&keys(), &c, &n, ip("203.0.113.7"), at).unwrap();
        pass(&keys(), ip("203.0.113.7"), s, 1800).unwrap().1
    };
    assert_eq!(expiry(NOW + 5), NOW + 1800);
    assert_eq!(expiry(NOW + SOLVE_SECS), NOW + 1800);
}

#[test]
fn the_strongest_pass_counts() {
    let header = format!(
        "{}; {}",
        pass_header(&keys(), 12, 1800),
        pass_header(&keys(), 18, 1800)
    );
    assert_eq!(
        has_pass(&keys(), [header.as_bytes()], ip("203.0.113.7"), NOW),
        Some(18)
    );
}

#[test]
fn a_forged_or_stretched_pass_is_refused() {
    let (p, _) = pass(&keys(), ip("203.0.113.7"), solved(12), 60).unwrap();
    let stretched = p.replacen(&(NOW + 60).to_string(), &(NOW + 999_999).to_string(), 1);
    // Claiming a harder puzzle than was solved breaks the signature too.
    let harder = p.replacen(".12.", ".24.", 1);
    assert_ne!(harder, p);
    // A version 1 pass (no difficulty) is no longer accepted.
    let v1 = format!(
        "1.{}.{}",
        NOW + 60,
        sign(
            &keys()[0],
            &["merlon-pass", "1", &(NOW + 60).to_string(), "203.0.113.7"]
        )
    );
    for v in [
        stretched.as_str(),
        harder.as_str(),
        v1.as_str(),
        "1.99999999999.00",
        "garbage",
        "",
    ] {
        let header = format!("{COOKIE}={v}");
        assert_eq!(
            has_pass(&keys(), [header.as_bytes()], ip("203.0.113.7"), NOW),
            None,
            "{v}"
        );
    }
    // A cookie whose name only starts with ours is not ours.
    let header = format!("{COOKIE}x={p}");
    assert_eq!(
        has_pass(&keys(), [header.as_bytes()], ip("203.0.113.7"), NOW),
        None
    );
}

#[test]
fn a_rotated_key_still_accepts_passes_signed_with_the_previous_one() {
    let header = pass_header(&[b"o".repeat(32)], 16, 1800);
    let rotated = vec![b"n".repeat(32), b"o".repeat(32)];
    assert_eq!(
        has_pass(&rotated, [header.as_bytes()], ip("203.0.113.7"), NOW),
        Some(16)
    );
    // New passes use the new key.
    let header = pass_header(&rotated, 16, 1800);
    assert_eq!(
        has_pass(
            &[b"n".repeat(32)],
            [header.as_bytes()],
            ip("203.0.113.7"),
            NOW
        ),
        Some(16)
    );
}

#[test]
fn the_cookie_is_http_only_and_secure_unless_turned_off() {
    let c = set_cookie("v", 1800, true);
    assert_eq!(
        c,
        "merlon_pass=v; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax; Secure"
    );
    assert!(!set_cookie("v", 1800, false).contains("Secure"));
}

#[test]
fn solutions_are_read_from_a_form_body() {
    assert_eq!(
        parse_solution(b"challenge=1.2.3.a.b&nonce=42"),
        Some(("1.2.3.a.b".to_owned(), "42".to_owned()))
    );
    assert_eq!(parse_solution(b"nonce=42"), None);
    assert_eq!(parse_solution(&[0xff, 0xfe]), None);
}

#[test]
fn the_page_carries_only_safe_characters() {
    let p = page("1.2.16.ab-1.ff\"><script>", 16, "ref<1>", true);
    assert!(!p.contains("<script>alert"));
    assert!(!p.contains("\"><script>"));
    assert!(p.contains("data-challenge=\"1.2.16.ab-1.ffscript\""));
    assert!(p.contains("Reference: ref1"));
    assert!(p.contains(&format!("<script src=\"{SCRIPT_PATH}\"></script>")));
    assert!(p.contains("data-reload=\"1\""));
}

#[test]
fn leading_zero_bits_are_counted_across_bytes() {
    assert_eq!(leading_zero_bits(&[0x80]), 0);
    assert_eq!(leading_zero_bits(&[0x01]), 7);
    assert_eq!(leading_zero_bits(&[0x00, 0x00, 0x10]), 19);
    assert_eq!(leading_zero_bits(&[0x00, 0x00]), 16);
}
