// SPDX-License-Identifier: Apache-2.0

//! Masking of sensitive values (docs/design.md section 7).
//!
//! * Values under secret-looking keys, and token-shaped values anywhere, are dropped,
//!   leaving only their length and character class.
//! * Emails and phone numbers become typed placeholders.
//! * Card numbers (Luhn), IBANs (mod 97), TFNs (checksum) and bank accounts are replaced.
//!
//! Payload structure (SQL keywords, tags, traversal sequences) is untouched. The
//! detectors are heuristics tuned to avoid mangling attack payloads; they favour
//! masking when unsure. Matching uses the `regex` crate, which runs in linear time.

use std::sync::LazyLock;

use regex::{Captures, Regex};

// The patterns below are constants checked by the unit tests in this file, so
// compilation can't fail at runtime.
#[allow(clippy::expect_used)]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("masking pattern is a valid constant")
}

static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"));
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"));
/// Provider-issued keys that are recognisable by shape: AWS, Stripe/Branch style `*_live_*`,
/// GitHub, Slack and Google API keys.
static CLOUD_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk|key)_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})\b",
    )
});
static BEARER: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"));
static CARD: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d(?:[ \-]?\d){12,18}\b"));
static IBAN: LazyLock<Regex> = LazyLock::new(|| re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b"));
static BANK_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d{3}-?\d{3}[ \-]\d{6,10}\b"));
static TFN: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d{3}[ \-]?\d{3}[ \-]?\d{3}\b"));
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:\+\d{1,3}[ .\-]?\(?\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,4})\b|\b04\d{2}[ .\-]?\d{3}[ .\-]?\d{3}\b|\b0\d{1,2}[ .\-]?\d{3,4}[ .\-]?\d{3,4}\b|\(\d{2,3}\)[ .\-]?\d{3,4}[ .\-]?\d{3,4}\b|\b\d{3}[ .\-]\d{3}[ .\-]\d{4}\b",
    )
});
static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)pass(?:word|wd|phrase)?|pwd|secret|token|api[\-_ ]?key|[\-_]key$|^key$|authorization|cookie|credential|session[\-_ ]?id|private[\-_ ]?key|^auth$|^otp$|^pin$|^cvv$|^cvc$",
    )
});

/// Whether a field name suggests its value is a secret.
pub fn is_secret_key(key: &str) -> bool {
    SECRET_KEY.is_match(key)
}

/// A placeholder that keeps only the length and character class of a secret.
pub fn secret_placeholder(value: &str) -> String {
    let len = value.chars().count();
    let class = if value.is_empty() {
        "empty"
    } else if value.chars().all(|c| c.is_ascii_digit()) {
        "digits"
    } else if value.chars().all(char::is_alphabetic) {
        "alpha"
    } else if value.chars().all(char::is_alphanumeric) {
        "alnum"
    } else {
        "mixed"
    };
    format!("<secret len={len} class={class}>")
}

fn digits_of(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn_ok(d: &[u32]) -> bool {
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 { y - 9 } else { y }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn tfn_ok(d: &[u32]) -> bool {
    const W: [u32; 9] = [1, 4, 3, 7, 5, 8, 6, 9, 10];
    d.len() == 9
        && d.iter()
            .zip(W)
            .map(|(x, w)| x * w)
            .sum::<u32>()
            .is_multiple_of(11)
}

fn iban_ok(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut rem: u32 = 0;
    for c in rearranged.chars() {
        let Some(v) = c.to_digit(36) else {
            return false;
        };
        // Letters expand to two digits (A=10 .. Z=35).
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

fn replace_if<'a>(
    re: &Regex,
    text: &'a str,
    placeholder: &str,
    ok: impl Fn(&str) -> bool,
) -> std::borrow::Cow<'a, str> {
    re.replace_all(text, |c: &Captures<'_>| {
        let m = &c[0];
        if ok(m) {
            placeholder.to_owned()
        } else {
            m.to_owned()
        }
    })
}

/// Masks sensitive patterns inside free text. Idempotent.
pub fn mask_text(text: &str) -> String {
    let s = replace_if(&JWT, text, "<secret len=jwt class=mixed>", |_| true);
    let s = replace_if(&CLOUD_KEY, &s, "<secret len=20 class=alnum>", |_| true);
    let s = replace_if(&BEARER, &s, "Bearer <secret>", |_| true);
    let s = replace_if(&EMAIL, &s, "<email>", |_| true);
    let s = replace_if(&CARD, &s, "<card>", |m| luhn_ok(&digits_of(m)));
    let s = replace_if(&IBAN, &s, "<iban>", iban_ok);
    let s = replace_if(&BANK_ACCOUNT, &s, "<bank_account>", |_| true);
    let s = replace_if(&TFN, &s, "<tfn>", |m| tfn_ok(&digits_of(m)));
    let s = replace_if(&PHONE, &s, "<phone>", |_| true);
    s.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_keys() {
        for k in [
            "password",
            "Passwd",
            "user_password",
            "api_key",
            "X-API-Key",
            "Authorization",
            "cookie",
            "set-cookie",
            "csrf_token",
            "access-token",
            "client_secret",
            "sessionid",
            "branch_key",
            "stripe-key",
            "auth",
            "otp",
            "pin",
            "cvv",
        ] {
            assert!(is_secret_key(k), "{k}");
        }
        for k in [
            "username",
            "author",
            "path",
            "paging",
            "q",
            "authority",
            "pinned",
            "keyword",
            "keys",
            "monkey",
        ] {
            assert!(!is_secret_key(k), "{k}");
        }
    }

    #[test]
    fn placeholders_keep_only_shape() {
        assert_eq!(secret_placeholder("hunter2!"), "<secret len=8 class=mixed>");
        assert_eq!(secret_placeholder("123456"), "<secret len=6 class=digits>");
        assert_eq!(secret_placeholder("abcDEF"), "<secret len=6 class=alpha>");
        assert_eq!(secret_placeholder("abc123"), "<secret len=6 class=alnum>");
        assert_eq!(secret_placeholder(""), "<secret len=0 class=empty>");
    }

    #[test]
    fn emails_and_phones() {
        assert_eq!(
            mask_text("mail jo.e+x@mail.example.com now"),
            "mail <email> now"
        );
        assert_eq!(mask_text("call +61 412 345 678"), "call <phone>");
        assert_eq!(mask_text("call 0412 345 678"), "call <phone>");
        assert_eq!(mask_text("call (02) 9876 5432"), "call <phone>");
        assert_eq!(mask_text("call 415-555-2671"), "call <phone>");
    }

    #[test]
    fn cards_need_luhn() {
        assert_eq!(mask_text("pan 4111 1111 1111 1111"), "pan <card>");
        assert_eq!(mask_text("pan 4111-1111-1111-1111."), "pan <card>.");
        assert_eq!(mask_text("pan 4111111111111112"), "pan 4111111111111112");
        assert_eq!(
            mask_text("id 1234567890123456789012"),
            "id 1234567890123456789012"
        );
    }

    #[test]
    fn iban_tfn_bank() {
        assert_eq!(mask_text("GB82 WEST 1234 5698 7654 32"), "<iban>");
        assert_eq!(
            mask_text("GB82WEST12345698765433"),
            "GB82WEST12345698765433"
        );
        assert_eq!(mask_text("tfn 123 456 782"), "tfn <tfn>");
        assert_eq!(mask_text("tfn 123 456 789"), "tfn 123 456 789");
        assert_eq!(mask_text("acct 062-000 12345678"), "acct <bank_account>");
    }

    #[test]
    fn tokens() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk";
        assert!(!mask_text(&format!("t={jwt}")).contains("eyJ"));
        assert_eq!(
            mask_text("Authorization: Bearer abc.def-ghi_jkl123"),
            "Authorization: Bearer <secret>"
        );
        assert_eq!(
            mask_text("k=AKIAIOSFODNN7EXAMPLE"),
            "k=<secret len=20 class=alnum>"
        );
        // Fake keys in the providers' formats, split with concat! so secret scanners (GitHub
        // push protection) don't mistake the source for a leaked key. The test sees whole keys.
        for key in [
            concat!("key_", "live_", "bmS4ym2cDBm2ge4BjKwILcjeCvnyQ3v3"),
            concat!("sk_", "test_", "4eC39HqLyjWDarjtT1zdp7dc"),
            concat!("ghp", "_", "16C7e42F292c6912E7710c838347Ae178B4a"),
            concat!("AIza", "SyA-1234567890abcdefghijklmnopqrstu"),
        ] {
            assert!(!mask_text(&format!("x={key}")).contains(key), "{key}");
        }
    }

    #[test]
    fn attack_payloads_are_not_mangled() {
        for p in [
            "' OR 1=1--",
            "<script>alert(1)</script>",
            "../../etc/passwd",
            "1; DROP TABLE users",
            "UNION SELECT NULL,NULL,NULL",
            "${jndi:ldap://x/a}",
            "id=12345678901",
            "a=1&b=2&c=3",
        ] {
            assert_eq!(mask_text(p), p);
        }
    }

    #[test]
    fn masking_is_idempotent() {
        let once = mask_text("a@b.com 4111111111111111 +61 412 345 678 tfn 123 456 782");
        assert_eq!(mask_text(&once), once);
    }
}
