// SPDX-License-Identifier: Apache-2.0

//! Merlon's own proof-of-work challenge (ADR 0028).
//!
//! When the policy decides `challenge` and `policy.challenge.kind = "pow"`, the client gets a
//! puzzle instead of the upstream's response: find a number `n` such that
//! `SHA-256("<challenge>:<n>")` starts with `difficulty` zero bits. A browser solves it in
//! about a second with the page and script served here; a bot making many requests pays that
//! cost every time it is challenged.
//!
//! Nothing is stored. A challenge carries its own expiry, difficulty and client address, signed
//! with HMAC-SHA256, so only Merlon can issue one and it can't be moved to another client. A
//! solved challenge earns a pass cookie, also signed and bound to the client address, that
//! turns later `challenge` decisions for that client into `log` (rule `CP`) until it expires.
//! The pass records the difficulty that was solved, and only lifts challenges that would have
//! been no harder. Its expiry counts from when the challenge was issued, so posting the same
//! solution again doesn't extend it. Blocks, rate limits and Tier 1 hard rules are never
//! lifted by a pass.
//!
//! Binding to the address means a client whose address changes (a phone moving networks) is
//! challenged again; that is the price of passes that can't be shared.

use std::net::IpAddr;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Path prefix Merlon answers itself when proof-of-work challenges are on. Never forwarded.
pub const PREFIX: &str = "/.merlon/challenge/";
/// The solver script, for the challenge page and for applications that call it from their
/// own JavaScript.
pub const SCRIPT_PATH: &str = "/.merlon/challenge/pow.js";
/// Where solutions are posted.
pub const VERIFY_PATH: &str = "/.merlon/challenge/verify";
/// Name of the pass cookie.
pub const COOKIE: &str = "merlon_pass";
/// How long a client has to solve a challenge, in seconds.
pub const SOLVE_SECS: u64 = 300;
/// Largest verify request body read, in bytes.
pub const MAX_VERIFY_BODY: usize = 2048;

/// The solver script (no dependencies; uses the browser's built-in SHA-256).
pub const SCRIPT: &str = include_str!("challenge/pow.js");

const VERSION: &str = "1";
/// Pass cookie format version. 2 added the solved difficulty; version 1 passes are refused.
const PASS_VERSION: &str = "2";

type HmacSha256 = Hmac<Sha256>;

fn mac(key: &[u8], parts: &[&str]) -> HmacSha256 {
    // `new_from_slice` only fails for fixed-size key types, never for HMAC.
    let mut m =
        HmacSha256::new_from_slice(key).unwrap_or_else(|_| HmacSha256::new(&Default::default()));
    for p in parts {
        m.update(p.as_bytes());
        m.update(b"\n");
    }
    m
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

fn sign(key: &[u8], parts: &[&str]) -> String {
    hex(&mac(key, parts).finalize().into_bytes())
}

/// Whether `sig` (hex) is a valid signature of `parts` under any of `keys`. Constant time per
/// key.
fn signed_by_any(keys: &[Vec<u8>], parts: &[&str], sig: &str) -> bool {
    let Some(sig) = unhex(sig) else { return false };
    keys.iter()
        .any(|k| mac(k, parts).verify_slice(&sig).is_ok())
}

/// Issues a challenge for `ip`. `salt` makes it unique (the request id); it must not contain
/// `.`. Returns `None` without a key.
pub fn issue(keys: &[Vec<u8>], ip: IpAddr, salt: &str, difficulty: u8, now: u64) -> Option<String> {
    let key = keys.first()?;
    let salt: String = salt
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let exp = now.saturating_add(SOLVE_SECS).to_string();
    let bits = difficulty.to_string();
    let ip = ip.to_string();
    let sig = sign(key, &["merlon-challenge", VERSION, &exp, &bits, &salt, &ip]);
    Some(format!("{VERSION}.{exp}.{bits}.{salt}.{sig}"))
}

/// Why a solution was refused (a metric label, never shown to the client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not a challenge Merlon issued, or issued to another client.
    Forged,
    /// The challenge is too old.
    Expired,
    /// The number doesn't solve the puzzle.
    Wrong,
}

/// A correctly solved challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Solved {
    /// The difficulty that was solved.
    pub bits: u8,
    /// When the challenge was issued (Unix seconds); the pass's lifetime counts from here.
    pub issued: u64,
}

/// Checks a solution posted by `ip`.
pub fn verify(
    keys: &[Vec<u8>],
    challenge: &str,
    nonce: &str,
    ip: IpAddr,
    now: u64,
) -> Result<Solved, Refused> {
    let parts: Vec<&str> = challenge.split('.').collect();
    let [version, exp, bits, salt, sig] = parts.as_slice() else {
        return Err(Refused::Forged);
    };
    let ip = ip.to_string();
    if *version != VERSION
        || !signed_by_any(
            keys,
            &["merlon-challenge", version, exp, bits, salt, &ip],
            sig,
        )
    {
        return Err(Refused::Forged);
    }
    let (Ok(exp), Ok(bits)) = (exp.parse::<u64>(), bits.parse::<u8>()) else {
        return Err(Refused::Forged);
    };
    if now > exp {
        return Err(Refused::Expired);
    }
    if nonce.is_empty() || nonce.len() > 20 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refused::Wrong);
    }
    let mut h = Sha256::new();
    h.update(challenge.as_bytes());
    h.update(b":");
    h.update(nonce.as_bytes());
    if leading_zero_bits(&h.finalize()) >= u32::from(bits) {
        Ok(Solved {
            bits,
            issued: exp.saturating_sub(SOLVE_SECS),
        })
    } else {
        Err(Refused::Wrong)
    }
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut n = 0;
    for b in hash {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// A pass cookie value for `ip` that solved `solved`, valid for `secs` from when the challenge
/// was issued. Returns the value and its expiry; `None` without a key.
pub fn pass(keys: &[Vec<u8>], ip: IpAddr, solved: Solved, secs: u64) -> Option<(String, u64)> {
    let key = keys.first()?;
    let exp = solved.issued.saturating_add(secs);
    let (e, bits) = (exp.to_string(), solved.bits.to_string());
    let sig = sign(
        key,
        &["merlon-pass", PASS_VERSION, &e, &bits, &ip.to_string()],
    );
    Some((format!("{PASS_VERSION}.{e}.{bits}.{sig}"), exp))
}

/// The `Set-Cookie` header for a pass that lasts `secs` more seconds.
pub fn set_cookie(value: &str, secs: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{COOKIE}={value}; Path=/; Max-Age={secs}; HttpOnly; SameSite=Lax{secure}")
}

/// The highest difficulty among the valid, unexpired passes for `ip` in the `Cookie` header
/// values; `None` without one.
pub fn has_pass<'a>(
    keys: &[Vec<u8>],
    cookie_headers: impl IntoIterator<Item = &'a [u8]>,
    ip: IpAddr,
    now: u64,
) -> Option<u8> {
    if keys.is_empty() {
        return None;
    }
    let ip = ip.to_string();
    cookie_headers
        .into_iter()
        .filter_map(|h| std::str::from_utf8(h).ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .filter_map(|v| {
            let parts: Vec<&str> = v.split('.').collect();
            let [version, exp, bits, sig] = parts.as_slice() else {
                return None;
            };
            let valid = *version == PASS_VERSION
                && exp.parse::<u64>().is_ok_and(|e| now <= e)
                && signed_by_any(keys, &["merlon-pass", version, exp, bits, &ip], sig);
            valid.then(|| bits.parse::<u8>().ok()).flatten()
        })
        .max()
}

/// Reads `challenge` and `nonce` from an `application/x-www-form-urlencoded` body. Both are
/// plain ASCII (no percent-escapes needed), so values are taken as they are.
pub fn parse_solution(body: &[u8]) -> Option<(String, String)> {
    let body = std::str::from_utf8(body).ok()?;
    let (mut challenge, mut nonce) = (None, None);
    for pair in body.split('&') {
        match pair.split_once('=') {
            Some(("challenge", v)) => challenge = Some(v.to_owned()),
            Some(("nonce", v)) => nonce = Some(v.to_owned()),
            _ => {}
        }
    }
    Some((challenge?, nonce?))
}

/// The challenge page for a browser navigation. `reload` reloads the original URL once solved
/// (a GET); otherwise the page asks the user to go back and submit again (Merlon keeps no
/// request bodies to replay).
pub fn page(challenge: &str, difficulty: u8, reference: &str, reload: bool) -> String {
    // Challenge and reference only contain [0-9a-z.-], so they need no escaping; filter anyway.
    let safe = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .collect()
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <meta name=\"robots\" content=\"noindex\">\n<title>One moment</title>\n</head>\n<body>\n\
         <main id=\"merlon-challenge\" data-challenge=\"{c}\" data-difficulty=\"{difficulty}\" \
         data-verify=\"{VERIFY_PATH}\" data-reload=\"{r}\">\n<h1>One moment</h1>\n\
         <p id=\"merlon-status\">Checking your browser. This usually takes a second or two.</p>\n\
         <noscript><p>Please turn on JavaScript to continue.</p></noscript>\n\
         <p><small>Reference: {reference}</small></p>\n</main>\n\
         <script src=\"{SCRIPT_PATH}\"></script>\n</body>\n</html>\n",
        c = safe(challenge),
        r = u8::from(reload),
        reference = safe(reference),
    )
}

/// The challenge as JSON, for clients that don't want HTML (an application's own JavaScript
/// can solve it with the script at [`SCRIPT_PATH`]).
pub fn json(challenge: &str, difficulty: u8, reference: &str) -> String {
    format!(
        "{{\"challenge\":\"{challenge}\",\"difficulty\":{difficulty},\"verify\":\"{VERIFY_PATH}\",\
         \"script\":\"{SCRIPT_PATH}\",\"reference\":\"{reference}\"}}\n"
    )
}

/// Content-Security-Policy for the challenge page: only our own script, only our own endpoint.
pub const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
                            base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[cfg(test)]
mod tests;
