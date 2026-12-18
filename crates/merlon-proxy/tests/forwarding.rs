// SPDX-License-Identifier: Apache-2.0

//! What reaches the upstream, against the real binary (ADR 0032).
//!
//! A rejected request must not reach the application at all: not its body, and not its request
//! line or headers. An allowed request must arrive intact, whatever its size or framing.
//!
//! Needs the OWASP CRS (`scripts/fetch-crs.sh`); skipped without it unless
//! `MERLON_REQUIRE_CRS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;

/// SQL injection in the query string.
const ATTACK_QUERY: &str = "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--";
/// Inspection limit used by these tests, so "larger than the limit" stays quick to send.
const LIMIT: usize = 128 * 1024;

/// One request as the upstream received it.
#[derive(Debug, Clone)]
struct Seen {
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// An upstream that records every request it receives, body included (Content-Length or
/// chunked), and answers 200.
fn recording_upstream() -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 {
                        return;
                    }
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                    }
                }
                let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
                let mut body = Vec::new();
                if get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
                    loop {
                        let mut size = String::new();
                        if r.read_line(&mut size).unwrap_or(0) == 0 {
                            return; // cut off: record nothing, as the app would see no request
                        }
                        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
                        let mut chunk = vec![0u8; n + 2];
                        if r.read_exact(&mut chunk).is_err() {
                            return;
                        }
                        body.extend_from_slice(&chunk[..n]);
                        if n == 0 {
                            break;
                        }
                    }
                } else if let Some(cl) = get("content-length").and_then(|v| v.parse().ok()) {
                    body = vec![0u8; cl];
                    if r.read_exact(&mut body).is_err() {
                        // A request whose body never fully arrived still reached the app: record
                        // what came, which is the bug these tests guard against.
                        body.clear();
                    }
                }
                log.lock().unwrap().push(Seen {
                    line: line.trim_end().to_owned(),
                    headers,
                    body,
                });
                let _ = w.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
            });
        }
    });
    (port, seen)
}

struct Merlon {
    _child: KillOnDrop,
    listen: u16,
}

fn start(mode: &str, upstream: u16) -> Option<Merlon> {
    let crs = crs_dir()?;
    let (listen, admin) = (free_port(), free_port());
    let dir =
        std::env::temp_dir().join(format!("merlon-forwarding-{}-{listen}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (profiles, policies) = policy_dirs();
    let cfg_path = dir.join("merlon.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
mode = "{mode}"
[server]
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
threads = 1
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{upstream}"
[tier1]
crs_dir = "{crs}"
body_inspect_limit = {LIMIT}
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
[events]
sinks = ["file"]
file = "{events}"
"#,
            crs = crs.display(),
            events = dir.join("events.jsonl").display(),
        ),
    )
    .unwrap();
    let child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while !get(admin, "/readyz").is_ok_and(|r| r.starts_with("HTTP/1.1 200")) {
        assert!(Instant::now() < deadline, "merlon did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(Merlon {
        _child: child,
        listen,
    })
}

/// Sends raw request bytes and returns the whole response.
fn send(port: u16, head: &str, body: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    // A rejected request may be answered (and the connection closed) before the whole body is
    // sent; that is fine.
    let _ = s.write_all(body);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn post(port: u16, path: &str, ctype: &str, body: &[u8]) -> String {
    send(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nhost: test\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ),
        body,
    )
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Benign JSON of about `n` bytes, varied enough not to look like padding.
fn json_body(n: usize) -> Vec<u8> {
    let words = [
        "order", "shipping", "parcel", "weekday", "garden", "kitchen", "blue", "linen",
    ];
    let mut text = String::new();
    let mut i = 0;
    while text.len() < n {
        text.push_str(words[i % words.len()]);
        text.push(' ');
        i += 1;
    }
    format!("{{\"note\":\"{text}\"}}").into_bytes()
}

/// Waits briefly for the upstream log to settle, then returns it.
fn seen_after(log: &Arc<Mutex<Vec<Seen>>>, want: usize) -> Vec<Seen> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let got = log.lock().unwrap().clone();
        if got.len() >= want || Instant::now() > deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn rejected_requests_never_reach_the_upstream() {
    let (upstream, log) = recording_upstream();
    let Some(m) = start("enforce", upstream) else {
        return;
    };

    // The bypass: an attack in the query string, plus any body. Before ADR 0032 the request line
    // and headers were forwarded while the body was still being inspected.
    let resp = post(
        m.listen,
        ATTACK_QUERY,
        "application/x-www-form-urlencoded",
        b"a=b",
    );
    assert_eq!(status(&resp), 403, "{resp}");

    // The same with a body larger than the inspection limit (the rest is never read).
    let resp = post(
        m.listen,
        ATTACK_QUERY,
        "application/json",
        &json_body(3 * LIMIT),
    );
    assert_eq!(status(&resp), 403, "{resp}");

    // The attack in the body.
    let resp = post(
        m.listen,
        "/search",
        "application/x-www-form-urlencoded",
        b"q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
    );
    assert_eq!(status(&resp), 403, "{resp}");

    // Chunked framing: no Content-Length for the proxy to go by.
    let resp = send(
        m.listen,
        &format!(
            "POST {ATTACK_QUERY} HTTP/1.1\r\nhost: test\r\ncontent-type: application/x-www-form-urlencoded\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
        ),
        b"3\r\na=b\r\n0\r\n\r\n",
    );
    assert_eq!(status(&resp), 403, "{resp}");

    // Give anything that slipped through time to arrive, then check nothing did.
    std::thread::sleep(Duration::from_millis(500));
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.is_empty(),
        "rejected requests reached the upstream: {:?}",
        seen.iter().map(|s| &s.line).collect::<Vec<_>>()
    );

    // And an allowed request on the same proxy does arrive.
    let resp = post(m.listen, "/orders", "application/json", &json_body(100));
    assert_eq!(status(&resp), 200, "{resp}");
    assert_eq!(seen_after(&log, 1).len(), 1);
}

#[test]
fn allowed_bodies_arrive_intact() {
    let (upstream, log) = recording_upstream();
    // Monitor mode: every request is forwarded whatever the verdict, so this checks only that
    // the body survives inspection, at every size.
    let Some(m) = start("monitor", upstream) else {
        return;
    };
    let sizes = [
        10,
        16 * 1024,
        // Above Pingora's 64 KiB retry buffer: needs the vendored patch.
        100 * 1024,
        // Exactly at the inspection limit, and beyond it (the rest is streamed).
        LIMIT - 12,
        3 * LIMIT,
    ];
    for (i, n) in sizes.iter().enumerate() {
        let body = json_body(*n);
        let resp = post(m.listen, &format!("/orders/{i}"), "application/json", &body);
        assert_eq!(status(&resp), 200, "size {n}: {resp}");
        let seen = seen_after(&log, i + 1);
        let got = seen.last().unwrap();
        assert_eq!(got.line, format!("POST /orders/{i} HTTP/1.1"));
        assert_eq!(got.body.len(), body.len(), "size {n}: body length changed");
        assert!(got.body == body, "size {n}: body bytes changed");
    }

    // Chunked, including a body larger than the limit.
    for (i, n) in [50usize, 2 * LIMIT].iter().enumerate() {
        let body = json_body(*n);
        let mut chunked = Vec::new();
        for part in body.chunks(7000) {
            chunked.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            chunked.extend_from_slice(part);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        let resp = send(
            m.listen,
            &format!(
                "POST /chunked/{i} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            ),
            &chunked,
        );
        assert_eq!(status(&resp), 200, "chunked {n}: {resp}");
        let seen = log.lock().unwrap().clone();
        let got = seen
            .iter()
            .find(|s| s.line == format!("POST /chunked/{i} HTTP/1.1"))
            .expect("chunked request reached the upstream");
        assert!(got.body == body, "chunked {n}: body changed");
    }
}

#[test]
fn expect_continue_is_answered_by_merlon() {
    let (upstream, log) = recording_upstream();
    let Some(m) = start("monitor", upstream) else {
        return;
    };
    let body = json_body(2000);
    let mut s = TcpStream::connect(("127.0.0.1", m.listen)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        s,
        "POST /upload HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\ncontent-length: {}\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    // The client waits for 100 Continue before sending the body; it must not have to time out.
    let mut first = [0u8; 25];
    s.read_exact(&mut first).unwrap();
    assert!(
        first.starts_with(b"HTTP/1.1 100 Continue\r\n"),
        "{}",
        String::from_utf8_lossy(&first)
    );
    s.write_all(&body).unwrap();
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    let rest = String::from_utf8_lossy(&rest);
    assert!(rest.contains("HTTP/1.1 200"), "{rest}");
    assert!(
        !rest.contains("100 Continue"),
        "second 100 Continue: {rest}"
    );

    let seen = seen_after(&log, 1);
    assert_eq!(seen.len(), 1);
    assert!(seen[0].body == body, "body changed");
    assert_eq!(seen[0].header("expect"), None, "expect header forwarded");
}
