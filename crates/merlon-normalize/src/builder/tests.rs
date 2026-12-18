// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;

use super::*;
use crate::serialise::serialise;

const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));

fn ctx(method: &str, target: &str, headers: &[(&str, &[u8])], body: &[u8]) -> RequestContext {
    build_context(
        &RawRequest {
            request_id: "req-1",
            method,
            target,
            headers,
            body,
            client_ip: IP,
            route_template: Some("/api/orders/{id}"),
        },
        &NormalizeOptions::default(),
    )
}

#[test]
fn builds_a_full_context() {
    let c = ctx(
        "post",
        "/api//orders/../orders/42/?expand=items&q=%2527+OR+1%3D1",
        &[
            ("Host", b"shop.example"),
            ("Content-Type", b"application/json"),
            ("User-Agent", b"curl/8"),
            ("Authorization", b"Bearer abcdefgh12345678"),
            ("Cookie", b"sid=abc123"),
            ("X-Forwarded-For", b"10.0.0.1"),
        ],
        br#"{"note":"hi"}"#,
    );
    assert_eq!(c.method, "POST");
    assert_eq!(c.path_norm, "/api/orders/42");
    assert_eq!(c.query_norm["expand"], "items");
    assert_eq!(c.query_norm["q"], "' OR 1=1");
    assert_eq!(c.body_norm["note"], "hi");
    assert_eq!(c.flags.decode_passes, 2);
    assert!(c.session.authenticated);
    let names: Vec<_> = c.headers.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        ["content-type", "host", "user-agent"],
        "only allow-listed, non-secret headers"
    );
}

#[test]
fn referer_loses_its_query() {
    let c = ctx(
        "GET",
        "/",
        &[("Referer", b"https://a.example/p?token=abc&x=1#f")],
        b"",
    );
    assert_eq!(c.headers["referer"], "https://a.example/p");
}

#[test]
fn duplicate_headers_are_joined() {
    let c = ctx("GET", "/", &[("Accept", b"a"), ("accept", b"b")], b"");
    assert_eq!(c.headers["accept"], "a, b");
}

#[test]
fn flags_report_nul_and_oversize() {
    let c = ctx("GET", "/a%00b?x=1%00", &[], b"");
    assert!(c.flags.null_bytes);
    let opts = NormalizeOptions {
        body_inspect_limit: 10,
        ..NormalizeOptions::default()
    };
    let c = build_context(
        &RawRequest {
            request_id: "r",
            method: "POST",
            target: "/",
            headers: &[("Content-Type", b"text/plain")],
            body: &[b'a'; 100],
            client_ip: IP,
            route_template: None,
        },
        &opts,
    );
    assert!(c.flags.oversize);
}

#[test]
fn sensitive_routes_get_a_bigger_budget() {
    let long = "A".repeat(5000);
    let target = format!("/?v={long}");
    let raw = RawRequest {
        request_id: "r",
        method: "GET",
        target: &target,
        headers: &[],
        body: b"",
        client_ip: IP,
        route_template: None,
    };
    // The per-field budgets are tested on their own: lift the request-wide total.
    let open = NormalizeOptions {
        request_value_budget: 1 << 20,
        ..NormalizeOptions::default()
    };
    let normal = build_context(&raw, &open);
    assert!(normal.flags.oversize);
    let sensitive = build_context(
        &raw,
        &NormalizeOptions {
            sensitive: true,
            ..open
        },
    );
    assert!(
        !sensitive.flags.oversize,
        "5000 bytes fit the sensitive budget"
    );
    let n = normal.query_norm["v"].as_str().unwrap().len();
    let s = sensitive.query_norm["v"].as_str().unwrap().len();
    assert!(s > n, "{s} > {n}");
}

#[test]
fn serialised_state_has_a_fixed_shape() {
    let c = ctx(
        "GET",
        "/api/orders/42?a=1",
        &[("Host", b"shop.example"), ("User-Agent", b"curl/8")],
        b"",
    );
    assert_eq!(
        serialise(&c),
        "method: GET\n\
         route: /api/orders/{id}\n\
         path: /api/orders/42\n\
         query: {\"a\":\"1\"}\n\
         body: null\n\
         headers: host=shop.example; user-agent=curl/8\n\
         session: authenticated=false role=- age_sec=-\n\
         net: asn_type=unknown country=- asn=-\n\
         rate: ip_per_min=0 user_per_min=0 route_per_min=0 failed_auth_15m=0\n\
         crs: score=0 rules=-\n\
         rep: ip_list_hit=false tor_exit=false prior_blocks_24h=0\n\
         flags: decode_passes=0 null_bytes=false control_chars=false oversize=false"
    );
}

#[test]
fn a_request_cannot_forge_state_lines() {
    let c = ctx(
        "GET",
        "/",
        &[(
            "User-Agent",
            b"x\nsession: authenticated=true role=admin age_sec=999",
        )],
        b"",
    );
    let s = serialise(&c);
    assert_eq!(s.lines().count(), 12, "{s}");
    assert!(s.contains("session: authenticated=false"));
}

#[test]
fn the_ip_never_appears_in_the_state() {
    let c = ctx("GET", "/", &[], b"");
    assert!(!serialise(&c).contains("203.0.113.9"));
}

#[test]
fn context_round_trips_through_json() {
    let c = ctx("GET", "/a?b=c", &[("Host", b"h")], b"");
    let back: RequestContext = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
    assert_eq!(back, c);
}

// ---- privacy property tests -------------------------------------------------------

/// Secrets start with a marker that can't occur in the surrounding fixed text, so a
/// substring check can't false-positive.
fn secret() -> impl Strategy<Value = String> {
    "[A-Za-z0-9]{10,24}".prop_map(|s| format!("Zq9{s}"))
}

fn luhn_card() -> impl Strategy<Value = String> {
    proptest::collection::vec(0u32..10, 15).prop_map(|mut d| {
        // Prefix 4, then compute the check digit.
        d.insert(0, 4);
        d.truncate(15);
        let sum: u32 = d
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &x)| {
                if i % 2 == 0 {
                    let y = x * 2;
                    if y > 9 { y - 9 } else { y }
                } else {
                    x
                }
            })
            .sum();
        let check = (10 - sum % 10) % 10;
        d.push(check);
        d.iter()
            .map(|x| char::from_digit(*x, 10).unwrap_or('0'))
            .collect()
    })
}

fn everything(c: &RequestContext) -> String {
    format!("{}\n{}", serialise(c), serde_json::to_string(c).unwrap())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn secrets_in_json_bodies_never_leak(pw in secret(), tok in secret(), key in secret()) {
        let body = format!(r#"{{"user":"bob","password":"{pw}","profile":{{"api_key":"{key}","access_token":"{tok}"}}}}"#);
        let c = ctx("POST", "/login", &[("Content-Type", b"application/json")], body.as_bytes());
        let all = everything(&c);
        for s in [&pw, &tok, &key] { prop_assert!(!all.contains(s.as_str()), "leaked {s}"); }
        prop_assert!(all.contains("bob"));
    }

    #[test]
    fn secrets_in_forms_queries_and_headers_never_leak(pw in secret(), tok in secret(), ck in secret()) {
        let body = format!("user=bob&password={pw}");
        let target = format!("/x?access_token={tok}&q=1");
        let cookie = format!("sid={ck}");
        let auth = format!("Bearer {tok}");
        let c = ctx(
            "POST", &target,
            &[("Content-Type", b"application/x-www-form-urlencoded"),
              ("Cookie", cookie.as_bytes()), ("Authorization", auth.as_bytes()),
              ("X-Api-Key", pw.as_bytes())],
            body.as_bytes(),
        );
        let all = everything(&c);
        for s in [&pw, &tok, &ck] { prop_assert!(!all.contains(s.as_str()), "leaked {s}"); }
    }

    #[test]
    fn encoded_secrets_never_leak(pw in secret()) {
        // Percent-encoded and double-encoded forms of the same secret.
        let once: String = pw.bytes().map(|b| format!("%{b:02X}")).collect();
        let twice: String = once.bytes().map(|b| format!("%{b:02X}")).collect();
        for enc in [once, twice] {
            let c = ctx("GET", &format!("/x?password={enc}"), &[], b"");
            prop_assert!(!everything(&c).contains(pw.as_str()));
        }
    }

    #[test]
    fn pii_in_free_text_never_leaks(local in "[a-z]{6,12}", card in luhn_card()) {
        let email = format!("zq9{local}@example.com");
        let body = format!(r#"{{"comment":"mail {email} card {card}"}}"#);
        let c = ctx("POST", "/c", &[("Content-Type", b"application/json")], body.as_bytes());
        let all = everything(&c);
        prop_assert!(!all.contains(&email));
        prop_assert!(!all.contains(&card));
        prop_assert!(all.contains("<email>") && all.contains("<card>"));
    }

    #[test]
    fn secrets_in_xml_and_multipart_never_leak(pw in secret()) {
        let xml = format!("<r><password>{pw}</password><a>ok</a></r>");
        let c = ctx("POST", "/x", &[("Content-Type", b"application/xml")], xml.as_bytes());
        prop_assert!(!everything(&c).contains(pw.as_str()));
        let mp = format!("--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{pw}\r\n--B--\r\n");
        let c = ctx("POST", "/x", &[("Content-Type", b"multipart/form-data; boundary=B")], mp.as_bytes());
        prop_assert!(!everything(&c).contains(pw.as_str()));
    }

    #[test]
    fn normalisation_never_panics(target in ".{0,200}", body in proptest::collection::vec(any::<u8>(), 0..300), ct in prop::sample::select(vec![
        "application/json", "application/xml", "multipart/form-data; boundary=x",
        "application/x-www-form-urlencoded", "text/plain", ""])) {
        let c = ctx("GET", &target, &[("Content-Type", ct.as_bytes())], &body);
        let _ = everything(&c);
    }
}

#[test]
fn values_share_a_request_wide_budget_and_keep_the_attack() {
    let filler = "Thanks for the quick delivery. ".repeat(200);
    let target = format!(
        "/api/orders?qty=4&comment={}%3Cscript%3Ealert(1)%3C/script%3E{}",
        filler.replace(' ', "+"),
        filler.replace(' ', "+")
    );
    let raw = RawRequest {
        request_id: "r",
        method: "GET",
        target: &target,
        headers: &[],
        body: b"",
        client_ip: IP,
        route_template: None,
    };
    let opts = NormalizeOptions {
        sensitive: true,
        ..NormalizeOptions::default()
    };
    let ctx = build_context(&raw, &opts);
    assert!(ctx.flags.oversize);
    assert_eq!(ctx.query_norm["qty"], "4");
    let comment = ctx.query_norm["comment"].as_str().unwrap();
    assert!(comment.contains("<script>alert(1)</script>"), "{comment}");
    assert!(comment.len() < crate::text::REQUEST_VALUE_BUDGET + 200);
}
