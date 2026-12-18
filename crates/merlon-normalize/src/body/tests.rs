// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::*;

fn parse(ct: &str, body: &[u8]) -> (Value, Fields) {
    let mut f = Fields::new(2048);
    let v = parse_body(Some(ct), body, &mut f, BodyLimits::default());
    (v, f)
}

#[test]
fn json_basic_with_numbers_as_strings() {
    let (v, f) = parse(
        "application/json",
        br#"{"a":1,"b":[true,null,"x"],"c":{"d":2.5}}"#,
    );
    assert_eq!(v, json!({"a":"1","b":[true,null,"x"],"c":{"d":"2.5"}}));
    assert!(!f.flags.oversize);
}

#[test]
fn json_secret_keys_are_dropped() {
    let (v, _) = parse(
        "application/json; charset=utf-8",
        br#"{"user":"bob","password":"hunter2!","nested":{"api_key":"abcd1234"},"token":{"a":1}}"#,
    );
    assert_eq!(v["user"], "bob");
    assert_eq!(v["password"], "<secret len=8 class=mixed>");
    assert_eq!(v["nested"]["api_key"], "<secret len=8 class=alnum>");
    assert!(v["token"].as_str().unwrap().starts_with("<secret"));
    assert!(!v.to_string().contains("hunter2"));
}

#[test]
fn json_values_are_decoded_and_masked() {
    let (v, f) = parse(
        "application/json",
        br#"{"q":"%2527 OR 1=1","e":"a@b.com","c":"4111 1111 1111 1111"}"#,
    );
    assert_eq!(v["q"], "' OR 1=1");
    assert_eq!(v["e"], "<email>");
    assert_eq!(v["c"], "<card>");
    assert_eq!(f.flags.decode_passes, 2);
}

#[test]
fn json_depth_and_key_limits() {
    let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
    let (v, f) = parse("application/json", deep.as_bytes());
    assert!(f.flags.oversize);
    assert!(v.to_string().contains("<max depth>"));

    let many: String = format!(
        "{{{}}}",
        (0..1500)
            .map(|i| format!("\"k{i}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (v, f) = parse("application/json", many.as_bytes());
    assert!(f.flags.oversize);
    assert_eq!(v.as_object().unwrap().len(), 1000);
}

#[test]
fn invalid_json_keeps_masked_raw_text() {
    let (v, _) = parse(
        "application/json",
        b"{\"q\": \"' OR 1=1\" oops mail a@b.com",
    );
    assert_eq!(v["_parse_error"], "invalid json");
    let raw = v["_raw"].as_str().unwrap();
    assert!(raw.contains("OR 1=1") && !raw.contains("a@b.com"));
}

#[test]
fn urlencoded_with_repeats_and_secrets() {
    let (v, _) = parse(
        "application/x-www-form-urlencoded",
        b"a=1&a=2&b=x+y&password=s3cr3t%21&flag&e=%61@b.com",
    );
    assert_eq!(v["a"], json!(["1", "2"]));
    assert_eq!(v["b"], "x y");
    assert_eq!(v["password"], "<secret len=7 class=mixed>");
    assert_eq!(v["flag"], "");
    assert_eq!(v["e"], "<email>");
}

#[test]
fn multipart_fields_and_files() {
    let body = b"--XX\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XX\r\nContent-Disposition: form-data; name=\"api_key\"\r\n\r\nabcd1234\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\nContent-Type: application/x-php\r\n\r\n<?php system($_GET[0]); ?>\r\n--XX--\r\n";
    let (v, _) = parse("multipart/form-data; boundary=XX", body);
    assert_eq!(v["title"], "hello");
    assert_eq!(v["api_key"], "<secret len=8 class=alnum>");
    assert_eq!(v["f"]["filename"], "a.php");
    assert_eq!(v["f"]["bytes"], "26");
    assert_eq!(v["f"]["content_type"], "application/x-php");
    assert!(
        !v.to_string().contains("system("),
        "file contents are not kept"
    );
}

#[test]
fn multipart_without_boundary_or_with_garbage() {
    let (v, _) = parse("multipart/form-data", b"abc");
    assert_eq!(v["_parse_error"], "multipart without boundary");
    let (v, _) = parse("multipart/form-data; boundary=\"Q\"", b"no delimiter here");
    assert_eq!(v["_parse_error"], "multipart boundary not found");
}

#[test]
fn xml_elements_attributes_and_doctype() {
    let xml = br#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><order id="7"><item sku="a">&x;</item><password>pw12345</password><empty/></order>"#;
    let (v, _) = parse("application/xml", xml);
    assert_eq!(v["order@id"], "7");
    assert_eq!(v["order/item@sku"], "a");
    assert_eq!(v["order/password"], "<secret len=7 class=alnum>");
    assert!(
        v["!doctype"]
            .as_str()
            .unwrap()
            .contains("file:///etc/passwd")
    );
    assert!(v.get("order/empty").is_some());
}

#[test]
fn xml_depth_limit_and_errors() {
    let deep = format!("{}x{}", "<a>".repeat(40), "</a>".repeat(40));
    let (_, f) = parse("text/xml", deep.as_bytes());
    assert!(f.flags.oversize);
    let (v, _) = parse("application/xml", b"not xml at all <<<");
    assert!(v.get("_raw").is_some() || v.get("_parse_error").is_some());
}

#[test]
fn unknown_content_type_is_kept_as_text() {
    let (v, _) = parse("application/octet-stream", b"' OR 1=1 --");
    assert_eq!(v["_raw"], "' OR 1=1 --");
    let mut f = Fields::new(2048);
    assert_eq!(
        parse_body(None, b"", &mut f, BodyLimits::default()),
        Value::Null
    );
}

#[test]
fn long_values_are_sampled() {
    let big = format!(r#"{{"v":"{}"}}"#, "A".repeat(10_000));
    let (v, f) = parse("application/json", big.as_bytes());
    assert!(f.flags.oversize);
    assert!(v["v"].as_str().unwrap().len() < 2200);
}
