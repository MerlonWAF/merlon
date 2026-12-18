// SPDX-License-Identifier: Apache-2.0

//! Body parsing by content type: JSON, urlencoded, multipart and XML.
//!
//! Every parser is bounded: depth, key count and inspected bytes are limited, and
//! anything cut off sets the `oversize` flag. Parse failures never fail the request;
//! the raw text (masked and sampled) is kept under `_raw` so an attack hidden in a
//! malformed body is still visible.

use serde_json::{Map, Value};

use crate::fields::Fields;
use crate::mask::is_secret_key;

/// Limits for body parsing.
#[derive(Debug, Clone, Copy)]
pub struct BodyLimits {
    /// Nesting depth.
    pub max_depth: usize,
    /// Total keys and array items kept.
    pub max_keys: usize,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_keys: 1_000,
        }
    }
}

struct Walker<'a> {
    f: &'a mut Fields,
    limits: BodyLimits,
    keys: usize,
}

impl Walker<'_> {
    fn take_key(&mut self) -> bool {
        if self.keys >= self.limits.max_keys {
            self.f.flags.oversize = true;
            return false;
        }
        self.keys += 1;
        true
    }

    fn json(&mut self, v: &Value, depth: usize) -> Value {
        if depth > self.limits.max_depth {
            self.f.flags.oversize = true;
            return Value::String("<max depth>".to_owned());
        }
        match v {
            Value::Object(m) => {
                let mut out = Map::new();
                for (k, v) in m {
                    if !self.take_key() {
                        break;
                    }
                    let name = self.f.key(k, false);
                    let nested = matches!(v, Value::Object(_) | Value::Array(_));
                    let val = if is_secret_key(&name) || is_secret_key(k) {
                        let text = if nested {
                            v.to_string()
                        } else {
                            scalar_text(v)
                        };
                        Value::String(self.f.secret(&text, false))
                    } else {
                        self.json(v, depth + 1)
                    };
                    merge(&mut out, name, val);
                }
                Value::Object(out)
            }
            Value::Array(a) => {
                let mut out = Vec::new();
                for item in a {
                    if !self.take_key() {
                        break;
                    }
                    out.push(self.json(item, depth + 1));
                }
                Value::Array(out)
            }
            Value::String(s) => Value::String(self.f.value(s, false)),
            Value::Number(n) => Value::String(n.to_string()),
            Value::Bool(b) => Value::Bool(*b),
            Value::Null => Value::Null,
        }
    }
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Inserts under `key`, turning repeated keys into arrays.
fn merge(map: &mut Map<String, Value>, key: String, val: Value) {
    match map.get_mut(&key) {
        None => {
            map.insert(key, val);
        }
        Some(Value::Array(existing)) if matches!(val, Value::String(_)) => existing.push(val),
        Some(existing) => {
            let first = std::mem::take(existing);
            *existing = Value::Array(vec![first, val]);
        }
    }
}

/// Parses `a=1&b=2` into an object. Shared by the query string and form bodies.
pub(crate) fn parse_urlencoded(raw: &str, f: &mut Fields, limits: BodyLimits) -> Value {
    let mut out = Map::new();
    for (keys, pair) in raw.split('&').filter(|p| !p.is_empty()).enumerate() {
        if keys >= limits.max_keys {
            f.flags.oversize = true;
            break;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let name = f.key(k, true);
        let val = if is_secret_key(&name) {
            f.secret(v, true)
        } else {
            f.value(v, true)
        };
        merge(&mut out, name, Value::String(val));
    }
    Value::Object(out)
}

fn raw_fallback(bytes: &[u8], f: &mut Fields, why: &str) -> Value {
    let text = String::from_utf8_lossy(bytes);
    let mut m = Map::new();
    m.insert("_raw".to_owned(), Value::String(f.value(&text, false)));
    m.insert("_parse_error".to_owned(), Value::String(why.to_owned()));
    Value::Object(m)
}

/// The media type of a `Content-Type` header, lower-cased, without parameters.
fn media_type(ct: &str) -> String {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Parses a body according to its content type.
pub(crate) fn parse_body(
    ct: Option<&str>,
    body: &[u8],
    f: &mut Fields,
    limits: BodyLimits,
) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    let ct = ct.unwrap_or("");
    let mt = media_type(ct);
    match mt.as_str() {
        "application/json" | "text/json" => parse_json(body, f, limits),
        t if t.ends_with("+json") => parse_json(body, f, limits),
        "application/x-www-form-urlencoded" => {
            parse_urlencoded(&String::from_utf8_lossy(body), f, limits)
        }
        "multipart/form-data" => match boundary(ct) {
            Some(b) => parse_multipart(body, &b, f, limits),
            None => raw_fallback(body, f, "multipart without boundary"),
        },
        "application/xml" | "text/xml" => parse_xml(body, f, limits),
        t if t.ends_with("+xml") => parse_xml(body, f, limits),
        _ => {
            // Unknown or missing content type: keep it as text so nothing is hidden.
            let mut m = Map::new();
            m.insert(
                "_raw".to_owned(),
                Value::String(f.value(&String::from_utf8_lossy(body), false)),
            );
            Value::Object(m)
        }
    }
}

fn parse_json(body: &[u8], f: &mut Fields, limits: BodyLimits) -> Value {
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => Walker { f, limits, keys: 0 }.json(&v, 0),
        Err(_) => raw_fallback(body, f, "invalid json"),
    }
}

fn boundary(ct: &str) -> Option<String> {
    let lower = ct.to_ascii_lowercase();
    let at = lower.find("boundary=")? + "boundary=".len();
    let rest = ct.get(at..)?;
    let b = if let Some(q) = rest.strip_prefix('"') {
        q.split('"').next()?
    } else {
        rest.split([';', ' ']).next()?
    };
    (!b.is_empty() && b.len() <= 200).then(|| b.to_owned())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The value of `name="..."` in a header-ish string.
fn param(s: &str, name: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let pat = format!("{name}=\"");
    let mut from = 0;
    while let Some(i) = lower[from..].find(&pat) {
        let at = from + i;
        // Make sure we matched a whole parameter name (`name=`, not `filename=`).
        if at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric() {
            let start = at + pat.len();
            let end = s[start..].find('"')?;
            return Some(s[start..start + end].to_owned());
        }
        from = at + pat.len();
    }
    None
}

fn parse_multipart(body: &[u8], boundary: &str, f: &mut Fields, limits: BodyLimits) -> Value {
    let delim = format!("--{boundary}");
    let mut out = Map::new();
    let mut rest = body;
    let mut keys = 0;
    // Skip the preamble up to the first delimiter.
    match find(rest, delim.as_bytes()) {
        Some(i) => rest = &rest[i + delim.len()..],
        None => return raw_fallback(body, f, "multipart boundary not found"),
    }
    loop {
        if rest.starts_with(b"--") {
            break; // closing delimiter
        }
        let part_end = find(rest, delim.as_bytes());
        let part = &rest[..part_end.unwrap_or(rest.len())];
        let part = part
            .strip_prefix(b"\r\n")
            .or_else(|| part.strip_prefix(b"\n"))
            .unwrap_or(part);

        if keys >= limits.max_keys {
            f.flags.oversize = true;
            break;
        }
        keys += 1;

        let (head, data) = match find(part, b"\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match find(part, b"\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => (part, &[][..]),
            },
        };
        let data = data
            .strip_suffix(b"\r\n")
            .or_else(|| data.strip_suffix(b"\n"))
            .unwrap_or(data);
        let head = String::from_utf8_lossy(head);
        let disposition = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
            .unwrap_or("");
        let name = f.key(&param(disposition, "name").unwrap_or_default(), false);
        if let Some(filename) = param(disposition, "filename") {
            let mut file = Map::new();
            file.insert(
                "filename".to_owned(),
                Value::String(f.value(&filename, false)),
            );
            file.insert("bytes".to_owned(), Value::String(data.len().to_string()));
            if let Some(ct) = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
                .and_then(|l| l.split_once(':'))
            {
                file.insert(
                    "content_type".to_owned(),
                    Value::String(f.value(ct.1.trim(), false)),
                );
            }
            merge(&mut out, name, Value::Object(file));
        } else {
            let text = String::from_utf8_lossy(data);
            let v = if is_secret_key(&name) {
                f.secret(&text, false)
            } else {
                f.value(&text, false)
            };
            merge(&mut out, name, Value::String(v));
        }

        match part_end {
            Some(i) => rest = &rest[i + delim.len()..],
            None => break,
        }
    }
    Value::Object(out)
}

/// Bytes or text from the XML reader, as an owned lossy string.
fn lossy(b: impl AsRef<[u8]>) -> String {
    String::from_utf8_lossy(b.as_ref()).into_owned()
}

fn parse_xml(body: &[u8], f: &mut Fields, limits: BodyLimits) -> Value {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_reader(body);
    let mut out: Map<String, Value> = Map::new();
    let mut stack: Vec<String> = Vec::new();
    let mut keys = 0usize;

    let append = |out: &mut Map<String, Value>,
                  f: &mut Fields,
                  keys: &mut usize,
                  path: String,
                  text: &str| {
        let secret = path.rsplit(['/', '@']).next().is_some_and(is_secret_key);
        let val = if secret {
            f.secret(text, false)
        } else {
            f.value(text, false)
        };
        match out.get_mut(&path) {
            Some(Value::String(existing)) => {
                existing.push(' ');
                existing.push_str(&val);
            }
            _ => {
                if *keys >= limits.max_keys {
                    f.flags.oversize = true;
                    return;
                }
                *keys += 1;
                out.insert(path, Value::String(val));
            }
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = f.key(&lossy(e.name().as_ref()), false);
                if stack.len() >= limits.max_depth {
                    f.flags.oversize = true;
                    break;
                }
                stack.push(name);
                let path = stack.join("/");
                for a in e.attributes().flatten() {
                    let k = f.key(&lossy(a.key.as_ref()), false);
                    append(
                        &mut out,
                        f,
                        &mut keys,
                        format!("{path}@{k}"),
                        &lossy(a.value.as_ref()),
                    );
                }
            }
            Ok(Event::Empty(e)) => {
                let name = f.key(&lossy(e.name().as_ref()), false);
                let path = if stack.is_empty() {
                    name
                } else {
                    format!("{}/{name}", stack.join("/"))
                };
                for a in e.attributes().flatten() {
                    let k = f.key(&lossy(a.key.as_ref()), false);
                    append(
                        &mut out,
                        f,
                        &mut keys,
                        format!("{path}@{k}"),
                        &lossy(a.value.as_ref()),
                    );
                }
                append(&mut out, f, &mut keys, path, "");
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Text(t)) => {
                let text = lossy(t.into_inner().as_ref());
                if !text.trim().is_empty() {
                    append(&mut out, f, &mut keys, stack.join("/"), text.trim());
                }
            }
            Ok(Event::CData(c)) => {
                let text = lossy(c.into_inner().as_ref());
                append(&mut out, f, &mut keys, stack.join("/"), &text);
            }
            // The DOCTYPE is where XXE payloads live, so keep it.
            Ok(Event::DocType(d)) => {
                let text = lossy(d.into_inner().as_ref());
                append(&mut out, f, &mut keys, "!doctype".to_owned(), &text);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => {
                out.insert(
                    "_parse_error".to_owned(),
                    Value::String("invalid xml".to_owned()),
                );
                break;
            }
        }
    }
    if out.is_empty() {
        return raw_fallback(body, f, "no xml content");
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests;
