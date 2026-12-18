// SPDX-License-Identifier: Apache-2.0

//! Parsing of libmodsecurity log lines into rule matches (pure, no FFI).

/// One CRS rule that matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMatch {
    /// Rule id, e.g. 942100.
    pub id: u32,
    /// ModSecurity severity 0 (emergency) to 7 (debug), if the rule has one.
    pub severity: Option<u8>,
}

impl RuleMatch {
    /// CRS anomaly points for this match: critical 5, error 4, warning 3, notice 2.
    pub fn points(&self) -> u32 {
        match self.severity {
            Some(0..=2) => 5,
            Some(3) => 4,
            Some(4) => 3,
            Some(5) => 2,
            _ => 0,
        }
    }

    /// Whether the rule is critical (severity 0 to 2).
    pub fn is_critical(&self) -> bool {
        matches!(self.severity, Some(0..=2))
    }
}

/// Extracts the value of `[key "value"]` from a log line.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("[{key} \"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find("\"]")?;
    Some(&rest[..end])
}

/// Parses one log line. Returns `None` for lines that aren't rule matches.
///
/// Matched data (`[data "..."]`) is never read: it can contain request content.
pub fn parse_log_line(line: &str) -> Option<RuleMatch> {
    let id = field(line, "id")?.parse().ok()?;
    let severity = field(line, "severity").and_then(|s| s.parse().ok());
    Some(RuleMatch { id, severity })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_typical_line() {
        let line = r#"ModSecurity: Warning. detected SQLi using libinjection. [file "/x/942100.conf"] [line "1"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1 found"] [severity "2"] [ver "OWASP_CRS/4.31.0"] [tag "attack-sqli"]"#;
        let m = parse_log_line(line).unwrap();
        assert_eq!(
            m,
            RuleMatch {
                id: 942100,
                severity: Some(2)
            }
        );
        assert_eq!(m.points(), 5);
        assert!(m.is_critical());
    }

    #[test]
    fn missing_severity_and_garbage() {
        let m = parse_log_line(r#"[id "920350"] [msg "x"]"#).unwrap();
        assert_eq!(m.severity, None);
        assert_eq!(m.points(), 0);
        assert!(parse_log_line("nothing here").is_none());
        assert!(parse_log_line(r#"[id "abc"]"#).is_none());
        assert!(parse_log_line(r#"[id "12"#).is_none());
    }

    #[test]
    fn severity_points() {
        let p = |s| {
            RuleMatch {
                id: 1,
                severity: Some(s),
            }
            .points()
        };
        assert_eq!([p(2), p(3), p(4), p(5), p(6)], [5, 4, 3, 2, 0]);
    }
}
