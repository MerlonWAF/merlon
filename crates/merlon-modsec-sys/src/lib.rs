// SPDX-License-Identifier: Apache-2.0

//! libmodsecurity FFI and its safe wrapper. All `unsafe` code in Merlon lives here.
//!
//! The engine runs the OWASP CRS in detection-only mode and reports which rules
//! matched. Merlon decides what to do about it (see `merlon-policy`); ModSecurity never
//! blocks anything itself.
//!
//! Matched data is never captured: only rule ids and severities leave this crate, so
//! request content can't leak through the signature layer.

mod ffi;
mod parse;

use std::ffi::{CStr, CString, c_void};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;

pub use parse::{RuleMatch, parse_log_line};

/// Errors from the signature engine.
#[derive(Debug, thiserror::Error)]
pub enum ModSecError {
    /// libmodsecurity failed to initialise.
    #[error("libmodsecurity failed to initialise")]
    Init,
    /// A rules file or directive was rejected.
    #[error("rules rejected: {0}")]
    Rules(String),
    /// The rules directory is missing or has no rule files.
    #[error("no rule files found in {0}")]
    NoRules(PathBuf),
    /// The request can't be passed to the engine (for example an embedded NUL byte).
    #[error("invalid request for the signature engine: {0}")]
    InvalidInput(&'static str),
    /// libmodsecurity reported a failure while processing a request.
    #[error("signature engine failed in step {0}")]
    Process(&'static str),
}

/// Engine settings.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Directory with the CRS `rules/` files (`REQUEST-*.conf`).
    pub rules_dir: PathBuf,
    /// CRS paranoia level (1 to 4; Merlon allows 1 or 2).
    pub paranoia: u8,
    /// Largest request body inspected, in bytes.
    pub body_limit: usize,
}

/// A request as the engine sees it.
#[derive(Debug, Clone, Copy)]
pub struct SigRequest<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Raw request target: path and query, as received.
    pub uri: &'a str,
    /// HTTP version, e.g. `1.1`.
    pub http_version: &'a str,
    /// Client address.
    pub client_ip: &'a str,
    /// Headers in wire order; values may be non-UTF-8.
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// Request body, already truncated to the inspection limit.
    pub body: &'a [u8],
}

/// What the engine found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigResult {
    /// Matched rules in the order they fired, excluding CRS's own bookkeeping rules.
    pub matches: Vec<RuleMatch>,
}

impl SigResult {
    /// Sum of CRS anomaly points over all matches.
    pub fn anomaly_score(&self) -> u32 {
        self.matches.iter().map(RuleMatch::points).sum()
    }

    /// Whether any matched rule is critical.
    pub fn has_critical(&self) -> bool {
        self.matches.iter().any(RuleMatch::is_critical)
    }
}

/// CRS bookkeeping rules that report the score instead of detecting anything. Counting
/// them would double count.
fn is_bookkeeping(id: u32) -> bool {
    matches!(id, 949_110 | 959_100 | 980_130 | 980_170)
}

/// A loaded rule set. Cheap to share: wrap it in an `Arc`.
#[derive(Debug)]
pub struct ModSecEngine {
    ms: NonNull<ffi::ModSecurity>,
    rules: NonNull<ffi::RulesSet>,
}

// SAFETY: libmodsecurity documents the `ModSecurity` instance and a fully loaded
// `RulesSet` as shareable between threads: every request gets its own `Transaction`,
// and the rules are never mutated after `new` returns. We keep both pointers private
// and only ever create transactions from them.
unsafe impl Send for ModSecEngine {}
// SAFETY: see above.
unsafe impl Sync for ModSecEngine {}

static LOAD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn take_error(err: *const std::ffi::c_char) -> String {
    if err.is_null() {
        return "unknown error".to_owned();
    }
    // SAFETY: libmodsecurity sets `err` to a NUL-terminated `strdup`ed string that we own
    // and release with `free` below.
    let msg = unsafe { CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: `err` came from libmodsecurity's `strdup` and is released exactly once, here.
    unsafe { ffi::free(err.cast_mut().cast()) };
    msg
}

/// The directives Merlon sets before loading the CRS.
fn setup_directives(cfg: &EngineConfig) -> String {
    let limit = cfg.body_limit;
    let pl = cfg.paranoia.clamp(1, 4);
    // The body processor rules mirror the stock `modsecurity.conf` (ids moved to our
    // range). Without them JSON and XML bodies are not parsed, so attacks inside them
    // are never seen by any CRS rule.
    format!(
        r#"SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit {limit}
SecRequestBodyNoFilesLimit {limit}
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
SecPcreMatchLimit 100000
SecPcreMatchLimitRecursion 100000
SecDefaultAction "phase:1,log,auditlog,pass"
SecDefaultAction "phase:2,log,auditlog,pass"
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:10010,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:10011,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" "id:10012,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAction "id:10001,phase:1,pass,nolog,setvar:tx.crs_setup_version=4310,setvar:tx.blocking_paranoia_level={pl},setvar:tx.detection_paranoia_level={pl},setvar:tx.inbound_anomaly_score_threshold=5,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|',setvar:tx.arg_name_length=1024,setvar:tx.arg_length=8000,setvar:tx.total_arg_length=64000,setvar:tx.max_num_args=255"
"#
    )
}

impl ModSecEngine {
    /// Loads the CRS from `cfg.rules_dir`.
    pub fn new(cfg: &EngineConfig) -> Result<Self, ModSecError> {
        // libmodsecurity's rule parser is not reentrant: loading two rule sets at once
        // crashes the process. Loading is rare (startup, reload), so serialise it.
        // A poisoned lock only means another load panicked; the guard is still usable.
        let _loading = LOAD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&cfg.rules_dir)
            .map_err(|_| ModSecError::NoRules(cfg.rules_dir.clone()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension().is_some_and(|e| e == "conf")
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("REQUEST-"))
            })
            .collect();
        if files.is_empty() {
            return Err(ModSecError::NoRules(cfg.rules_dir.clone()));
        }
        files.sort();

        // SAFETY: plain constructor calls; the results are checked for null.
        let ms = NonNull::new(unsafe { ffi::msc_init() }).ok_or(ModSecError::Init)?;
        // SAFETY: as above.
        let Some(rules) = NonNull::new(unsafe { ffi::msc_create_rules_set() }) else {
            // SAFETY: `ms` was just created and isn't used afterwards.
            unsafe { ffi::msc_cleanup(ms.as_ptr()) };
            return Err(ModSecError::Init);
        };
        // From here on, `engine`'s Drop releases both pointers on any early return.
        let engine = Self { ms, rules };

        // SAFETY: `ms` is valid; the connector string is NUL-terminated and copied.
        unsafe {
            ffi::msc_set_connector_info(ms.as_ptr(), c"merlon".as_ptr());
            ffi::msc_set_log_cb(ms.as_ptr(), log_callback);
        }

        engine.add_text(&setup_directives(cfg))?;
        for file in &files {
            engine.add_file(file)?;
        }
        Ok(engine)
    }

    fn add_text(&self, text: &str) -> Result<(), ModSecError> {
        let c = CString::new(text).map_err(|_| ModSecError::Rules("NUL in directives".into()))?;
        let mut err = std::ptr::null();
        // SAFETY: `rules` is valid and not shared yet; `c` is NUL-terminated; `err` is a
        // valid out-pointer.
        let rc = unsafe { ffi::msc_rules_add(self.rules.as_ptr(), c.as_ptr(), &raw mut err) };
        if rc < 0 {
            return Err(ModSecError::Rules(take_error(err)));
        }
        Ok(())
    }

    fn add_file(&self, path: &Path) -> Result<(), ModSecError> {
        let c = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| ModSecError::Rules("NUL in path".into()))?;
        let mut err = std::ptr::null();
        // SAFETY: as in `add_text`.
        let rc = unsafe { ffi::msc_rules_add_file(self.rules.as_ptr(), c.as_ptr(), &raw mut err) };
        if rc < 0 {
            return Err(ModSecError::Rules(format!(
                "{}: {}",
                path.display(),
                take_error(err)
            )));
        }
        Ok(())
    }

    /// Runs request phases 1 and 2 over a request and returns the matched rules.
    pub fn inspect(&self, req: &SigRequest<'_>) -> Result<SigResult, ModSecError> {
        let uri = CString::new(req.uri).map_err(|_| ModSecError::InvalidInput("NUL in uri"))?;
        let method =
            CString::new(req.method).map_err(|_| ModSecError::InvalidInput("NUL in method"))?;
        let version = CString::new(req.http_version)
            .map_err(|_| ModSecError::InvalidInput("NUL in http version"))?;
        let client = CString::new(req.client_ip)
            .map_err(|_| ModSecError::InvalidInput("NUL in client ip"))?;

        // Collects log lines. Lives on this stack frame for the whole transaction; the
        // callback only runs synchronously inside the `msc_*` calls below.
        let mut lines: Vec<String> = Vec::new();
        let sink: *mut Vec<String> = &raw mut lines;

        // SAFETY: both pointers are valid; `sink` outlives the transaction (guard drops
        // before `lines` is read, in this function).
        let raw = unsafe {
            ffi::msc_new_transaction(self.ms.as_ptr(), self.rules.as_ptr(), sink.cast::<c_void>())
        };
        let tx = TxGuard(NonNull::new(raw).ok_or(ModSecError::Process("new transaction"))?);
        let t = tx.0.as_ptr();

        let check = |rc: i32, step: &'static str| {
            if rc == 1 {
                Ok(())
            } else {
                Err(ModSecError::Process(step))
            }
        };
        // SAFETY: `t` is a live transaction owned by `tx`. Every C string and byte slice
        // passed in outlives its call, and lengths are passed explicitly for binary
        // data. libmodsecurity copies what it keeps.
        unsafe {
            check(
                ffi::msc_process_connection(t, client.as_ptr(), 0, c"127.0.0.1".as_ptr(), 0),
                "connection",
            )?;
            check(
                ffi::msc_process_uri(t, uri.as_ptr(), method.as_ptr(), version.as_ptr()),
                "uri",
            )?;
            for (k, v) in req.headers {
                check(
                    ffi::msc_add_n_request_header(t, k.as_ptr(), k.len(), v.as_ptr(), v.len()),
                    "header",
                )?;
            }
            check(ffi::msc_process_request_headers(t), "request headers")?;
            if !req.body.is_empty() {
                check(
                    ffi::msc_append_request_body(t, req.body.as_ptr(), req.body.len()),
                    "append body",
                )?;
            }
            check(ffi::msc_process_request_body(t), "request body")?;
            check(ffi::msc_process_logging(t), "logging")?;
        }
        drop(tx);

        let matches = lines
            .iter()
            .filter_map(|l| parse_log_line(l))
            .filter(|m| !is_bookkeeping(m.id))
            .collect();
        Ok(SigResult { matches })
    }
}

impl Drop for ModSecEngine {
    fn drop(&mut self) {
        // SAFETY: both pointers are valid and released exactly once; no transactions
        // outlive the engine because they borrow it for the duration of `inspect`.
        unsafe {
            ffi::msc_rules_cleanup(self.rules.as_ptr());
            ffi::msc_cleanup(self.ms.as_ptr());
        }
    }
}

/// Releases a transaction when dropped, including on early returns.
struct TxGuard(NonNull<ffi::Transaction>);

impl Drop for TxGuard {
    fn drop(&mut self) {
        // SAFETY: the transaction is valid and released exactly once.
        unsafe { ffi::msc_transaction_cleanup(self.0.as_ptr()) };
    }
}

/// Receives each log line. `data` is the `*mut Vec<String>` given to the transaction.
///
/// # Safety
///
/// Called only by libmodsecurity, synchronously from inside an `msc_*` call made by
/// [`ModSecEngine::inspect`], with `data` pointing at that call's live `Vec` and
/// `msg` at a NUL-terminated string (the default log property is a `const char *`).
unsafe extern "C" fn log_callback(data: *mut c_void, msg: *const c_void) {
    if data.is_null() || msg.is_null() {
        return;
    }
    // SAFETY: see the function's safety contract.
    let (lines, text) = unsafe {
        (
            &mut *data.cast::<Vec<String>>(),
            CStr::from_ptr(msg.cast()).to_string_lossy().into_owned(),
        )
    };
    lines.push(text);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
