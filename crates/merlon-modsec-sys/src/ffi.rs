// SPDX-License-Identifier: Apache-2.0

//! Raw declarations for the parts of the libmodsecurity v3 C API we use.
//!
//! Hand-written rather than generated: the headers mix C and C++, and the surface is
//! small and stable. See docs/decisions/0006-modsecurity-ffi.md.

use std::ffi::{c_char, c_int, c_uchar, c_void};

#[repr(C)]
pub struct ModSecurity {
    _private: [u8; 0],
}
#[repr(C)]
pub struct RulesSet {
    _private: [u8; 0],
}
#[repr(C)]
pub struct Transaction {
    _private: [u8; 0],
}

/// `ModSecLogCb`: `(user data, const char *message)` with the default log property.
pub type LogCb = unsafe extern "C" fn(*mut c_void, *const c_void);

unsafe extern "C" {
    pub fn msc_init() -> *mut ModSecurity;
    pub fn msc_set_connector_info(msc: *mut ModSecurity, connector: *const c_char);
    pub fn msc_set_log_cb(msc: *mut ModSecurity, cb: LogCb);
    pub fn msc_cleanup(msc: *mut ModSecurity);

    pub fn msc_create_rules_set() -> *mut RulesSet;
    pub fn msc_rules_add_file(
        rules: *mut RulesSet,
        file: *const c_char,
        error: *mut *const c_char,
    ) -> c_int;
    pub fn msc_rules_add(
        rules: *mut RulesSet,
        plain_rules: *const c_char,
        error: *mut *const c_char,
    ) -> c_int;
    pub fn msc_rules_cleanup(rules: *mut RulesSet) -> c_int;

    /// C `free`. libmodsecurity returns rule-loading errors as `strdup`ed strings. Version
    /// 3.0.13 added `msc_rules_error_cleanup`, which is just `free`; calling `free` directly
    /// keeps the older 3.0.12 that Ubuntu 24.04 ships linkable.
    pub fn free(ptr: *mut c_void);

    pub fn msc_new_transaction(
        ms: *mut ModSecurity,
        rules: *mut RulesSet,
        log_cb_data: *mut c_void,
    ) -> *mut Transaction;
    pub fn msc_process_connection(
        t: *mut Transaction,
        client: *const c_char,
        c_port: c_int,
        server: *const c_char,
        s_port: c_int,
    ) -> c_int;
    pub fn msc_process_uri(
        t: *mut Transaction,
        uri: *const c_char,
        protocol: *const c_char,
        http_version: *const c_char,
    ) -> c_int;
    pub fn msc_add_n_request_header(
        t: *mut Transaction,
        key: *const c_uchar,
        len_key: usize,
        value: *const c_uchar,
        len_value: usize,
    ) -> c_int;
    pub fn msc_process_request_headers(t: *mut Transaction) -> c_int;
    pub fn msc_append_request_body(t: *mut Transaction, body: *const c_uchar, size: usize)
    -> c_int;
    pub fn msc_process_request_body(t: *mut Transaction) -> c_int;
    pub fn msc_process_logging(t: *mut Transaction) -> c_int;
    pub fn msc_transaction_cleanup(t: *mut Transaction);
}
