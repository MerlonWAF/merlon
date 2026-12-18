<!-- SPDX-License-Identifier: Apache-2.0 -->
# pingora-proxy 0.9.1, patched for Merlon

This is `pingora-proxy` 0.9.1 from crates.io (Cloudflare, Apache-2.0, see `LICENSE`), used in
place of the published crate through `[patch.crates-io]` in the workspace `Cargo.toml`. The only
change is in `MERLON.patch`; every other file is as published.

## Why

Merlon inspects each request before the upstream is contacted, so a rejected request never
reaches the application (docs/decisions/0032-inspect-before-forwarding.md). To do that it reads
the body in `request_filter`. Pingora 0.9.1 forwards a body read that way only through its retry
buffer, which holds at most 64 KiB and is empty when the filter read the body before the buffer
was enabled. Otherwise, once the downstream body is finished, nothing runs the body filters again:
the upstream waits for a body that never arrives.

## The change

Where the proxy starts sending the request body upstream (`proxy_h1.rs`, `proxy_h2.rs`,
`proxy_custom.rs`), if there is no retry buffer, the downstream body is already finished and it
wasn't empty, the body filters are called once with `None` and the end-of-body flag.
`request_body_filter` can then hand over what it holds. For a filter that holds nothing this sends
just the end of the body, as the loop would have done.

## Upgrading Pingora

1. Copy the new `pingora-proxy` release here (without `.cargo-ok`, `.cargo_vcs_info.json` and
   `Cargo.lock`) and re-apply the change: `patch -p1 -d vendor/pingora-proxy < MERLON.patch`,
   by hand if it doesn't apply cleanly.
2. Run `cargo test -p merlon-proxy --test forwarding`. Without the change even a 10-byte body
   never reaches the upstream, so the test fails loudly if it's missing.
3. Check whether the release has the `early_body_buffer` feature. Pingora's main branch has it
   (checked 2026-12-14, commit 34bda86); 0.9.1 doesn't. If it does, use it instead
   (`ProxyHttp::early_request_body_buffer_limit`, `Session::set_buffered_body`), delete this
   directory and the `[patch.crates-io]` entry. It answers 413 for bodies above its limit, where
   Merlon today streams the rest uninspected: decide that first (ADR 0032).
