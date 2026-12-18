# Contributing to Merlon

Thanks for helping. This guide covers setup, the checks your change must pass, and the rules for pull requests.

## Development setup

You need:

- **Rust:** [rustup](https://rustup.rs). The toolchain version is pinned in `rust-toolchain.toml` and installs automatically.
- **CMake** and a C compiler, to build `libz-ng-sys` (a Pingora dependency).
- **libmodsecurity 3.0.10 or newer** with headers and `pkg-config` (Debian/Ubuntu: `libmodsecurity-dev`). Run `./scripts/fetch-crs.sh` once to download the pinned OWASP CRS into `crs/`.
- A **Valkey** (or any Redis-protocol server) for the tests that need one: `MERLON_TEST_REDIS=redis://127.0.0.1:6379`. Without it (and the CRS) those tests are skipped locally; CI sets `MERLON_REQUIRE_CRS` and `MERLON_REQUIRE_REDIS` so they must run.
- **ONNX Runtime** for the judge tests: set `ORT_DYLIB_PATH` to a `libonnxruntime.so` (1.31, CPU is enough). Without it those tests are skipped; CI sets `MERLON_REQUIRE_ORT`. To also check a real model against the Python outputs, set `MERLON_TEST_MODEL` to a model directory (and `MERLON_TEST_GPU` for a CUDA run).
- **[uv](https://docs.astral.sh/uv/)** for the Python packages (it fetches Python 3.12 if needed).
- **Docker** with Compose v2, for the end-to-end stack.
- **[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)** for licence and advisory checks: `cargo install cargo-deny --locked`.

If you'd rather not install the Rust toolchain, the dev image has everything:

```sh
docker build -f deploy/dev.Dockerfile -t merlon-dev deploy/
docker run --rm -v "$PWD":/w -w /w merlon-dev make rust-check deny
```

## Checks

Run these before opening a pull request. CI runs the same ones.

```sh
make check   # cargo fmt, clippy, test, cargo-deny, ruff, pytest, Python licence check
make up      # start the Compose stack
make e2e     # end-to-end tests against it
make down
```

## Code rules

- **No panics on the request path.** `unwrap`, `expect` and `panic!` are denied by clippy outside tests. Return errors instead.
- **`unsafe` lives only in `merlon-modsec-sys`.** Every other crate forbids it.
- **Never log request content:** bodies, passwords, tokens, cookies, `Authorization` headers or card numbers. Log identifiers and outcomes instead.
- **Every feature lands with tests.**
- **SPDX header on every source file:** `// SPDX-License-Identifier: Apache-2.0` (Rust) or `# SPDX-License-Identifier: Apache-2.0` (Python, TOML, YAML, Dockerfiles). Pro and Enterprise code is not in this repository.
- **Dependencies must allow closed-source commercial use:** Apache-2.0, MIT, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, or MPL-2.0 (unmodified). No GPL, AGPL or SSPL. `cargo deny check` and `make license-check` enforce this.
- **Test data is synthetic or from public datasets** whose terms allow it. Never commit real user traffic or customer data.
- **Explain non-obvious design choices** in the pull request description.

## Pull requests

- Keep each PR to one logical change, with a description of what changed and why.
- **Sign off every commit** under the [Developer Certificate of Origin](https://developercertificate.org/) (DCO 1.1) with `git commit -s`. This adds a `Signed-off-by: Your Name <you@example.com>` line certifying that you wrote the change or otherwise have the right to submit it under the project's licence. Use the same email as the commit author. CI rejects pull requests with unsigned commits. Forgot? `git commit --amend -s` fixes the last commit, and `git rebase --signoff main` fixes all of them.
- **Contributions are licensed under Apache-2.0**, the project's licence (section 5 of the licence). There is no separate contributor licence agreement.
- All CI checks must pass.

## Reporting security issues

Don't open a public issue or pull request. Report vulnerabilities, including WAF bypasses, privately as described in [SECURITY.md](SECURITY.md): a [private security advisory](https://github.com/MerlonWAF/merlon/security/advisories/new) or [security@merlonwaf.com](mailto:security@merlonwaf.com). A bypass of the shipped rules counts as a vulnerability.
