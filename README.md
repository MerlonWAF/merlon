# Merlon

Merlon is a self-hosted web application firewall (WAF) that sits in front of your web app as a
reverse proxy. A fast Rust rules layer checks every request. A machine-learning classifier judges
only the ambiguous ones, and a versioned policy table turns the signals into an action. Every
decision can be explained, and request data never leaves your infrastructure.

> **Status: in development.** The proxy, the rules layer, the policy engine, the in-process ML
> judge, the training pipeline, the review UI, container images and Kubernetes manifests are
> built (milestones M0 to M7). Merlon has been tested on synthetic and public datasets, not yet on
> real production traffic (M8). Run it in `monitor` mode, where it decides and logs but never
> blocks, and don't rely on it as your only security control yet.

## Contents

- [Why Merlon](#why-merlon)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [What a decision looks like](#what-a-decision-looks-like)
- [Privacy](#privacy)
- [Performance and hardware](#performance-and-hardware)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [The model: training and review](#the-model-training-and-review)
- [Development](#development)
- [Repository layout](#repository-layout)
- [Contributing, security and licence](#contributing-security-and-licence)

## Why Merlon

- **Cheap where it can be, smart where it matters.** Most requests are clearly fine and only
  pass the rules layer. The classifier is asked only about the grey zone and sensitive routes,
  under a strict deadline.
- **Explainable.** Every decision records the rule that fired, the risk score, the model's
  calibrated scores and the model and policy versions behind it.
- **Safe by construction.** The model can never block on its own, and it can never override a
  rule hit to `allow`. These are checked in code, not just in the policy table.
- **Yours.** Self-hosted, no telemetry, no licence server and no calls to third-party APIs.
  Secrets are masked before the model or any log sees them.
- **Open.** The engine, the rules layer, the policy engine, the judge runtime, the training
  pipeline, the review UI and the baseline model are Apache-2.0.

## Quick start

Needs Docker with Compose v2.

```sh
git clone https://github.com/MerlonWAF/merlon.git
cd merlon
docker compose up --build
```

This starts Merlon in `monitor` mode in front of a small echo app, with Valkey (a BSD-licensed,
Redis-compatible server) for rate counters and events:

| Endpoint | What it is |
| --- | --- |
| `http://localhost:8080/` | The proxy. Every request goes through Merlon to the toy app |
| `http://localhost:9090/healthz` | Liveness |
| `http://localhost:9090/readyz` | Readiness |
| `http://localhost:9090/metrics` | Prometheus metrics |

```sh
curl -s http://localhost:8080/api/orders/42
# {"app": "toyapp", "method": "GET", "path": "/api/orders/42", ...}

curl -s "http://localhost:8080/search?q=1%27%20OR%20%271%27=%271"
# Forwarded too: monitor mode only logs. The decision event on stdout shows the CRS match.
docker compose logs merlon | tail -n 1
```

If port 8080 or 9090 is taken: `MERLON_PORT=18080 MERLON_ADMIN_PORT=19090 docker compose up --build`.

The quick start runs the rules layer only (`judge.enabled = false` in
[`config/merlon.toml`](config/merlon.toml)). To see the ML judge too, run the demo shop: it puts
Merlon in `enforce` mode in front of a fake online shop with background visitors, and needs a
model in `models/current` (see [`models/README.md`](models/README.md)):

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.demo.yml up -d --build --wait
# shop through Merlon:   http://localhost:8080
# what reached the shop: http://localhost:8081/stats
# visitor false positives: http://localhost:8082/stats
```

## Architecture

```
                    ┌──────────────────────────── merlon (one Rust process) ─────────────────────────────┐
                    │                                                                                    │
  client ─HTTP────► │  1 normalise ──► 2 Tier 1 ──► 3 route ──► 4 Tier 2 judge ──► 5 policy ──► 6 enforce │ ──► your app
  (TLS ended        │   decode,         CRS rules,   clear: skip   ModernBERT,        decision      forward, │
   upstream)        │   parse, mask     rates,       hard rule:    in-process ONNX,   table (JDM)   403, 429,│
                    │                   reputation   decide now    deadline           + invariants  challenge│
                    │                   → risk 0-100 grey: ask ─►                                          │
                    │                                                                     7 decision event ─┼──► stdout / file /
                    └──────────────┬─────────────────────────────────────────────────────────────────────┘     Valkey stream
                                   │ rate counters, escalation memory, allowlist                                    │
                                   ▼                                                                                ▼
                                Valkey ◄──────────── false-positive allowlist ◄──────────── review UI (Python) ◄── sampled
                                                                                            labels → training      decisions
```

### Request flow

1. **Normalise** (`merlon-normalize`). Decode URL, HTML-entity and Unicode encodings until
   stable (up to 3 passes), normalise the path, fold Unicode (NFKC), strip control characters and
   parse the body (JSON, form, multipart, XML) within limits. The result is a `RequestContext`.
   Sensitive values are masked here, before anything else sees them.
2. **Tier 1** (`merlon-tier1`). OWASP Core Rule Set v4 signatures through libmodsecurity, on a
   bounded worker pool with a timeout. Rate counters per IP, user, route and failed sign-in in
   Valkey, falling back to in-memory counters if Valkey is down. IP reputation from blocklist and
   prefix files. Together they give a risk score from 0 to 100.
3. **Route.** A hard rule (a critical CRS match, a blocklist hit, a hard rate limit) is decided
   immediately. A clear request (risk under 20) on a normal route skips the model. Everything
   else, the grey zone and sensitive routes, goes to Tier 2, subject to per-client and global
   quotas that shed the lowest-risk traffic first.
4. **Tier 2** (`merlon-judge`). A fine-tuned ModernBERT model with three heads answers three
   questions: is this an attack (`malicious`), what kind (`category`: SQL injection, XSS, command
   injection, path traversal, SSRF, credential stuffing, scraping, business logic, or none) and
   how bad (`severity` 1 to 5). It runs in-process through ONNX Runtime, applies calibration so
   the scores are real probabilities, and answers within a deadline (25 ms by default). New model
   versions are hot-swapped without a restart.
5. **Policy** (`merlon-policy`). A GoRules JDM decision table per profile turns the Tier 1
   signals and Tier 2 answers into `allow`, `log`, `challenge`, `rate_limit` or `block`, with a
   rule ID and a reason. Tables reload while running; a table that fails to load keeps the old
   one.
6. **Enforce** (`merlon-proxy`, built on Cloudflare's Pingora). Forward the request, or answer
   with a 403 carrying a reference ID, a 429 with `Retry-After`, or a challenge. In `monitor`
   mode, every request is forwarded and only the decision is recorded.
7. **Event** (`merlon-events`). One structured, masked JSON event per decision, sent through a
   bounded, non-blocking queue to stdout, a rotating file or a Valkey stream. If the queue is
   full, events are dropped and counted, never allowed to slow a request.

### The default policy

First matching row wins (`config/policies/default.json`):

| Rule | When | Action |
| --- | --- | --- |
| P1 | Tier 1 hard rule | block / rate limit |
| P2 | p(malicious) ≥ 0.97, severity ≥ 3 and a second, independent signal | block |
| P3 | p(malicious) ≥ 0.90 and credential stuffing or scraping | rate limit |
| P4 | p(malicious) ≥ 0.80 on a sensitive route | challenge |
| P5 | 0.60 ≤ p(malicious) < 0.80, or low confidence | log |
| P6 | Tier 2 timed out or failed | the route's failure mode |
| P99 | otherwise | allow |

Two invariants hold whatever the table says:

- **The model can't block alone.** A `block` from model scores needs at least one independent
  signal: a CRS match, a rate anomaly or a reputation hit.
- **A Tier 1 hard rule can't be downgraded to `allow`.** The only exception is a reviewer's
  allowlist entry after a false positive: one client, one route, at most 7 days, and only for CRS
  matches. Blocklist hits and hard rate limits are never lifted.

### Challenges

A `challenge` can be a redirect to your own challenge page, a 401 with a header your app
handles, or Merlon's built-in proof-of-work check: the browser solves a small puzzle and gets a
signed pass cookie, with no third-party CAPTCHA service. Riskier requests can get harder puzzles.
A pass covers only puzzles as hard as the one solved, and never lifts a Tier 1 hard rule.

### Modes and kill switches

`mode = "monitor"` decides and logs but never enforces; `mode = "enforce"` acts. The mode can be
set globally and per route, and Tier 2 can be switched on, off or into shadow (scored and logged,
not acted on). All of these change on a config reload, without a restart.

### Components

| Crate or package | Role |
| --- | --- |
| `crates/merlon-proxy` | The `merlon` binary: Pingora service, request lifecycle, actions, challenges, admin endpoints |
| `crates/merlon-normalize` | Decoding, parsing, `RequestContext`, masking and the model-input serialiser |
| `crates/merlon-tier1` | CRS adapter, rate counters, reputation, risk score |
| `crates/merlon-modsec-sys` | FFI bindings to libmodsecurity (the only crate with `unsafe`) |
| `crates/merlon-judge` | `Judge` trait and its backends: in-process ONNX, remote HTTP, stub; calibration |
| `crates/merlon-policy` | ZEN engine wrapper, profiles, hot reload, invariants |
| `crates/merlon-events` | Decision events, sinks, metrics |
| `crates/merlon-config` | Typed config, validation and reload |
| `python/merlon_train` | Datasets, fine-tuning, calibration, ONNX export, release gate |
| `python/merlon_review` | Review UI: label decisions, add false-positive allowlist entries |
| `python/merlon_judge_service` | Optional `POST /v1/judge` service: an LLM backend for label suggestions in the review UI, and a stub for tests |

### Judge backends

Tier 2 goes through one `Judge` trait, and the backend is chosen in config
(`judge.default_backend`, or per profile):

| Backend | Where | Use |
| --- | --- | --- |
| `onnx` | In-process (`OnnxJudge`) | Production: the fine-tuned model, hot swap, 11 ms budget on a suitable GPU |
| `remote` | HTTP client to the Python service | Shadow runs and experiments; 30 ms budget |
| `stub` | In-process fake | Tests and drills |

The Python judge service is optional and Merlon doesn't need it to protect traffic. Its main
planned use is suggesting labels in the review UI with a local LLM (a Qwen model on vLLM). The
image built from `deploy/judge.Dockerfile` contains only the stub backend for now.

## What a decision looks like

One event per request (values masked, abbreviated):

```json
{"ts":"2026-12-16T05:12:09Z","requestId":"01JF…","route":"/api/login","profile":"login",
 "t1":{"risk":42,"crsScore":5,"crsRules":[942100],"rate":{"ipPerMin":61}},
 "t2":{"pMalicious":0.83,"category":"credential_stuffing","model":"m17-1024-fp16","ms":7.1},
 "policy":{"version":"login-v12","rule":"P4","action":"challenge","enforced":true}}
```

The reference ID in a 403 page is the `requestId`, so a user's report leads straight to the
decision.

## Privacy

- **Masked before inspection.** Passwords, tokens, API keys, `Authorization` headers and cookies
  are dropped, keeping only their length and character class. Emails and phone numbers become
  typed placeholders. Card numbers (Luhn-checked), IBANs, bank account numbers and tax file
  numbers are replaced. Attack structure (SQL keywords, tags, traversal sequences) is kept.
- **Tested.** Property tests generate secrets and check none reaches events, logs or the model
  input.
- **Nothing leaves.** No telemetry, no update checks and no third-party APIs. The only network
  peers are your upstream, Valkey and, optionally, a judge service you run.
- **Short retention by default.** Decision log 90 days, review queue 30 days, labels 12 months,
  and no raw request capture.

## Performance and hardware

| Path | Budget (p99 added latency) | Measured |
| --- | --- | --- |
| Clean request (rules only) | ≤ 2 ms | 1.36 ms on a 32-core workstation (M1 benchmark); CI fails above 5 ms on a 2-vCPU runner |
| Escalated request, in-process model | ≤ 11 ms | 7.5 to 10.1 ms on an NVIDIA H100 for queries up to 3,000 characters |
| Escalated request, remote judge | ≤ 30 ms | |

- **GPU for the model.** On an H100 the escalated budget holds for short and long requests. A
  consumer RTX 5060 Ti meets it for short requests but not for 3,000-character ones (up to about
  22 ms).
- **CPU only works for the rules layer.** On CPU the model takes about 177 ms per request (p50),
  far over the deadline, so the CPU setup is for clean traffic and shadow runs. Requests that time
  out fall back to the route's failure mode (rule P6).
- **Scaling.** Merlon keeps no state of its own apart from Valkey. Run several instances behind
  your load balancer, sharing one Valkey.

## Configuration

[`config/merlon.toml`](config/merlon.toml) is an annotated example. The main parts:

```toml
mode = "monitor"                      # monitor | enforce

[upstreams.app]
url = "http://app:8080"               # your application

[redis]
url = "redis://redis:6379"            # Valkey or any Redis-protocol server

[tier1]
paranoia = 1                          # CRS paranoia level, 1 or 2
clear_below = 20                      # risk bands: clear < 20, grey 20-70, hot > 70
hot_above = 70

[judge]
enabled = false                       # Tier 2 on or off
shadow = true                         # score and log only
default_backend = "onnx"              # onnx | remote | stub
deadline_ms = 25
registry = "models/current"

[routes."/api/login"]
profile = "login"                     # questions, backend and policy table
sensitive = true                      # always ask Tier 2
failure_mode = "challenge"            # what to do if Tier 2 times out
```

Profiles live in `config/profiles/`, policy tables in `config/policies/`. Every change is
validated on load; an invalid config is rejected and the previous one keeps running. Check a
config without starting the proxy:

```sh
merlon --config config/merlon.toml check-config
```

## Deployment

```sh
docker build -f deploy/merlon.Dockerfile -t merlon .                    # CPU image
docker build -f deploy/merlon.Dockerfile --target gpu -t merlon-gpu .   # NVIDIA GPU image (CUDA 13)
docker run --device nvidia.com/gpu=all -v "$PWD/models:/models:ro" merlon-gpu run   # needs the NVIDIA container toolkit
```

- **Kubernetes.** Manifests are in [`deploy/k8s/`](deploy/k8s/): a base plus `gpu` and `cpu`
  overlays, with add-ons for the optional judge service (locked down by a NetworkPolicy), the
  review UI and model pulling. `make k8s-check` validates them. The `gpu` overlay has run on a
  real GPU node with the NVIDIA device plugin, and the `cpu` overlay in kind, including drills
  that kill Valkey and the judge mid-run.
- **Models are mounted, not baked in.** The model sits in `/models`, and `models/current` points
  at the active version. The model-pull add-on (or `fetch-model.py` with Docker) downloads a
  release, checks its Ed25519 signature and every file's SHA-256, and switches `current`
  atomically. A running proxy picks up the new version without a restart.
- **Review UI.** Its own image (`deploy/review.Dockerfile`) and Kubernetes add-on. Setup and
  daily use: [the review UI guide](docs/REVIEW-UI.md).
- **Releases** are signed tags built by CI, with SBOMs: [docs/RELEASING.md](docs/RELEASING.md).

TLS termination and volumetric DDoS protection are out of scope: put Merlon behind your load
balancer or CDN.

## The model: training and review

The classifier is ModernBERT-base fine-tuned with three heads on synthetic attacks, public
datasets and reviewed labels, calibrated with temperature scaling and exported to ONNX. Every
candidate must pass a release gate before it ships:

- recall at a 0.1% false-positive rate no worse than the current model,
- expected calibration error under 0.03,
- an adversarial suite (re-encoded attacks, benign padding, adversarial suffixes, payloads pushed
  past the truncation budget) that loses less than 5 points of recall and leaves no attack
  category fully evaded.

The current model, `m17-1024`, caught 99.6% of attacks and flagged 1 in 20,000 normal requests
on a held-out exam built from public data it never saw in training. Known weaknesses: normal
requests from Instagram's in-app browser on iPhone are often scored high, and long normal
requests score higher than short ones, though below the policy's action thresholds.

The training pipeline (`python/merlon_train`), run from `python/` after `uv sync`:

```sh
python -m merlon_train.corpus --out data/corpus --clean ...        # build train/val/test from public and synthetic data
python -m merlon_train.audit data/corpus --reference ...           # data audit; training refuses a corpus that fails it
python -m merlon_train.train --base PATH/TO/ModernBERT-base --corpus data/corpus --out ../models/<version>
python -m merlon_train.gate ../models/<version> --corpus data/corpus --current ../models/<old>   # exits non-zero on failure
```

See [`python/README.md`](python/README.md) and [`models/README.md`](models/README.md) for the
full options, fp16 export and deploying a version.

**Review UI** (`python/merlon_review`). Lists sampled decisions: disagreements between the tiers,
low-confidence answers, user appeals and a 1% random sample. A reviewer sees the masked request
and confirms or corrects the label in one click. A false positive can be looked up by its
reference ID and allowlisted for one client and route, for a limited time. Labels export in the
training format, so the model can be retrained on your own traffic. Sign-in is a single admin
password, and every access is audit-logged.

```sh
MERLON_REVIEW_PASSWORD=... MERLON_REDIS_URL=redis://localhost:6379 python -m merlon_review serve
python -m merlon_review ingest events.jsonl          # queue sampled decisions for review
```

Coming later: an optional local LLM that suggests a label for each queued decision, so reviewers
mostly confirm. It runs on your hardware, never sees live traffic and never affects a decision.

## Development

You need Rust (the toolchain is pinned in `rust-toolchain.toml`), libmodsecurity 3, CMake, Docker
and [uv](https://docs.astral.sh/uv/). [CONTRIBUTING.md](CONTRIBUTING.md) has the full setup and a
dev container that has everything.

```sh
./scripts/fetch-crs.sh   # download the pinned OWASP CRS into crs/
make check               # cargo fmt, clippy, tests, cargo-deny, ruff, pytest, licence checks
make up && make e2e      # end-to-end tests against the Compose stack
make e2e-judge           # drill: Tier 2 on, the judge killed mid-run
make bench               # clean-request latency, direct vs through Merlon
make down
```

The request path is panic-free (`unwrap`, `expect` and `panic!` are denied by clippy outside
tests), `unsafe` is confined to `merlon-modsec-sys`, and every dependency must allow
closed-source commercial use (`cargo-deny` and `pip-licenses` enforce it).

New to the code? Read the [overview for web developers](docs/overview-for-web-developers.md),
then the [design](docs/design.md), which has the component specs, the privacy rules and the
milestone plan.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/` | Rust data plane; `merlon-proxy` builds the `merlon` binary |
| `python/` | Training pipeline, review UI and the optional judge service |
| `config/` | Example configuration, route profiles and policy tables |
| `deploy/` | Dockerfiles, Compose stacks and Kubernetes manifests |
| `demo/` | The demo shop and its visitor-traffic generator |
| `tests/` | End-to-end tests, benchmarks and test corpora |
| `training/` | Builder for public WAF training datasets |
| `vendor/` | A patched copy of `pingora-proxy`, until the fix is released upstream |
| `models/` | Local model registry (model files are not committed) |
| `docs/` | The design, the review UI guide and the release process |

## Contributing, security and licence

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Commits are signed off under the
  Developer Certificate of Origin (`git commit -s`).
- **Security:** report vulnerabilities, including WAF bypasses, privately: see
  [SECURITY.md](SECURITY.md).
- **Licence:** Merlon Community is licensed under the [Apache License 2.0](LICENSE). Copyright
  2026 ALL KOALAS PTY LTD and the Merlon contributors. Third-party components and their licences
  are listed in [NOTICE](NOTICE).
