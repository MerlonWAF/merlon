<!-- SPDX-License-Identifier: Apache-2.0 -->
# Merlon design

Merlon is a self-hosted web application firewall (WAF). A fast Rust rules layer checks every request. A machine-learning classifier judges only the ambiguous ones, and a versioned policy table turns the signals into an action. Every decision is explainable and request data never leaves the operator's infrastructure.

This is the design and build plan: the fixed decisions, the component specs, the privacy rules and the milestones. Code, comments and ADRs refer to it by section number (for example "design section 7").

---

## 1. Working rules

- Build in the milestone order in section 9. Finish each milestone's acceptance criteria before starting the next.
- The fixed decisions in section 2 change only with the maintainers' agreement. Record other non-obvious choices as short ADRs in `docs/decisions/NNNN-title.md`.
- Prefer boring, well-maintained crates and packages. Pin versions.
- Keep the request path allocation-light and panic-free: no `unwrap()`/`expect()` outside tests and startup.
- Every feature lands with tests. Run `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, `ruff` and `pytest` before calling a task done (`make check`, see CONTRIBUTING.md).
- Never log raw request bodies, passwords, tokens or card numbers (section 7).
- **Open core.** Merlon Community (engine, CRS layer, policy engine, judge runtime, training pipeline, review UI, docs and the baseline model) is Apache-2.0. Merlon Pro and Enterprise are proprietary and are not part of this repository; Community must build and run without them. Never commit secrets, real user traffic or customer data: test corpora are synthetic or from public datasets only. Every dependency and model must allow closed-source commercial use (section 12).

## 2. Fixed decisions

| Decision | Choice |
| --- | --- |
| Product name | Merlon (binary `merlon`, crates prefixed `merlon-`) |
| Licence | Community (everything in this repo, including the baseline model): Apache-2.0. Pro and Enterprise components: proprietary, all rights reserved (SPDX `LicenseRef-Proprietary`), kept out of the public repo. Pro and Enterprise models are proprietary. Upstream base models keep their own (permissive) licences |
| Tier 2 base models | Inline model: ModernBERT-base with three heads, fine-tuned (M3 benchmark, ADR 0012). Review-UI suggestions: a Qwen LLM, to be fine-tuned (ADR 0029). Laya and GLiClass were evaluated and removed (ADR 0029) |
| Data plane (everything on the request path) | Rust, async on tokio |
| Proxy framework | Pingora |
| Policy engine | GoRules ZEN engine (`zen-engine` crate), JDM decision tables |
| Inline model runtime | ONNX Runtime via the `ort` crate + Hugging Face `tokenizers` |
| Signatures | OWASP CRS v4 via libmodsecurity (FFI), isolated (section 5.3) |
| State | Valkey (Redis protocol; replaces Redis 8, confirmed 2026-12-12, ADR 0016) |
| Training, calibration, LLM backend, review UI | Python 3.12 |
| Python serving | FastAPI (HTTP) or grpcio; JSON over HTTP/2 is fine for v1 |
| Review UI | FastAPI + Jinja + HTMX (no SPA) |
| Deployment | Docker images; docker-compose for dev; Kubernetes manifests later |

## 3. Repository layout

```
merlon/
  README.md                  # what it is, quick start (docker compose up), architecture link
  LICENSE                    # Apache-2.0 (Community)
  NOTICE                     # attributions: OWASP CRS, libmodsecurity, models
  CONTRIBUTING.md            # dev setup, test commands, PR rules, sign-off
  deny.toml                  # cargo-deny: licence allowlist, advisories, bans
  .github/workflows/         # CI: fmt, clippy, test, cargo-deny, ruff, pytest, e2e
  Cargo.toml                 # workspace
  crates/
    merlon-proxy/            # Pingora service, request lifecycle, actions
    merlon-normalize/        # canonicalisation, parsing, RequestContext, serialiser, masking
    merlon-tier1/            # CRS adapter, rate counters, reputation, t1Risk
    merlon-modsec-sys/       # FFI bindings to libmodsecurity (unsafe lives only here)
    merlon-judge/            # Judge trait, ONNX backend, remote (Python) backend, calibration
    merlon-policy/           # ZEN wrapper, profiles, hot reload
    merlon-events/           # decision events, sinks (stdout JSON, file, Redis stream)
    merlon-config/           # typed config, validation, hot reload
  python/
    merlon_judge_service/    # FastAPI service: LLM backend (review-UI suggestions), /v1/judge
    merlon_train/            # datasets, fine-tuning, calibration, ONNX export
    merlon_review/           # labelling UI
  config/
    merlon.toml              # main config (example)
    profiles/*.toml          # per-route profiles: questions, backend, thresholds
    policies/*.json          # JDM decision tables
  models/                    # local model registry (gitignored except README)
  deploy/                    # Dockerfiles, docker-compose.yml
  tests/
    e2e/                     # spins up compose, replays traffic
    corpora/                 # attack + benign request fixtures
  docs/decisions/
```

## 4. Request flow

1. Pingora receives the request (TLS already terminated upstream).
2. `merlon-normalize` builds a `RequestContext`.
3. `merlon-tier1` adds CRS results, rate counters and reputation, then computes `t1Risk` (0–100).
4. Routing:
   - Hard rule hit → decide now (block / rate_limit).
   - `t1Risk` < 20 and route not sensitive → skip Tier 2.
   - Otherwise → `merlon-judge` with the route's profile, under a deadline.
5. `merlon-policy` evaluates the profile's JDM table → `{action, ruleId, reason}`.
6. `merlon-proxy` enforces the action and forwards or responds.
7. `merlon-events` emits one decision event (async, never blocks the response).

Budgets (p99): clean request ≤ 2 ms added (CRS inline; see ADR 0007); escalated ≤ 11 ms with in-process ONNX, ≤ 30 ms with the remote Python backend.

## 5. Component specs

### 5.1 merlon-normalize

Steps, in order:

1. Iterative URL / HTML-entity / Unicode decoding until stable or 3 passes; record `decode_passes`.
2. Path normalisation: resolve `.`/`..`, collapse `//`, strip trailing `/`, optional lowercase per route config.
3. NFKC folding; strip NUL and control characters, recording a flag.
4. Body parsing by content type (JSON, urlencoded, multipart, XML) with limits: depth 32, keys 1,000, body 1 MiB inspected (configurable).
5. Header names lowercased; an allowlist chooses which headers reach the model.
6. Per-field byte budgets for the model state: 2 KB default, 8 KB on sensitive routes, `oversize` flag. Oversized values keep head and tail plus short windows around attack indicators found in the dropped middle (ADR 0017); with no indicator it is plain head+tail. The text values of one request also share a 704-byte budget so the whole state fits the model's 512 tokens.

`RequestContext` fields:

```rust
pub struct RequestContext {
    pub request_id: String,
    pub method: Method,
    pub route_template: Option<String>,   // e.g. /api/orders/{id}
    pub path_norm: String,
    pub query_norm: Value,                 // serde_json::Value, truncated
    pub body_norm: Value,
    pub headers: BTreeMap<String, String>, // allowlisted
    pub ip: IpAddr, pub asn: Option<u32>, pub asn_type: AsnType, pub country: Option<String>,
    pub session: SessionInfo,              // authenticated, user_id_hash, role, age_sec
    pub rate: RateInfo,                    // ip_per_min, user_per_min, route_per_min, failed_auth_15m
    pub crs: CrsResult,                    // anomaly_score, matched_rule_ids
    pub reputation: Reputation,            // ip_list_hit, tor_exit, prior_blocks_24h
    pub flags: Flags,                      // decode_passes, null_bytes, oversize
}
```

**Serialiser**: a deterministic text rendering for the model, with fixed field order, masked values (section 7) and the route template included. The Rust serialiser is the source of truth. Python must produce byte-identical output from a `RequestContext` JSON dump: add a shared golden-file test in `tests/corpora/serialiser/`.

### 5.2 merlon-tier1

- **Rate counters:** Redis GCRA or sliding windows, keyed per IP, user, route and failed-auth, all in one pipeline per request. If Redis is down, fall back to per-node in-memory counters and set a `degraded` flag.
- **Reputation:** IP/CIDR prefix-trie sets loaded from files, reloaded every 15 minutes (Tor exits, cloud ASNs, own blocklist).
- **`t1Risk`:** a weighted, versioned formula in config (CRS anomaly score, rate overages, reputation, flags).
- **Bands:** clear < 20, grey 20–70, hot > 70.
- **Hard rules:** CRS critical match, blocklist hit, hard rate limit.

### 5.3 Signatures (merlon-modsec-sys + adapter in tier1)

- First look for a maintained Rust binding to libmodsecurity. If none is suitable, generate one with `bindgen`. All `unsafe` stays in `merlon-modsec-sys`.
- Run ModSecurity on a bounded worker pool (`spawn_blocking` or a dedicated thread pool) with a per-request timeout. A timeout counts as a Tier 1 error, never a crash.
- Ship CRS v4 at paranoia level 1, configurable up to 2.
- Fuzz the adapter (`cargo fuzz`) with malformed bodies and headers.
- Put it behind a `SignatureEngine` trait, so a Rust-native engine can replace it later.

### 5.4 merlon-judge (Jev-style contract)

The trait is the contract. Backends are swappable per profile.

```rust
#[async_trait]
pub trait Judge: Send + Sync {
    async fn judge(&self, req: JudgeRequest, deadline: Duration) -> Result<JudgeResponse, JudgeError>;
}
pub struct JudgeRequest { pub state: String, pub questions: Vec<Question>, pub profile: String }
pub enum QuestionKind { Boolean, Choice { options: Vec<String> }, Scale { options: Vec<String> } }
pub struct Answer { pub dist: BTreeMap<String, f32>, pub confidence: f32, pub expected: Option<f32> }
pub struct JudgeResponse { pub answers: BTreeMap<String, Answer>, pub model: String, pub calibration: String, pub latency_ms: f32 }
```

Backends:

1. **`OnnxJudge`** (in-process, production)
   - A multi-head encoder exported from Python: `malicious` (binary), `category` (softmax), `severity` (ordinal).
   - Loads `model.onnx`, `tokenizer.json` and `calibration.json` from a registry directory.
   - Hot-swaps on a new version with an atomic pointer swap, without restarting.
2. **`RemoteJudge`:** HTTP/2 client to the Python service's `POST /v1/judge`, with mTLS when configured.
   - Where a backend's own format differs from ours, translate in the Python service, not in Rust.
3. **`StubJudge`:** a deterministic fake for tests.

Calibration (temperature scaling, optional isotonic) is applied in Rust from `calibration.json`, so every backend returns calibrated probabilities.

Wire format, shared by the Python service and the event log:

```json
{"state":"...","profile":"login","deadlineMs":25,
 "questions":[{"id":"malicious","type":"boolean","text":"Is this request an attack or abuse attempt?"},
              {"id":"category","type":"choice","options":["none","sqli","xss","rce","path_traversal","ssrf","credential_stuffing","scraping","business_logic"]},
              {"id":"severity","type":"scale","options":["1","2","3","4","5"]}]}
```

### 5.5 merlon-policy

- A thin wrapper over `zen-engine`. One JDM table per profile, loaded from `config/policies/`.
- Input: the flattened Tier 1 signals plus Tier 2 answers. Output: `{action, ruleId, reason}`.
- Actions: `allow`, `log`, `challenge`, `rate_limit`, `block`. (`tarpit` was dropped, ADR 0018.)
- Hot reload with validation. A table that fails to load keeps the previous version and raises an alert.
- **Invariants (enforce in code, not only in tables):**
  - A Tier 1 hard rule can never be downgraded to `allow` by the policy. The one exception is a reviewer allowlist entry (5.10) for a CRS match: one client, one route, at most 7 days, logged as rule `AL` (ADR 0013). Blocklist hits and hard rate limits are never overridden.
  - The model can never `block` alone: `block` from model scores needs at least one independent signal (a CRS match, rate anomaly or reputation hit) until a config flag says otherwise.
- **Starting table** (`policies/default.json`), first hit wins:

| # | Condition | Action |
| --- | --- | --- |
| P1 | Tier 1 hard rule | block / rate_limit |
| P2 | p(malicious) ≥ 0.97 and severity ≥ 3 and second signal | block |
| P3 | p(malicious) ≥ 0.90 and category ∈ {credential_stuffing, scraping} | rate_limit |
| P4 | p(malicious) ≥ 0.80 and sensitive route | challenge |
| P5 | 0.60 ≤ p(malicious) < 0.80, or confidence < 0.5 | log |
| P6 | Tier 2 timeout or error | the Tier 1 decision, using the route's failure mode |
| P99 | default | allow |

### 5.6 merlon-proxy

- Pingora service; upstreams from config.
- **Actions:**
  - `block` → 403 with a reference ID (the request ID) and no detail.
  - `rate_limit` → 429 with `Retry-After`.
  - `challenge` → configurable: a redirect to a challenge URL, a 401 with a header the app handles, or Merlon's own proof-of-work check with a signed pass cookie (ADR 0028). The puzzle can get harder with the request's risk; a pass only covers puzzles as hard as the one solved and never lifts a Tier 1 hard rule. Don't build an image or puzzle CAPTCHA.
- **Modes:** `monitor` (decide and log, never enforce) and `enforce`, global and per route. These are the kill switches, flippable at runtime through the config reload.
- **Escalation memory:** `challenge` and `block` increment `prior_blocks_24h` in Redis, with a 24-hour decay.
- **Escalation quota:** per-key and global limits on Tier 2 calls. When over quota, shed the lowest-risk grey traffic first.
- **Health and metrics:** `/healthz`, `/readyz`, and Prometheus `/metrics` on an admin port.

### 5.7 merlon-events

One JSON event per decision:

```json
{"ts":"...","requestId":"...","route":"/api/login","profile":"login",
 "t1":{"risk":42,"crsScore":5,"crsRules":[942100],"rate":{"ipPerMin":61}},
 "t2":{"pMalicious":0.83,"category":"credential_stuffing","model":"v4","cal":"ts-2026-12-01","ms":7.1},
 "policy":{"version":"login-v12","rule":"P4","action":"challenge","enforced":true}}
```

- Sinks: stdout, rotating file and Redis stream. Writes go through a non-blocking bounded channel; when full, drop events and increment a counter, never block.
- Prometheus metrics: action counts per route, Tier 2 latency histogram, timeouts, escalation rate, and score histograms (for drift checks).

### 5.8 Python: merlon_judge_service

- `POST /v1/judge` uses the same wire format.
- **Backends:**
  - **LLM:** a small Qwen model on vLLM. Use JSON-schema-constrained decoding and read the option-token logprobs, renormalised over the valid options. Its main use is suggesting labels in the review UI (5.10); fine-tune it on reviewed labels once there are enough (ADR 0029).
  - Keep choice questions to 20 options or fewer; accuracy degrades beyond that.
  - Laya and GLiClass were evaluated in M3 and removed (ADR 0029).
- **LLM hardening:**
  - Wrap the state in delimiters and instruct the model that it is data.
  - Accept only schema-valid outputs.
  - The LLM may only escalate (log or second opinion). It never produces an `allow` that overrides Tier 1.
- The service has no outbound network access at runtime (models are pulled at build time) and does not log request content.

### 5.9 Python: merlon_train

- **Datasets:**
  - CSIC 2010 HTTP.
  - Synthetic attacks injected into the operator's route templates.
  - Reviewed labels exported from the review UI.
- **Model:** ModernBERT-base with the three heads, the M3 benchmark's pick (ADR 0012).
- **Review-UI suggestions (later):** fine-tune the Qwen LLM backend on reviewed labels (ADR 0029).
- **Calibration:** fit temperature scaling per head on a held-out set. Report expected calibration error (ECE).
- **Export:** `model.onnx`, `tokenizer.json`, `calibration.json` and `card.json` (metrics, data hash, versions) into `models/<version>/`.
- **Release gates (script, non-zero exit on failure):**
  - Recall at 0.1% false positives is no worse than the current model.
  - ECE < 0.03 on `malicious`.
  - The adversarial suite (section 8) passes.

### 5.10 Python: merlon_review

- Lists sampled decisions: tier disagreements, low confidence, appeals and a 1% random sample.
- Shows the masked context and an optional LLM pre-label. A reviewer confirms or corrects with one click, and labels go to a SQLite or Postgres table.
- A false-positive lookup by reference ID adds a time-limited allowlist entry (written to a Redis set the proxy reads).
- Auth: a single admin password or OIDC is enough for v1. Every access is audit-logged.

## 6. Configuration

`config/merlon.toml` (sketch):

```toml
mode = "monitor"            # monitor | enforce
[upstreams.app]  url = "http://app:8080"
[redis]          url = "redis://redis:6379"
[tier1]          paranoia = 1; clear_below = 20; hot_above = 70
[judge]          default_backend = "onnx"; deadline_ms = 25; registry = "models/current"
[judge.remote]   url = "http://judge:8000"
[routes."/api/login"]  profile = "login"; sensitive = true; failure_mode = "challenge"
[routes."/admin/*"]    profile = "admin"; sensitive = true; failure_mode = "challenge"
```

Profiles in `config/profiles/<name>.toml` define questions, backend, policy file and sampling rates. All config is validated at load; invalid config is rejected and the previous version kept.

## 7. Privacy rules (non-negotiable)

- The serialiser masks before anything leaves the normaliser:
  - **Dropped, keeping length and character class only:** passwords, tokens, API keys, `Authorization`, cookies.
  - **Replaced with typed placeholders:** emails, phone numbers.
  - **Dropped after Luhn and regex detection:** card numbers, bank account numbers, TFNs.
  - **HMAC'd with a rotating key:** user IDs and IPs, in training data.
- Payload structure (SQL keywords, tags, traversal sequences) is preserved.
- Retention defaults: decision log 90 days; review queue 30 days; training set 12 months rolling; raw capture off unless enabled per incident (7 days).
- Unit tests prove that no secret reaches events, logs or the model state (property tests with generated secrets).

## 8. Testing

- **Unit:** each crate and package.
- **Golden:** serialiser output, matching byte for byte between Rust and Python.
- **Corpora** (`tests/corpora/`): benign traffic samples, OWASP attack payloads, obfuscated variants, prompt-injection strings.
- **End-to-end:** docker-compose with a toy upstream app. Replay the corpora and assert actions per policy. Kill Redis and kill the judge mid-run and assert the failure modes.
- **Performance:** a k6 or `oha` benchmark in CI. Fail if clean-request p99 overhead exceeds 2 ms on the reference runner (record the baseline first).
- **Fuzzing:** `cargo fuzz` targets for the normaliser and the ModSecurity adapter.
- **Adversarial suite (release gate):**
  - Re-encoded attacks.
  - Benign-padding and adversarial-suffix variants.
  - Payloads pushed past the truncation budget.
  - Prompt injection against the LLM backend.
  - Pass: recall drops less than 5 points from the clean test set, and no category is evaded entirely.

## 9. Milestones

### M0: Skeleton and pass-through (start here)
- Workspace and crates scaffolded; Pingora proxy forwards to an upstream; config loading; `/healthz` and `/metrics`; docker-compose with Redis and a toy app.
- Project scaffolding: README, LICENSE, NOTICE, CONTRIBUTING, `deny.toml`, SPDX headers.
- **Done when:** `docker compose up` proxies requests, and CI runs fmt, clippy, tests and the licence checks.

### M1: Normaliser and Tier 1 in monitor mode
- Normaliser, `RequestContext`, serialiser with masking; ModSecurity + CRS adapter; Redis counters; reputation; `t1Risk`; decision events.
- **Done when:** the attack corpus is flagged by CRS, events are emitted for every request, clean-request overhead is ≤ 2 ms p99 (ADR 0007), and the privacy property tests pass.

### M2: Policy engine and enforcement of hard rules
- ZEN integration, profiles, hot reload, actions, kill switches, escalation memory.
- **Done when:** the end-to-end tests assert the correct action per corpus case, and a config reload changes behaviour without a restart.

### M3: Judge contract and Python service (shadow)
- `Judge` trait, `RemoteJudge`, `StubJudge`; Python service with zero-shot and LLM backends; escalation routing, deadlines, quotas; Tier 2 results logged, not enforced.
- **Base-model benchmark:** run Laya (`laya-typed-decisions`, `laya`), GLiClass and the LLM backend on the same held-out corpus, with the same three questions.
  - Report recall at 0.1% false-positive rate, ECE before and after calibration, p50/p99 latency on CPU and on GPU if available, and memory use.
  - Write `docs/benchmarks/tier2-base-models.md` and pick the M4 fine-tuning base in an ADR.
- **Done when:** grey traffic gets Tier 2 scores in events within the deadline, killing the judge falls back cleanly, and the benchmark report and ADR exist.

### M4: Review UI and training pipeline
- Review UI, label store, FP allowlist; `merlon_train` fine-tune, calibration, ONNX export, release-gate script.
- **Done when:** a model trained from CSIC plus synthetic data exports with a passing gate report.

### M5: In-process ONNX and enforcement of model decisions
- `OnnxJudge` with hot swap and calibration in Rust; P3–P5 enforced on canary routes.
- Export the fine-tuned model (Laya or ModernBERT) to ONNX. Laya's community ONNX runtime shows this is feasible; verify the exported graph runs under `ort` and matches the Python outputs to 1e-4.
- **Done when:** escalated p99 is ≤ 11 ms, the invariants in 5.5 are covered by tests, and the adversarial suite passes.

### M6: Hardening and latency
- Close the M5 gap: escalated p99 was 7.8–9.6 ms for short requests but 11.5 ms for a 663-character query (`docs/benchmarks/m5-onnx-judge.md`).
- Add the adversarial variants (re-encoded, benign padding, suffix, past-truncation) to the training data and retrain. The M5 retrain with the same recipe failed the adversarial gate, so robustness must stop depending on the run.
- Revisit the token cap (384 was rejected in M5 only because the gate failed) and try a graph with fused attention or TensorRT.
- Re-run what has not run since M4: the compose end-to-end job, the clean-request overhead benchmark, and the kill-Redis and kill-judge drills.
- Small items: `tarpit` dropped (ADR 0018); CSIC 2010 is research-only by default (ADR 0016): find the item's own licence or CSIC's written authorisation, or replace it with our own data before any model ships; Valkey replaces Redis 8 (ADR 0016, confirmed); ADR 0013 narrowed so the allowlist only lifts CRS matches.
- **Done when:** escalated p99 is ≤ 11 ms for long requests on the reference GPU, a model retrained from scratch passes the release gate, and the end-to-end, benchmark and kill-drill runs are green.

### M6b: External training data and out-of-source evaluation
- Why: all data so far is synthetic or CSIC, and our generators wrote the hard cases, so the held-out numbers are optimistic. Public datasets made by others give an honest outside check and more variety (ADR 0021).
- Sources (`training/`, builder by the team): WAMM DS-Augmented-v2 (CC BY 4.0), OpenAppSec legitimate traffic (Apache-2.0), OpenAppSec attacks (held out as a benchmark; mixed upstream licences). The ModSecurity dataset (CC BY 4.0) labels are CRS verdicts, so it is excluded from supervised training.
- Steps, in order: (1) an adapter in `merlon_train` that turns the builder's raw requests into our request format and maps families to our 9 categories; (2) run the builder and spot-check for personal data; (3) **evaluate `m8-1024` without retraining** on held-out sources and record recall, false-positive rate and calibration per source; (4) only if that shows gaps, retrain on a mixed sample with one source held out, and gate it.
- **Done when:** the out-of-source report exists (`docs/benchmarks/`), the licence questions are answered in the ADR, and either the current model is shown to generalise or a retrained model passes the release gate and beats it out of source.

### M7: Production packaging
- GPU proxy image (NVIDIA container runtime, CUDA 13 and cuDNN libraries), Kubernetes manifests.
- CI running on a real GitHub runner, actions pinned to commit SHAs, signed tags, Docker images with SBOMs.
- Decision events carry the masked request context the review UI needs (still subject to section 7).
- **Done when:** CI is green on GitHub, and the image starts and serves on a GPU host from a clean checkout.

### M8: Real-traffic validation
- Needs the first real app, its routes and a false-positive budget (open question 2).
- Run in `monitor` mode with Tier 2 in shadow on those routes, measure the false-positive rate from reviewed labels, then enable canary enforcement route by route.
- **Done when:** the measured false-positive rate is within budget over an agreed period of real traffic, and the model and thresholds are recalibrated on reviewed data.

### Later (not now)
- Fine-tune the Qwen LLM backend on reviewed labels for review-UI suggestions, and build its judge image (ADR 0029). Needs reviewed real traffic (M8).
- A Rust-native rule engine to replace libmodsecurity; Kubernetes manifests and a Helm chart; rule mining from confirmed detections; multi-tenant config.

## 10. Non-goals

- Volumetric DDoS protection (left to the edge or CDN).
- TLS termination.
- Building an image or puzzle CAPTCHA, or device fingerprinting. (The proof-of-work challenge in ADR 0028 is in scope.)
- Multi-tenant SaaS control plane and billing (the product is offered as a hosted service, but that layer is not part of these milestones).
- Sending any request data to third-party APIs.

## 11. Open questions

1. GPU or CPU-only target hardware? This sets the latency targets for M5.
2. The first real app and routes to protect, and their false-positive budget.

## 12. Licensing rules

- **Licence:** Community code and docs are Apache-2.0. Add the SPDX header `// SPDX-License-Identifier: Apache-2.0` (or `#` for Python) to every Community source file. Pro and Enterprise files use `LicenseRef-Proprietary` and live outside the public repo. `make licence-headers` (CI) fails on any proprietary header or any source file without an Apache-2.0 header.
- **Open-core boundary:** Community must build and run without any Pro or Enterprise component. Nothing in Community may depend on a proprietary crate or package, and Community may not depend on a proprietary model.
- **Dependencies:** the allowlist is Apache-2.0, MIT, BSD-2/3, ISC, Zlib, Unicode-3.0 and MPL-2.0 (file-level only). No GPL, AGPL or SSPL. `cargo-deny` enforces this in CI, and `pip-licenses` checks the Python side.
- **Third-party assets:** OWASP CRS (Apache-2.0) and libmodsecurity (Apache-2.0) are attributed in NOTICE. Any model we redistribute or fine-tune needs a compatible licence verified from its upstream model card, with the licence recorded in `models/<version>/card.json`.
- **Data:** public datasets (e.g. CSIC 2010) are used only within their terms; check redistribution terms before committing any dataset files. Otherwise, provide a download script instead of committing the data.
- **Security disclosures:** Vulnerabilities are reported privately through GitHub private advisories on MerlonWAF/merlon or security@merlonwaf.com (SECURITY.md). The WAF's own bypasses count as vulnerabilities.
- **Releases:** semantic versioning; signed tags; Docker images published with SBOMs (`cargo cyclonedx`, `syft`).
