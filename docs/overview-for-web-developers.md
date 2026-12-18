# Merlon for web developers

Merlon is a reverse proxy that sits in front of your app and decides, per request, whether to allow, log, challenge, rate limit or block it. Your app's code doesn't change.

```
client -> [TLS terminator / CDN / load balancer] -> Merlon -> your app
                                                      |
                                       Valkey (counters, allowlist)
```

Merlon doesn't terminate TLS, so something upstream (nginx, a cloud load balancer, a CDN) does that first. It also doesn't handle volumetric DDoS; leave that to the edge or CDN.

> **Status:** milestones M0 to M5 are built and M6 (hardening and latency) is in progress. It has only been tested on synthetic and public data, not real traffic (M8), and packaging for production (M7) isn't done. Run it in `monitor` mode only for now.

## What happens to each request

1. **Normalise.** The URL, headers and body are decoded and canonicalised, and secrets (passwords, tokens, card numbers) are masked before anything else sees them.
2. **Tier 1 (rules).** OWASP CRS signatures, rate counters and IP reputation produce a risk score from 0 to 100. This adds about 2 ms.
3. **Tier 2 (ML).** Only grey-zone requests, or requests on routes you mark sensitive, go to the classifier. It runs in-process under a deadline. Clean requests skip it.
4. **Policy.** A versioned decision table maps the signals to `allow`, `log`, `challenge`, `rate_limit` or `block`. Two rules are enforced in code, not in the table: the model alone can never block, and a Tier 1 hard rule can't be downgraded to `allow`.
5. **Enforce.** A block returns 403 with a reference ID and no detail. A rate limit returns 429 with `Retry-After`. A challenge redirects or returns 401, as configured.
6. **Log.** One masked JSON decision event is emitted per request, without blocking the response.

## How you use it

- Point `config/merlon.toml` at your upstream and list your routes, each with a profile. Mark login and admin routes `sensitive = true`.
- Start with `mode = "monitor"`: Merlon decides and logs everything and blocks nothing.
- Read the decision events and use the review UI to label false positives. Switch routes to `enforce` one at a time. The mode can be changed per route through a config reload, with no restart. This is also the kill switch.
- To fix a false positive, look up its reference ID (the one in the 403 response) in the review UI. That adds a time-limited allowlist entry for that client and route.

Configuration is validated at load. An invalid config is rejected and the previous one stays active.

## Deployment and hardware

- **Today:** Docker images and `docker compose up` (see the README quick start). Kubernetes manifests, the GPU image and signed releases belong to M7 and don't exist yet.
- **Components:** the Merlon container, Valkey (a Redis-protocol server, ADR 0016) and the model directory. Health and Prometheus metrics are on a separate admin port (`/healthz`, `/readyz`, `/metrics`).
- **CPU:** Tier 1 is light. A few cores handle it.
- **GPU:** the ML model is ModernBERT-base, run in-process through ONNX Runtime. The escalated-request target is p99 of 11 ms or less, and it was set for a GPU. We measure on an RTX 5060 Ti, where the long-request p99 is borderline (about 11 to 15 ms; see `docs/benchmarks/m6-hardening.md`). The production GPU hasn't been chosen, so the figure on it is unmeasured. CPU-only inference has not been tested against the latency budget.
- **Scaling:** Merlon holds no state apart from Valkey. Run several instances behind your load balancer, sharing one Valkey. If Valkey is unavailable, each instance falls back to per-node counters and flags its decisions as degraded.
- **Judge service (optional):** a Python service can host an LLM that suggests labels in the review UI. The fine-tuned production model doesn't use it. See "Judge backends" in the README.

## Where to read more

- [README](../README.md): quick start, training and review commands
- [design.md](design.md): full design and milestone plan
