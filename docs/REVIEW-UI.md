# Review UI: operator guide

The review UI is where people look at the decisions Merlon made, confirm or correct them, and
resolve false-positive reports. Its labels become training data. This guide is for whoever
deploys and runs it.

## What it holds

| Data | Where | Kept |
| --- | --- | --- |
| Review queue (sampled decisions and their masked context) | SQLite, `items` | 30 days |
| Labels (reviewer verdict plus the masked context it refers to) | SQLite, `labels` | 12 months |
| Audit log (every request to the UI, including failed logins) | SQLite, `audit` | not purged |
| Allowlist entries and block references | Redis (`merlon:allowlist`, `merlon:ref:<id>`) | at most 7 days |

The UI never stores raw request content. The "masked context" is the text the normaliser built for
the model, with passwords, tokens, cards, emails and phone numbers already removed or replaced
(docs/design.md §7). It is only present when the proxy is told to attach it (below).

## Deploy on Kubernetes

The add-on is in [`deploy/k8s/addons/review/`](../deploy/k8s/addons/review/). It runs one pod with
two containers that share a database volume: the UI and an ingest container that feeds it.

1. Build and push the image (the release workflow publishes `merlon-review` with each signed tag):
   `docker build -f deploy/review.Dockerfile -t <registry>/merlon-review:<tag> .`
   Then set that image on both containers in `review.yaml` (or with a kustomize overlay).
2. Create the Secret in the `merlon` namespace. Choose your own values and never commit them:
   ```
   kubectl -n merlon create secret generic merlon-review \
     --from-literal=password="$(openssl rand -base64 24)" \
     --from-literal=secret="$(openssl rand -hex 32)" \
     --from-literal=hmac-key="$(openssl rand -hex 32)"
   ```
   `password` is the single admin password. `secret` signs session cookies. `hmac-key` is the
   rotating key that turns request ids into opaque ids in exported training data; rotate it on
   your key schedule and keep the old one if you need to link past exports.
3. Apply it: `kubectl apply -k deploy/k8s/addons/review`.
4. Put an ingress with **TLS** in front of the `merlon-review` Service (port 8100) and limit who
   can reach it (VPN or an allowlist of office addresses). The session cookie is HTTPS-only, so
   plain HTTP will not log in.

It must stay at **one replica**: the SQLite database sits on a `ReadWriteOnce` volume, and the
strategy is `Recreate`. Back it up by copying `/data/review.db` with `sqlite3 review.db ".backup out.db"`
(not a plain file copy while it is being written).

## Make the proxy send events

Both settings are in the proxy's `merlon.toml`:

```toml
[events]
sinks = ["stdout", "redis"]      # "redis" is what the ingest container reads
include_context = true           # attach the masked model state, needed to review and to train
```

- Without `redis` in `sinks`, nothing reaches the UI.
- Without `include_context = true`, items still appear and can be labelled, but they have no
  context to read, and labels without context are left out of the training export.
- The context is attached only to decisions where Tier 2 ran.
- The stream is `merlon:events`, trimmed to about 100,000 entries (`redis_stream_maxlen`). If the
  ingest container is down long enough for events to be trimmed, those events are lost to the UI.

## How events become queue items

The `ingest` container follows the stream and keeps its place in the database, so a restart
resumes where it stopped and nothing is read twice. It queues a decision when:

| Reason | Rule |
| --- | --- |
| `disagreement` | Tier 1 risk above 70 and the model says under 0.2, or risk under 20 and the model says 0.8 or more |
| `low_confidence` | the model's probability is between 0.4 and 0.6 |
| `random` | a stable 1% sample, so re-reading the same events picks the same ones |
| `appeal` | added when someone looks up that reference id (see below) |

Once a day the same container applies the retention defaults (queue 30 days, labels 12 months).
When it starts it purges at once if a day has passed since the last purge.

To load events from a file instead (for example a one-off export), run
`python -m merlon_review ingest events.jsonl`. Set `MERLON_JUDGE_URL` (or `--judge-url`) to add a
suggested label from your own judge service; the masked context goes only to that service, never
to a third party, and a reviewer always decides.

## Daily use

- **Queue:** open an item, read the masked context, mark it Benign or Attack (with a category and
  severity), add a note, and save. Skip puts it aside. Filters and downloads (CSV or JSONL) are on
  the page. Spreadsheet formulas in exported cells are neutralised.
- **Overview:** queue size and age, how often the model and the reviewers agree, and how many
  acting decisions (block, challenge, rate limit) were later labelled benign. Numbers are cached for
  30 seconds, so an event ingested a moment ago may take that long to show.
- **Audit:** every request to the UI with who and when.
- **Theme:** the **Theme** button in the top bar switches Auto, Light and Dark. The choice is kept
  in that browser.

### Resolving a false-positive report

A blocked user is given a reference id: the proxy puts it in the `x-merlon-reference` response header and in the response text.

1. Open **Reference lookup** and enter the id. You see the client address and the route. The
   decision is queued as an `appeal`.
2. If it was wrong, choose how long to allow it (1 minute to 7 days) and add it.
3. The proxy now forwards that one client on that one route, and the decision log shows rule `AL`.

Limits that cannot be changed from the UI: an entry only lifts a **CRS** match; a **blocklist hit or
a hard rate limit is never overridden**; and an entry is for one client address and one route. The
**Allowlist** page lists and removes entries. The reference record lives 7 days, so an older id
cannot be looked up. This needs `MERLON_REDIS_URL` on the UI, and the proxy and the UI must use the
same Redis.

## Training labels

`python -m merlon_review export labels.jsonl` (or the export button) writes labelled items in the
training-corpus format with HMAC'd ids. It needs `MERLON_REVIEW_HMAC_KEY`. Feed the file to
`merlon_train` as reviewed labels.

## Settings

| Setting | Where | Meaning |
| --- | --- | --- |
| `MERLON_REVIEW_PASSWORD` | env | the admin password (required to log in) |
| `MERLON_REVIEW_SECRET` | env | signs session cookies; set it, or sessions end at every restart |
| `MERLON_REVIEW_HMAC_KEY` | env | id key for training exports |
| `MERLON_REVIEW_DB` / `--db` | env / flag | SQLite path (default `review.db`; `/data/review.db` in the image) |
| `MERLON_REDIS_URL` | env | the proxy's Redis: allowlist, reference lookup, event stream |
| `MERLON_JUDGE_URL` / `--judge-url` | env / flag | optional judge service for suggested labels |
| `serve --bind HOST:PORT` | flag | listen address (default `127.0.0.1:8100`; the image uses `0.0.0.0:8100`) |
| `serve --insecure-cookies` | flag | allows plain HTTP. **Development only.** |
| `ingest --redis-stream [KEY] --follow --interval N` | flags | stream ingest, polling every N seconds (default 5) |

## Security notes

- One shared admin password, a signed `SameSite=strict` cookie valid for 8 hours, and a CSRF token
  on every change.
- Login lockout: five failed logins within five minutes from one address block that address for the
  rest of the five minutes. The counter is in memory, so a restart clears it.
- **Client address behind an ingress.** The lockout and the audit log use the address the UI sees.
  Behind a reverse proxy or ingress that is normally the proxy's own address, not the person's, so
  one person's five wrong passwords can lock out everyone, and the audit log will show the same
  address for every user. Keep access narrow (VPN or an address allowlist at the ingress) until the
  UI is made to read the forwarded client address.
- Every request is audit-logged, including failed logins. The audit log is not purged.
- Scripts and other resources load only from the UI itself, and the UI makes no requests to the
  internet, so it works on an isolated network. It talks to your Redis, and the ingest container
  can call your own judge service if you set one.
- Treat the pod's volume as sensitive: it holds masked request text and reviewer notes.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Queue stays empty | `redis` missing from the proxy's `events.sinks`; the ingest container cannot reach Redis (`kubectl logs <pod> -c ingest`); or no decision matched a reason yet (the random sample is only 1%) |
| Items have no context | `include_context` is off, or Tier 2 did not run for that request |
| Cannot log in over HTTP | cookies are HTTPS-only; use TLS (or `--insecure-cookies` on a laptop) |
| "Too many failed attempts" | the lockout (see Security notes); wait five minutes or restart the pod |
| Lookup says the reference is unknown | no Redis, the proxy and UI use different Redis instances, the request was not rejected, or the record is older than 7 days |
| Overview looks a little behind | the 30-second cache |
