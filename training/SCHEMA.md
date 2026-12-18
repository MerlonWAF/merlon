# Common dataset format (v1.0)
One UTF-8 JSON object per line in `waf_requests.jsonl`.

| Field | Meaning |
|---|---|
| `id` | SHA-256 of reconstructed request bytes with header line endings normalised. |
| `text` | HTTP request representation for text classifiers; preserves body bytes when UTF-8 valid. |
| `request_bytes_b64` | Null for valid UTF-8; otherwise base64 of the reconstructed bytes, as `text` uses replacement characters. |
| `label` | 0 benign, 1 source-labelled malicious or WAF-flagged, null uncertain/conflicting. |
| `families` | Normalised attack family list where available; empty for unknown. |
| `status` | `supervised_candidate`, `weak_only`, `conflict`, or `unlabelled`. |
| `sources` | All contributing dataset identifiers. |
| `provenance` | Source label, label quality, source group (table or archive member), representation and occurrence count. |

For a Qwen or BERT binary classifier, use only `text` as input and `label` as the target; start with `status == supervised_candidate`. The remaining records are available for review or weak supervision. No WAF rule IDs, response headers, response bodies or response status are added to `text`. Weak WAF labels are not confirmed exploits. If benign and attack evidence disagree, label is null, even if one source is weak. Exact duplicates retain all evidence. Source-group metadata is not necessarily application or attack-template identity. Do not report random-split accuracy as production performance. Hold out applications and template families and collect independent recent benign traffic.

The inputs are reconstructed records, not packet captures. OpenAppSec does not supply HTTP version in its documented request schema, so the builder does not invent one. A structured body, if present, is serialized as compact JSON. ModSecurity audit section framing is removed; body trailing newline fidelity cannot be guaranteed. The builder only normalises header line endings, not URL encodings, case, or body content. Deduplication is exact under that representation, not semantic or near-duplicate detection. Sources may contain credentials or other personal information despite publisher collection procedures; audit/redact before model training or redistribution. The builder does not alter credentials or otherwise claim anonymisation.
