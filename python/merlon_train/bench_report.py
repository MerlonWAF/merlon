# SPDX-License-Identifier: Apache-2.0
"""Renders benchmark result files (from ``merlon_train.bench``) as Markdown tables.

python -m merlon_train.bench_report results/*.json > tables.md
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _f(v, digits: int = 3) -> str:
    return "n/a" if v is None else f"{v:.{digits}f}"


def render(results: list[dict]) -> str:
    out = []
    out.append("### Detection (`malicious`), all test rows\n")
    out.append(
        "| model | recall @ 0.1% FPR | FP / benign | AUROC | ECE raw | ECE calibrated | Brier raw | Brier cal. |"
    )
    out.append("|---|---|---|---|---|---|---|---|")
    for r in results:
        m = r["malicious"]["all"]
        out.append(
            f"| {r['label']} | {_f(m['recall_at_0.1pct_fpr'])} | {m['false_positives']} / {m['n_benign']} "
            f"| {_f(m['auroc'])} | {_f(m['ece_raw'])} | {_f(m['ece_calibrated'])} "
            f"| {_f(m['brier_raw'])} | {_f(m['brier_calibrated'])} |"
        )
    for src in ("csic", "synthetic"):
        out.append(f"\n### Detection, {src} rows only\n")
        out.append("| model | recall @ 0.1% FPR | AUROC | ECE calibrated |")
        out.append("|---|---|---|---|")
        for r in results:
            m = r["malicious"][src]
            out.append(
                f"| {r['label']} | {_f(m['recall_at_0.1pct_fpr'])} | {_f(m['auroc'])} | {_f(m['ece_calibrated'])} |"
            )
    out.append("\n### Category and severity (attacks only)\n")
    out.append(
        "| model | category accuracy (all) | category accuracy (synthetic) | severity MAE | severity within ±1 |"
    )
    out.append("|---|---|---|---|---|")
    for r in results:
        c, s = r.get("category", {}), r.get("severity", {})
        out.append(
            f"| {r['label']} | {_f(c.get('accuracy'))} | {_f(c.get('accuracy_synthetic'))} "
            f"| {_f(s.get('mae'))} | {_f(s.get('within_1'))} |"
        )
    out.append("\n### Latency, throughput and memory\n")
    out.append("| model | p50 ms | p99 ms | rows/s (batched) | peak GPU MB | peak RSS MB |")
    out.append("|---|---|---|---|---|---|")
    for r in results:
        lat, mem = r["latency"], r["memory"]
        out.append(
            f"| {r['label']} | {_f(lat['p50_ms'], 1)} | {_f(lat['p99_ms'], 1)} "
            f"| {_f(r['throughput_rows_per_s'], 0)} | {_f(mem.get('gpu_peak_reserved_mb'), 0)} "
            f"| {_f(mem['peak_rss_mb'], 0)} |"
        )
    return "\n".join(out) + "\n"


def main() -> None:
    results = [json.loads(Path(p).read_text()) for p in sys.argv[1:]]
    sys.stdout.write(render(results))


if __name__ == "__main__":
    main()
