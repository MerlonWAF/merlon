# SPDX-License-Identifier: Apache-2.0
"""Escalated-request latency: how much the proxy adds when Tier 2 runs (budget: 11 ms p99 with
the in-process ONNX judge, docs/design.md section 4).

    python3 tests/bench/escalated.py --direct 127.0.0.1:9000 --proxy 127.0.0.1:8080 \
        --path '/api/login?user=alice' --events /tmp/events.jsonl

Sends the same request sequentially at a fixed rate, first to the upstream and then through
Merlon, and prints the added latency (proxy minus direct, at p50 and p99). With ``--events`` it
also checks that the proxied requests really reached Tier 2 (a ``t2`` block with status ok), so
the number is not for the cheap path by mistake. Standard library only.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time


def run(target: str, path: str, n: int, rate: float, warmup: int) -> list[float]:
    host, port = target.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    headers = {
        "Host": "shop.example",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        "Accept": "text/html,application/xhtml+xml",
    }
    out: list[float] = []
    interval = 1.0 / rate
    next_at = time.perf_counter()
    for i in range(n + warmup):
        next_at += interval
        t0 = time.perf_counter()
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        dt = (time.perf_counter() - t0) * 1000
        if i >= warmup:
            out.append(dt)
        pause = next_at - time.perf_counter()
        if pause > 0:
            time.sleep(pause)
    conn.close()
    return out


def pct(v: list[float], q: float) -> float:
    s = sorted(v)
    return s[min(len(s) - 1, round((len(s) - 1) * q))]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--direct", required=True, help="upstream host:port")
    p.add_argument("--proxy", required=True, help="Merlon host:port")
    p.add_argument("--path", default="/api/login?user=alice")
    p.add_argument("--n", type=int, default=2000)
    p.add_argument("--rate", type=float, default=50.0, help="requests per second")
    p.add_argument("--warmup", type=int, default=200)
    p.add_argument("--events", help="Merlon's event file, to confirm Tier 2 ran")
    p.add_argument("--max-added-p99", type=float, default=None, help="fail above this (ms)")
    a = p.parse_args()

    run(a.direct, a.path, 50, a.rate, 0)  # warm connection pools
    direct = run(a.direct, a.path, a.n, a.rate, a.warmup)
    before = 0
    if a.events and os.path.exists(a.events):
        with open(a.events) as f:
            before = sum(1 for _ in f)
    via = run(a.proxy, a.path, a.n, a.rate, a.warmup)
    ok = True
    if a.events:
        time.sleep(1.0)
        with open(a.events) as f:
            rows = [json.loads(line) for line in f][before:]
        t2 = [r.get("t2") or {} for r in rows]
        answered = sum(1 for t in t2 if t.get("status") == "ok")
        print(f"events: {len(rows)} proxied, {answered} answered by Tier 2")
        if answered < 0.99 * a.n:
            print("FAIL: most requests did not reach Tier 2; this is not the escalated path")
            ok = False
        ms = sorted(t["ms"] for t in t2 if "ms" in t)
        if ms:
            print(f"judge time in events (ms): p50 {pct(ms, 0.5):.2f}  p99 {pct(ms, 0.99):.2f}")
    d50, d99, v50, v99 = pct(direct, 0.5), pct(direct, 0.99), pct(via, 0.5), pct(via, 0.99)
    print("latency (ms)               p50      p99")
    print(f"  direct                {d50:7.3f}  {d99:7.3f}")
    print(f"  via merlon            {v50:7.3f}  {v99:7.3f}")
    print(f"  added by merlon       {v50 - d50:7.3f}  {v99 - d99:7.3f}")
    if a.max_added_p99 is not None and v99 - d99 > a.max_added_p99:
        print(f"FAIL: added p99 {v99 - d99:.3f} ms exceeds {a.max_added_p99} ms")
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
