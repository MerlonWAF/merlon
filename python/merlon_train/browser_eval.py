# SPDX-License-Identifier: Apache-2.0
"""Normal browser traffic as an offline false-positive test (ADR 0033).

The demo's traffic generator (``demo/traffic/traffic.py``) found the model challenging one in ten
normal sign-ins from real-looking browsers. This builds the same kind of traffic as labelled rows,
so a model can be checked without the demo stack: page loads, search, the product API, sign-in
(page and form post), cart and checkout, with full browser headers.

It takes its browser identities, languages and search terms from the demo generator, which is
separate code from ``merlon_train.synthetic``. Nothing here is used for training, so it measures
how the model treats browsers and request shapes it was not trained on.

    MERLON_STATE_MAX_TOKENS=1024 python -m merlon_train.browser_eval models/<v> [--n 5000]

Prints the share of requests the model flags at the gate threshold and at the policy's challenge
(0.80) and log (0.60) thresholds, by request kind and by browser.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import random
from pathlib import Path
from types import ModuleType
from urllib.parse import quote, urlencode

import numpy as np

DEMO_TRAFFIC = Path(__file__).resolve().parents[2] / "demo" / "traffic" / "traffic.py"

# The default policy table (config/policies/default.json): P4 challenges at 0.80 on sensitive
# routes, P5 logs from 0.60.
CHALLENGE = 0.80
LOG = 0.60

# Route patterns as the demo config defines them (requests elsewhere have no route template).
SENSITIVE = {"/login": "/login", "/checkout": "/checkout"}


def _demo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("merlon_demo_traffic", DEMO_TRAFFIC)
    if spec is None or spec.loader is None:
        raise SystemExit(f"demo traffic generator not found at {DEMO_TRAFFIC}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def browser_family(ua: str) -> str:
    if "iPhone" in ua:
        return "iphone-safari"
    if "Android" in ua:
        return "android-chrome"
    if "Edg/" in ua:
        return "windows-edge"
    if "Firefox" in ua:
        return "linux-firefox" if "Linux" in ua else "windows-firefox"
    if "Version/" in ua and "Safari" in ua:
        return "mac-safari"
    return "mac-chrome" if "Macintosh" in ua else "windows-chrome"


def _headers(rng: random.Random, demo: ModuleType, ua: str, lang: str, *, page: bool, post: bool):
    host = "koala-goods.example"
    h = [
        ["host", host],
        ["user-agent", ua],
        ["accept", demo.PAGE_ACCEPT if page else "application/json, text/plain, */*"],
        ["accept-language", lang],
        ["accept-encoding", "gzip, deflate, br, zstd"],
    ]
    if page:
        h += [
            ["sec-fetch-dest", "document"],
            ["sec-fetch-mode", "navigate"],
            ["sec-fetch-site", rng.choice(["same-origin", "none"])],
            ["upgrade-insecure-requests", "1"],
        ]
    if post or rng.random() < 0.8:
        h.append(["referer", f"https://{host}/"])
    if post:
        h.append(["origin", f"https://{host}"])
    return h


def build(n: int, seed: int = 2027) -> list[dict]:
    """``n`` labelled benign rows, half of them sign-ins (the case that failed)."""
    demo = _demo()
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        ua = rng.choice(demo.USER_AGENTS)
        lang = rng.choice(demo.LANGUAGES)
        kind = rng.choices(
            ["login_post", "login_page", "home", "product", "search", "api", "cart", "checkout"],
            weights=[40, 10, 10, 10, 10, 5, 5, 10],
        )[0]
        rate = {"ip_per_min": rng.randint(1, 12), "route_per_min": rng.randint(0, 400)}
        body = ""
        method = "GET"
        extra: list[list[str]] = []
        if kind == "login_post":
            method, target = "POST", "/login"
            email, password = rng.choice(demo.ACCOUNTS)
            if rng.random() < 0.15:
                password = "wrong-" + password
            body = urlencode({"email": email, "password": password})
            extra = [["content-type", "application/x-www-form-urlencoded"]]
            rate["failed_auth_15m"] = rng.randint(0, 2)
        elif kind == "login_page":
            target = "/login"
        elif kind == "home":
            target = "/"
        elif kind == "product":
            target = f"/products/{rng.choice(demo.PRODUCT_IDS)}"
        elif kind == "search":
            target = "/search?" + urlencode({"q": rng.choice(demo.SEARCHES)})
        elif kind == "api":
            target = f"/api/products?category={quote(rng.choice(demo.CATEGORIES))}"
        elif kind == "cart":
            target = "/cart"
        else:
            method, target = "POST", "/checkout"
            body = json.dumps(
                {
                    "product": rng.choice(demo.PRODUCT_IDS),
                    "qty": rng.randint(1, 3),
                    "note": rng.choice(["", "Gift wrap please", "Leave at the door", "Thanks!"]),
                }
            )
            extra = [["content-type", "application/json"]]
        page = kind not in ("api", "checkout")
        headers = _headers(rng, demo, ua, lang, page=page, post=method == "POST") + extra
        if body:
            headers.append(["content-length", str(len(body.encode()))])
        path = target.split("?", 1)[0]
        req = {
            "method": method,
            "target": target,
            "headers": headers,
            "body": body,
            "rate": rate,
        }
        if path in SENSITIVE:
            req["route"] = SENSITIVE[path]
            req["sensitive"] = True
        rows.append(
            {
                "request": req,
                "malicious": 0,
                "category": "none",
                "severity": 1,
                "source": "browser_eval",
                "meta": {"kind": kind, "browser": browser_family(ua)},
            }
        )
    return rows


def evaluate(
    probs: np.ndarray,
    rows: list[dict],
    gate_threshold: float,
    keys: tuple[str, ...] = ("kind", "browser"),
) -> dict:
    """Shares flagged at each threshold, overall and by each ``meta`` key (kind and browser)."""

    def shares(idx: list[int]) -> dict:
        p = probs[idx]
        return {
            "n": len(idx),
            "gate": round(float(np.mean(p > gate_threshold)), 5),
            "challenge": round(float(np.mean(p >= CHALLENGE)), 5),
            "log": round(float(np.mean(p >= LOG)), 5),
        }

    every = list(range(len(rows)))
    by = {}
    for key in keys:
        values = sorted({r["meta"][key] for r in rows})
        by[key] = {v: shares([i for i in every if rows[i]["meta"][key] == v]) for v in values}
    return {
        "thresholds": {"gate": gate_threshold, "challenge": CHALLENGE, "log": LOG},
        "all": shares(every),
        **by,
    }


def score(model: Path, rows: list[dict], threshold: float | None) -> tuple[np.ndarray, float]:
    """p(malicious) for each row, and the threshold to report (default: the gate report's)."""
    from merlon_train.data import render_states
    from merlon_train.gate import Scorer

    scorer = Scorer(model)
    want = int(os.environ.get("MERLON_STATE_MAX_TOKENS", "512"))
    if scorer.max_len != want:
        raise SystemExit(f"model reads {scorer.max_len} tokens, MERLON_STATE_MAX_TOKENS={want}")
    if threshold is None:
        threshold = json.loads((model / "gate-report.json").read_text())["metrics"]["threshold"]
    probs = scorer.prob(list(render_states(r["request"] for r in rows)))
    return probs, float(threshold)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("--n", type=int, default=5000)
    p.add_argument("--seed", type=int, default=2027)
    p.add_argument("--threshold", type=float, default=None, help="default: the gate report's")
    a = p.parse_args()
    rows = build(a.n, a.seed)
    probs, thr = score(a.model, rows, a.threshold)
    print(json.dumps(evaluate(probs, rows, thr), indent=1))


if __name__ == "__main__":
    main()
