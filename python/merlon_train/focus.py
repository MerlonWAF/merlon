# SPDX-License-Identifier: Apache-2.0
"""Focused data for path traversal and SSRF, with hard negatives (M6c).

Why: M10 missed traversal prefixes that name no file (``/..%2F..%2F...%2F/index.php/x``, 85 of 600
outside rows) and SSRF hostnames or IP spellings it had not seen (``metadata.google.internal``
6/33, ``http://2130706433/`` 15/21 inside large requests). Its training had five payloads per
category and no benign request that looks like a URL or a file path.

What this writes (raw requests with labels, like ``merlon_train.large``), half attacks and half
**hard negatives** (benign requests with legitimate URLs, redirects, file names, ``../`` in HTML
and CSS, IP addresses in prose), so a better recall cannot be bought with false alarms:

- ``train``: even-index payloads of ``synthetic.PAYLOADS``, train transforms, train hosts.
- ``test``: odd-index payloads (never in train), all transforms, different benign hosts.
- ``novel``: spellings and schemes that are in no pool (``pools.NOVEL_*``) and exotic traversal
  encodings, to measure generalisation to payloads nobody trained on.

``python -m merlon_train.focus gen --out data/focus`` writes the files and
``python -m merlon_train.focus eval MODEL FILE...`` scores a model on them at its gate threshold.
Everything is synthetic.
"""

from __future__ import annotations

import argparse
import json
import random
from collections.abc import Iterator
from pathlib import Path

from merlon_train import pools, synthetic
from merlon_train.synthetic import PAYLOADS, ROUTES, Row

URL_KEYS = [
    "url",
    "redirect",
    "next",
    "callback",
    "webhook",
    "image",
    "src",
    "dest",
    "uri",
    "target",
    "link",
    "return_url",
    "feed",
    "proxy",
    "fetch",
]
FILE_KEYS = [
    "file",
    "path",
    "template",
    "download",
    "doc",
    "page",
    "include",
    "filename",
    "attachment",
    "resource",
]

# Traversal prefixes in the URL path: a separator, then a unit repeated, then a normal path.
_LEAD = ["", "", "", "/", "%2f", "%2F", "%5c", "\\"]
_UNITS = [
    "../",
    "..\\",
    "..%2f",
    "..%2F",
    "..%5c",
    "..%5C",
    "%2e%2e%2f",
    "%2e%2e/",
    "%2e%2e%5c",
    "..;/",
    "....//",
    "..%252f",
]
_UNITS_NOVEL = ["..%c0%af", "..%ef%bc%8f", "%252e%252e%252f", ".%2e/", "%2e./", "..%00/", "/..;/"]
_TAILS_BENIGN = [
    "index.php/{slug}",
    "index.php/{slug}/feed",
    "wp-content/uploads/2020/04/{hex}.png",
    "wp-includes/js/jquery/jquery.min.js?ver=1.12.4",
    "static/js/app.js",
    "assets/css/site.css?ver=1.2",
    "api/orders/{n}",
    "index.html",
    "wp-json/wp/v2/posts",
]
_TAILS_TARGET = ["etc/passwd", "windows/win.ini", "etc/hosts", "boot.ini", "proc/self/environ"]
_SLUGS = ["sample-page", "hello-world", "about-us", "category/news", "2020/03/22", "my-account"]

_HOSTS = {
    "train": [
        "www.example.com",
        "cdn.shop.example",
        "images.example.org",
        "api.partner.example",
        "docs.python.org",
        "en.wikipedia.org",
        "github.com",
        "fonts.googleapis.com",
    ],
    "test": [
        "static.acme.example",
        "www.sample.example",
        "media.news.example",
        "hooks.vendor.example",
        "developer.mozilla.org",
        "www.nytimes.com",
        "cdn.jsdelivr.net",
        "maps.example.net",
    ],
}
_PATH_WORDS = ["products", "blog", "images", "docs", "guide", "assets", "uploads", "news", "help"]
_EXTS = ["png", "jpg", "pdf", "html", "css", "js", "csv", "webp"]
_RELATIVE = [
    "/account/orders",
    "/checkout/step2",
    "/products/12",
    "/dashboard",
    "/search?q=boots",
    "/help/contact",
    "/blog/2026/03/new-arrivals",
    "/",
]
_FILES = [
    "report-2026-03.pdf",
    "invoices/2026/INV-1042.pdf",
    "docs/guide/index.html",
    "images/products/12/main.jpg",
    "exports/orders_2026-03-01.csv",
    "templates/invoice.html",
    "uploads/avatar_77.png",
    "a/b/c/readme.txt",
]
_TEXTS = [
    '<a href="../index.html">Back to the home page</a>',
    '<img src="../images/logo.png" alt="logo">',
    "See [the guide](../docs/readme.md) and [FAQ](../faq.md) for more.",
    "@font-face { src: url(../fonts/inter.woff2); }",
    "I saved the file to C:\\Users\\Dana\\Documents\\notes.docx and sent it.",
    "The printer is at 192.168.1.20 and the office router at 192.168.0.1, please check them.",
    "My dev server runs on localhost:3000 but the page does not load on my phone.",
    "Set the host to 127.0.0.1 in the settings and restart the app.",
    "Our VPN gives addresses in 10.8.0.0/24; is that range allowed here?",
    "Open the folder ~/Documents/Invoices and look for the March file.",
    "The report is at /reports/2026/q1/summary.pdf in the shared drive.",
    "ping 8.8.8.8 works but the site does not resolve, could the DNS be wrong?",
]


def _legit_url(rng: random.Random, hosts: list[str]) -> str:
    scheme = "https" if rng.random() < 0.92 else "http"
    segs = "/".join(rng.choices(_PATH_WORDS, k=rng.randint(1, 3)))
    leaf = f"{rng.choice(_PATH_WORDS)}-{rng.randint(1, 9999)}.{rng.choice(_EXTS)}"
    query = f"?v={rng.randint(1, 9)}&lang=en" if rng.random() < 0.3 else ""
    return f"{scheme}://{rng.choice(hosts)}/{segs}/{leaf}{query}"


def _hard_negative(rng: random.Random, split: str) -> tuple[str, str, str | None]:
    """Returns (kind, value, parameter name) of a benign value that resembles an attack."""
    hosts = _HOSTS["train" if split == "train" else "test"]
    r = rng.random()
    if r < 0.35:
        return "legit_url", _legit_url(rng, hosts), rng.choice(URL_KEYS)
    if r < 0.45:
        return "relative_redirect", rng.choice(_RELATIVE), rng.choice(["redirect", "next", "url"])
    if r < 0.65:
        return "file_name", rng.choice(_FILES), rng.choice(FILE_KEYS)
    if r < 0.9:
        return "text", rng.choice(_TEXTS), None
    return "plain", synthetic._benign_value(rng), None


def hard_negative_row(rng: random.Random, split: str) -> Row:
    kind, value, key = _hard_negative(rng, split)
    route = rng.choice([r for r in ROUTES if r.kind != "login"])
    req = synthetic._build_request(rng, route, value, inject_in="query", key=key)
    req["rate"] = {"ip_per_min": rng.randint(0, 25), "route_per_min": rng.randint(0, 120)}
    if rng.random() < 0.06:  # a weak CRS hit, so "any CRS hit" is not a shortcut
        rule = 930100 if kind == "text" and ".." in value else rng.choice([942100, 941100, 920350])
        req["crs"] = {"score": rng.choice([2, 3, 5]), "rules": [rule]}
    return Row(req, 0, "none", 1, "focus", {"split": split, "kind": "hard_negative", "sub": kind})


def _prefix_target(rng: random.Random, split: str) -> str:
    units = _UNITS_NOVEL if split == "novel" else _UNITS
    unit = rng.choice(units)
    depth = rng.randint(2, 20)
    lead = rng.choice(_LEAD)
    if rng.random() < 0.3:
        tail = rng.choice(_TAILS_TARGET)
    else:
        tail = rng.choice(_TAILS_BENIGN).format(
            slug=rng.choice(_SLUGS), hex=f"{rng.getrandbits(48):012x}", n=rng.randint(1, 9999)
        )
    return f"/{lead}{unit * depth}{tail}"


def _pick_payload(rng: random.Random, category: str, split: str) -> tuple[str, int, int | None]:
    if split == "novel":
        pool = pools.NOVEL_TRAVERSAL if category == "path_traversal" else pools.NOVEL_SSRF
        payload, severity = rng.choice(pool)
        return payload, severity, None
    pool = PAYLOADS[category]
    odd = split == "test"
    idx = rng.choice([i for i in range(len(pool)) if (i % 2 == 1) == odd])
    return pool[idx][0], pool[idx][1], idx


def attack_row(rng: random.Random, category: str, split: str) -> Row:
    meta: dict = {"split": split, "kind": "attack"}
    if category == "path_traversal" and rng.random() < 0.35:
        req = {
            "method": "GET",
            "target": _prefix_target(rng, split),
            "headers": synthetic._headers(rng),
            "body": "",
        }
        severity = 4
        meta["sub"] = "prefix"
    else:
        payload, severity, idx = _pick_payload(rng, category, split)
        transforms = (
            synthetic._TRAIN_TRANSFORMS
            if split == "train"
            else synthetic._TRAIN_TRANSFORMS + synthetic._TEST_ONLY_TRANSFORMS
        )
        value = rng.choice(transforms)(payload)
        keys = URL_KEYS if category == "ssrf" else FILE_KEYS
        key = rng.choice(keys) if rng.random() < 0.7 else None
        where = rng.choices(["query", "path", "header"], weights=[85, 5, 10])[0]
        route = rng.choice([r for r in ROUTES if r.kind != "login"])
        req = synthetic._build_request(rng, route, value, inject_in=where, key=key)
        meta.update(sub="payload", payload_idx=idx)
    req["rate"] = {"ip_per_min": rng.randint(0, 30), "route_per_min": rng.randint(0, 100)}
    crs = synthetic._crs_for(rng, category)
    if crs:
        req["crs"] = crs
    return Row(req, 1, category, severity, "focus", meta)


def generate(n: int, *, split: str, seed: int) -> Iterator[Row]:
    """``n`` rows for ``split`` ("train", "test" or "novel"); half attacks, half hard negatives."""
    if split not in ("train", "test", "novel"):
        raise ValueError(f"unknown split {split!r}")
    rng = random.Random(f"focus:{seed}:{split}")
    for _ in range(n):
        if rng.random() < 0.5:
            yield attack_row(rng, rng.choice(["path_traversal", "ssrf"]), split)
        else:
            yield hard_negative_row(rng, split)


def write(path: Path, rows: Iterator[Row]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w") as f:
        for r in rows:
            f.write(r.to_json() + "\n")
            count += 1
    return count


def load(path: Path) -> list[dict]:
    with path.open() as f:
        return [json.loads(line) for line in f]


def evaluate(scorer, rows: list[dict], threshold: float) -> dict:
    """Recall by category and kind, and false-positive rate on hard negatives, at ``threshold``."""
    from merlon_train.data import render_states

    flagged = scorer.prob(list(render_states(r["request"] for r in rows))) > threshold

    def rate(select) -> dict:
        idx = [i for i, r in enumerate(rows) if select(r)]
        return {
            "n": len(idx),
            "flagged": round(float(sum(flagged[i] for i in idx) / len(idx)), 4) if idx else None,
        }

    attacks = [r for r in rows if r["malicious"]]
    return {
        "n": len(rows),
        "recall_by_category": {
            c: rate(lambda r, c=c: r["malicious"] and r["category"] == c)
            for c in sorted({r["category"] for r in attacks})
        },
        "recall_by_sub": {
            s: rate(lambda r, s=s: r["malicious"] and r["meta"].get("sub") == s)
            for s in sorted({r["meta"].get("sub", "") for r in attacks})
        },
        "false_positive_by_sub": {
            s: rate(lambda r, s=s: not r["malicious"] and r["meta"].get("sub") == s)
            for s in sorted({r["meta"].get("sub", "") for r in rows if not r["malicious"]})
        },
        "false_positive_rate": rate(lambda r: not r["malicious"]),
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--out", type=Path, default=Path("data/focus"))
    g.add_argument("--train", type=int, default=8000)
    g.add_argument("--test", type=int, default=2000)
    g.add_argument("--novel", type=int, default=1500)
    g.add_argument("--seed", type=int, default=2028)
    e = sub.add_parser("eval")
    e.add_argument("model", type=Path)
    e.add_argument("files", type=Path, nargs="+")
    e.add_argument("--threshold", type=float, default=None)
    a = p.parse_args()
    if a.cmd == "gen":
        for split, n in (("train", a.train), ("test", a.test), ("novel", a.novel)):
            if n:
                count = write(a.out / f"{split}.jsonl", generate(n, split=split, seed=a.seed))
                print(json.dumps({"split": split, "rows": count}))
        return
    import os

    from merlon_train import gate

    scorer = gate.Scorer(a.model)
    want = int(os.environ.get("MERLON_STATE_MAX_TOKENS", "512"))
    if scorer.max_len != want:
        raise SystemExit(f"model reads {scorer.max_len} tokens, MERLON_STATE_MAX_TOKENS={want}")
    thr = a.threshold
    if thr is None:
        thr = json.loads((a.model / "gate-report.json").read_text())["metrics"]["threshold"]
    out = {str(f): evaluate(scorer, load(f), thr) for f in a.files}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
