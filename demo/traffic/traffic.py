# SPDX-License-Identifier: Apache-2.0
"""Normal shop traffic for the Merlon demo (ADR 0031).

Simulated visitors browse the demo shop through Merlon: they land on the home page, look at
products, search, sign in (sometimes with a wrong password), call the product API and check out.
Each visitor has its own made-up address (TEST-NET ranges), sent in X-Forwarded-For, which the demo
config trusts only from this container, so one container doesn't look like one very busy client.

Every request here is legitimate, so any response Merlon makes itself (403, 429, a challenge) is a
false positive. The shop marks its own responses with `x-demo-reached: shop`; a response without it
came from Merlon.

Two ways to run:
  - serve (default): visit continuously at --rate visits per minute and serve running counts as
    JSON on --stats-port (/stats), for the demo console.
  - measure: --visits N runs N visits, prints a report and exits; non-zero if the false-positive
    rate is above --max-fp-rate.

Synthetic data only. Standard library only. Seeded, so a run can be repeated.
"""

import argparse
import http.client
import ipaddress
import json
import random
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlencode

PRODUCT_IDS = list(range(1, 9))
CATEGORIES = ["hats", "bags", "kitchen"]

# Things real shoppers type, including punctuation that naive filters trip on.
SEARCHES = [
    "mug",
    "beanie",
    "tote bag",
    "linen",
    "backpack",
    "men's hat",
    "women's wallet",
    "tea towel",
    "pour-over",
    "camp mug & plate",
    "50% off",
    "gift for dad",
    "O'Brien",
    'the "best" bag',
    "wool / merino",
    "hat (olive)",
    "bags < $100",
    "café set",
    "size: L",
    "roll top",
]

ACCOUNTS = [("alex@example.com", "demo-password-1"), ("sam@example.com", "demo-password-2")]

USER_AGENTS = [
    # Desktop Chrome, Firefox, Safari, Edge; mobile Safari and Chrome.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/152.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/152.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_6) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/19.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/152.0.0.0 Safari/537.36 Edg/152.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/152.0.0.0 Mobile Safari/537.36",
]
LANGUAGES = ["en-US,en;q=0.9", "en-AU,en;q=0.9", "en-GB,en;q=0.8", "de-DE,de;q=0.9,en;q=0.7"]

# Documentation-only address ranges (RFC 5737): obviously not real clients.
VISITOR_NETS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]

PAGE_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
)


@dataclass
class Stats:
    """Running counts, shared between visitor threads and the stats server."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    visits: int = 0
    requests: int = 0
    passed: int = 0
    # Responses Merlon made itself to legitimate requests, by "route status".
    false_positives: Counter = field(default_factory=Counter)
    errors: int = 0
    latency_ms: list = field(default_factory=list)
    # The most recent false positives, for the console and the report.
    recent: list = field(default_factory=list)

    def record(self, method: str, route: str, status: int, merlon: bool, ref: str, ms: float):
        with self.lock:
            self.requests += 1
            self.latency_ms.append(ms)
            if len(self.latency_ms) > 5000:
                del self.latency_ms[:1000]
            if merlon:
                self.false_positives[f"{method} {route} {status}"] += 1
                self.recent.append({"method": method, "route": route, "status": status, "ref": ref})
                del self.recent[:-50]
            else:
                self.passed += 1

    def snapshot(self) -> dict:
        with self.lock:
            fp = sum(self.false_positives.values())
            lat = sorted(self.latency_ms)
            pct = (lambda q: round(lat[min(len(lat) - 1, int(q * len(lat)))], 1)) if lat else None
            return {
                "visits": self.visits,
                "requests": self.requests,
                "passed": self.passed,
                "falsePositives": fp,
                "falsePositiveRate": round(fp / self.requests, 4) if self.requests else 0.0,
                "byRoute": dict(self.false_positives),
                "errors": self.errors,
                "latencyMs": {"p50": pct(0.5), "p99": pct(0.99)} if pct else {},
                "recent": list(self.recent[-10:]),
            }


class Visitor:
    """One simulated shopper: an address, a browser and a short browsing session."""

    def __init__(self, target: tuple[str, int], host: str, rng: random.Random, stats: Stats):
        self.target = target
        self.host = host
        self.rng = rng
        self.stats = stats
        net = rng.choice(VISITOR_NETS)
        self.ip = str(net[rng.randrange(1, net.num_addresses - 1)])
        self.ua = rng.choice(USER_AGENTS)
        self.lang = rng.choice(LANGUAGES)
        self.referer = ""

    def _request(
        self,
        method: str,
        path: str,
        route: str,
        body: bytes | None = None,
        ctype: str | None = None,
        page: bool = True,
    ) -> None:
        headers = {
            "Host": self.host,
            "User-Agent": self.ua,
            "Accept": PAGE_ACCEPT if page else "application/json, text/plain, */*",
            "Accept-Language": self.lang,
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "X-Forwarded-For": self.ip,
        }
        if page:
            headers["Sec-Fetch-Dest"] = "document"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Site"] = "same-origin" if self.referer else "none"
            headers["Upgrade-Insecure-Requests"] = "1"
        if self.referer:
            headers["Referer"] = self.referer
        if body is not None:
            headers["Content-Type"] = ctype or "application/x-www-form-urlencoded"
            headers["Origin"] = f"https://{self.host}"
        started = time.monotonic()
        try:
            conn = http.client.HTTPConnection(*self.target, timeout=15)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            resp.read()
            merlon = resp.getheader("x-demo-reached") != "shop"
            ref = resp.getheader("x-merlon-reference") or ""
            conn.close()
        except OSError:
            with self.stats.lock:
                self.stats.errors += 1
            return
        ms = (time.monotonic() - started) * 1000
        self.stats.record(method, route, resp.status, merlon, ref, ms)
        if page and method == "GET":
            self.referer = f"https://{self.host}{path}"

    def _pause(self, fast: bool) -> None:
        if not fast:
            time.sleep(self.rng.uniform(0.3, 2.5))

    def visit(self, fast: bool = False) -> None:
        r = self.rng
        self._request("GET", "/", "/")
        self._pause(fast)
        for _ in range(r.randint(0, 3)):
            pid = r.choice(PRODUCT_IDS)
            self._request("GET", f"/products/{pid}", "/products/{id}")
            self._pause(fast)
        if r.random() < 0.5:
            q = r.choice(SEARCHES)
            self._request("GET", "/search?" + urlencode({"q": q}), "/search")
            self._pause(fast)
        if r.random() < 0.3:
            cat = r.choice(CATEGORIES)
            self._request(
                "GET", f"/api/products?category={quote(cat)}", "/api/products", page=False
            )
        if r.random() < 0.4:
            self._request("GET", "/login", "/login")
            self._pause(fast)
            email, password = r.choice(ACCOUNTS)
            if r.random() < 0.15:
                password = "wrong-" + password  # a typo: the shop answers 401
            form = urlencode({"email": email, "password": password}).encode()
            self._request("POST", "/login", "/login", body=form)
            self._pause(fast)
        if r.random() < 0.25:
            self._request("GET", "/cart", "/cart")
            order = {
                "product": r.choice(PRODUCT_IDS),
                "qty": r.randint(1, 3),
                "note": r.choice(["", "Gift wrap please", "Leave at the door", "Thanks!"]),
            }
            self._request(
                "POST",
                "/checkout",
                "/checkout",
                body=json.dumps(order).encode(),
                ctype="application/json",
                page=False,
            )
        with self.stats.lock:
            self.stats.visits += 1


def serve_stats(stats: Stats, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path != "/stats":
                self.send_response(404)
                self.end_headers()
                return
            data = json.dumps(stats.snapshot()).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104 - container network
    threading.Thread(target=server.serve_forever, daemon=True).start()


def run_forever(args: argparse.Namespace, stats: Stats) -> None:
    rng = random.Random(args.seed)
    interval = 60.0 / max(args.rate, 0.1)
    while True:
        v = Visitor(
            (args.target_host, args.target_port), args.host, random.Random(rng.random()), stats
        )
        threading.Thread(target=v.visit, daemon=True).start()
        time.sleep(rng.expovariate(1.0 / interval))


def measure(args: argparse.Namespace, stats: Stats) -> int:
    rng = random.Random(args.seed)
    target = (args.target_host, args.target_port)
    sem = threading.Semaphore(args.concurrency)
    threads = []

    def one(v: Visitor) -> None:
        try:
            v.visit(fast=True)
        finally:
            sem.release()

    for _ in range(args.visits):
        sem.acquire()
        v = Visitor(target, args.host, random.Random(rng.random()), stats)
        t = threading.Thread(target=one, args=(v,))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    snap = stats.snapshot()
    print(json.dumps(snap, indent=2))
    rate = snap["falsePositiveRate"]
    ok = rate <= args.max_fp_rate and snap["errors"] == 0
    verdict = "ok" if ok else "FAILED"
    print(
        f"false positives: {snap['falsePositives']} of {snap['requests']} requests "
        f"({rate:.2%}); limit {args.max_fp_rate:.2%}; errors {snap['errors']}: {verdict}",
        file=sys.stderr,
    )
    return 0 if ok else 1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--target-host", default="merlon", help="Merlon proxy host (default: merlon)")
    p.add_argument("--target-port", type=int, default=8080)
    p.add_argument("--host", default="koala-goods.example", help="Host header the visitors send")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--rate", type=float, default=20.0, help="serve: visits per minute")
    p.add_argument("--stats-port", type=int, default=8082, help="serve: port for /stats")
    p.add_argument("--visits", type=int, default=0, help="measure: run this many visits, then exit")
    p.add_argument("--concurrency", type=int, default=4, help="measure: visits at once")
    p.add_argument("--max-fp-rate", type=float, default=0.001, help="measure: pass threshold")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    stats = Stats()
    if args.visits > 0:
        return measure(args, stats)
    serve_stats(stats, args.stats_port)
    run_forever(args, stats)
    return 0


if __name__ == "__main__":
    sys.exit(main())
