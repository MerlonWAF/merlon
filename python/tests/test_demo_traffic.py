# SPDX-License-Identifier: Apache-2.0
"""Tests for the demo's normal-traffic generator (demo/traffic/traffic.py, ADR 0031)."""

import importlib.util
import ipaddress
import random
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[2] / "demo"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


traffic = _load("demo_traffic", DEMO / "traffic" / "traffic.py")
shop = _load("demo_shop_for_traffic", DEMO / "shop" / "app.py")


def _serve(handler) -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def shop_port() -> Iterator[int]:
    yield from _serve(shop.ShopHandler)


class Blocker(BaseHTTPRequestHandler):
    """Stands in for Merlon rejecting everything: no `x-demo-reached` header."""

    seen_xff: list[str] = []  # noqa: RUF012 - test-only shared record

    def log_message(self, format: str, *args: object) -> None:
        return

    def _reject(self) -> None:
        Blocker.seen_xff.append(self.headers.get("x-forwarded-for", ""))
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)
        self.send_response(403)
        self.send_header("x-merlon-reference", "test-ref")
        self.send_header("content-length", "0")
        self.end_headers()

    do_GET = do_POST = _reject


@pytest.fixture
def blocker_port() -> Iterator[int]:
    Blocker.seen_xff = []
    yield from _serve(Blocker)


def _measure(port: int, visits: int, *extra: str) -> tuple[int, dict]:
    args = traffic.parse_args(
        ["--target-host", "127.0.0.1", "--target-port", str(port), "--visits", str(visits), *extra]
    )
    stats = traffic.Stats()
    code = traffic.measure(args, stats)
    return code, stats.snapshot()


def test_straight_to_the_shop_has_no_false_positives(shop_port, capsys):
    code, snap = _measure(shop_port, 40)
    assert code == 0
    assert snap["visits"] == 40
    assert snap["requests"] >= 40
    assert snap["falsePositives"] == 0
    assert snap["passed"] == snap["requests"]
    assert snap["errors"] == 0
    assert "false positives: 0" in capsys.readouterr().err


def test_every_merlon_response_counts_as_a_false_positive(blocker_port):
    code, snap = _measure(blocker_port, 10)
    assert code == 1  # above the default 0.1% limit
    assert snap["falsePositives"] == snap["requests"] > 0
    assert snap["falsePositiveRate"] == 1.0
    assert all(k.endswith(" 403") for k in snap["byRoute"])
    assert snap["recent"][-1]["ref"] == "test-ref"


def test_visitors_use_documentation_addresses(blocker_port):
    _measure(blocker_port, 20)
    nets = traffic.VISITOR_NETS
    addrs = {ipaddress.ip_address(x) for x in Blocker.seen_xff}
    assert addrs, "no X-Forwarded-For sent"
    assert all(any(a in n for n in nets) for a in addrs)
    assert len(addrs) > 1, "every visitor had the same address"


def test_same_seed_same_visits():
    def plan(seed: int) -> list[tuple[str, str, str]]:
        rng = random.Random(seed)  # noqa: S311 - seeded on purpose
        out = []
        for _ in range(5):
            v = traffic.Visitor(("127.0.0.1", 1), "h", random.Random(rng.random()), traffic.Stats())  # noqa: S311
            out.append((v.ip, v.ua, v.lang))
        return out

    assert plan(7) == plan(7)
    assert plan(7) != plan(8)
