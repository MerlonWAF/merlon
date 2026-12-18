# SPDX-License-Identifier: Apache-2.0
"""Tests for the demo's fake shop (demo/shop/app.py, ADR 0031)."""

import importlib.util
import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "demo" / "shop" / "app.py"


def _load():
    spec = importlib.util.spec_from_file_location("demo_shop", APP)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


shop = _load()


@pytest.fixture
def urls() -> Iterator[tuple[str, str]]:
    shop.STATS.reset()
    servers = [
        ThreadingHTTPServer(("127.0.0.1", 0), shop.ShopHandler),
        ThreadingHTTPServer(("127.0.0.1", 0), shop.StatsHandler),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield tuple(f"http://127.0.0.1:{s.server_address[1]}" for s in servers)  # type: ignore[misc]
    for s in servers:
        s.shutdown()
        s.server_close()


def _get(url: str, data: bytes | None = None, ctype: str | None = None):
    req = urllib.request.Request(url, data=data)  # noqa: S310 - local test server
    if ctype:
        req.add_header("content-type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_pages_respond_and_mark_reached(urls):
    base, _ = urls
    for path in ["/", "/products/3", "/search?q=mug", "/login", "/cart", "/admin/orders"]:
        status, headers, _ = _get(base + path)
        assert status == 200, path
        assert headers["x-demo-reached"] == "shop"


def test_unknown_product_is_404(urls):
    base, _ = urls
    assert _get(base + "/products/999")[0] == 404
    assert _get(base + "/products/1%20OR%201=1")[0] == 404
    assert _get(base + "/api/products/abc")[0] == 404


def test_search_escapes_input(urls):
    base, _ = urls
    _, _, body = _get(base + "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert b"<script>" not in body
    assert b"&lt;script&gt;" in body


def test_login_checks_fake_accounts(urls):
    base, _ = urls
    ok = b"email=alex%40example.com&password=demo-password-1"
    bad = b"email=alex%40example.com&password=guess"
    form = "application/x-www-form-urlencoded"
    assert _get(base + "/login", ok, form)[0] == 200
    assert _get(base + "/login", bad, form)[0] == 401
    js = json.dumps({"email": "sam@example.com", "password": "demo-password-2"}).encode()
    assert _get(base + "/login", js, "application/json")[0] == 200
    assert _get(base + "/login", b"{not json", "application/json")[0] == 401


def test_product_api_filters(urls):
    base, _ = urls
    _, _, body = _get(base + "/api/products?category=hats")
    names = [p["name"] for p in json.loads(body)["products"]]
    assert names and all("hat" in n.lower() or "beanie" in n.lower() for n in names)


def test_stats_count_by_route_and_reset(urls):
    base, stats = urls
    _get(base + "/products/1")
    _get(base + "/products/2")
    _get(base + "/admin/users")
    _get(base + "/healthz")  # health checks are not counted
    snap = json.loads(_get(stats + "/stats")[2])
    assert snap == {"total": 3, "byRoute": {"/products/{id}": 2, "/admin/*": 1}}
    assert _get(stats + "/stats/reset", b"")[0] == 200
    assert json.loads(_get(stats + "/stats")[2])["total"] == 0
