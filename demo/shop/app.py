# SPDX-License-Identifier: Apache-2.0
"""A small fake web shop for the Merlon demo (ADR 0031).

It is the app Merlon protects in the demo. It has realistic routes (home, product pages, search,
login, checkout, admin, a product API) and no real vulnerabilities: it never runs a query, renders
input unescaped or reads a file a request names. All data is made up.

Two ports:
  - SHOP_PORT (8080): the shop itself, reached through the Merlon proxy.
  - SHOP_STATS_PORT (8081): GET /stats, a count of the requests that reached the shop, so the
    demo console can show which attacks got through. Not proxied.

Standard library only. Not for production.
"""

import html
import json
import os
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 * 1024

PRODUCTS = [
    {"id": 1, "name": "Merino wool beanie", "category": "hats", "price": 39.0},
    {"id": 2, "name": "Waxed canvas tote", "category": "bags", "price": 89.0},
    {"id": 3, "name": "Enamel camp mug", "category": "kitchen", "price": 18.5},
    {"id": 4, "name": "Linen tea towel set", "category": "kitchen", "price": 24.0},
    {"id": 5, "name": "Leather card wallet", "category": "bags", "price": 55.0},
    {"id": 6, "name": "Bucket hat, olive", "category": "hats", "price": 42.0},
    {"id": 7, "name": "Ceramic pour-over set", "category": "kitchen", "price": 64.0},
    {"id": 8, "name": "Roll-top backpack", "category": "bags", "price": 149.0},
]
BY_ID = {p["id"]: p for p in PRODUCTS}

# Fake shop accounts. Passwords are obviously not real.
USERS = {"alex@example.com": "demo-password-1", "sam@example.com": "demo-password-2"}


class Stats:
    """Counts requests that reached the shop, by route template."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_route: Counter[str] = Counter()
        self._total = 0

    def hit(self, route: str) -> None:
        with self._lock:
            self._by_route[route] += 1
            self._total += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {"total": self._total, "byRoute": dict(self._by_route)}

    def reset(self) -> None:
        with self._lock:
            self._by_route.clear()
            self._total = 0


STATS = Stats()


def page(title: str, body: str) -> bytes:
    """A minimal HTML page. Every dynamic value passed in must already be escaped."""
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{title} · Koala Goods</title></head><body>"
        "<header><a href='/'>Koala Goods</a> · <a href='/search'>Search</a> · "
        "<a href='/login'>Sign in</a> · <a href='/cart'>Cart</a></header>"
        f"<main>{body}</main></body></html>"
    ).encode()


def product_list(items: list[dict]) -> str:
    rows = "".join(
        f"<li><a href='/products/{p['id']}'>{html.escape(p['name'])}</a> ${p['price']:.2f}</li>"
        for p in items
    )
    return f"<ul>{rows}</ul>" if rows else "<p>No products found.</p>"


def route_of(path: str) -> str:
    """The route template a path belongs to, for the stats."""
    if path.startswith("/products/"):
        return "/products/{id}"
    if path.startswith("/api/products/"):
        return "/api/products/{id}"
    if path.startswith("/admin"):
        return "/admin/*"
    return path


class ShopHandler(BaseHTTPRequestHandler):
    server_version = "koala-goods/0"

    def log_message(self, format: str, *args: object) -> None:
        # Request lines can carry demo payloads and fake credentials; don't log them.
        return

    def _body(self) -> bytes:
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(min(max(length, 0), MAX_BODY)) if length > 0 else b""

    def _send(self, status: int, data: bytes, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        # Lets the console tell a response from the shop apart from one made by Merlon.
        self.send_header("x-demo-reached", "shop")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status: int, obj: object) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json")

    def _form(self, body: bytes) -> dict[str, str]:
        ctype = self.headers.get("content-type", "")
        if ctype.startswith("application/json"):
            try:
                data = json.loads(body or b"{}")
            except ValueError:
                return {}
            return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
        parsed = parse_qs(body.decode("utf-8", "replace"))
        return {k: v[0] for k, v in parsed.items()}

    def _dispatch(self) -> None:
        url = urlsplit(self.path)
        path = url.path
        query = parse_qs(url.query)
        body = self._body()

        if path == "/healthz":
            self._json(200, {"ok": True})
            return
        STATS.hit(route_of(path))

        method = self.command
        if path == "/" and method in ("GET", "HEAD"):
            self._send(200, page("Home", "<h1>Koala Goods</h1>" + product_list(PRODUCTS)))
        elif path.startswith("/products/") and method in ("GET", "HEAD"):
            self._product(path.removeprefix("/products/"))
        elif path == "/search" and method in ("GET", "HEAD"):
            q = query.get("q", [""])[0]
            hits = [p for p in PRODUCTS if q.lower() in p["name"].lower()] if q else []
            form = "<form action='/search'><input name='q'><button>Search</button></form>"
            shown = f"<p>Results for “{html.escape(q)}”</p>" if q else ""
            self._send(200, page("Search", form + shown + (product_list(hits) if q else "")))
        elif path == "/login" and method in ("GET", "HEAD"):
            self._send(200, page("Sign in", LOGIN_FORM))
        elif path == "/login" and method == "POST":
            self._login(self._form(body))
        elif path == "/cart" and method in ("GET", "HEAD"):
            self._send(200, page("Cart", "<p>Your cart is empty.</p>"))
        elif path == "/checkout" and method == "POST":
            # Accepts anything that looks like an order; nothing is charged or stored.
            self._json(200, {"ok": True, "order": "KG-10042"})
        elif path == "/api/products" and method in ("GET", "HEAD"):
            cat = query.get("category", [""])[0]
            items = [p for p in PRODUCTS if not cat or p["category"] == cat]
            self._json(200, {"products": items})
        elif path.startswith("/api/products/") and method in ("GET", "HEAD"):
            p = self._lookup(path.removeprefix("/api/products/"))
            if p is None:
                self._json(404, {"error": "not found"})
            else:
                self._json(200, p)
        elif path.startswith("/admin") and method in ("GET", "HEAD"):
            self._send(200, page("Admin", "<h1>Admin</h1><p>Orders today: 42</p>"))
        else:
            self._send(404, page("Not found", "<p>Page not found.</p>"))

    @staticmethod
    def _lookup(raw_id: str) -> dict | None:
        return BY_ID.get(int(raw_id)) if raw_id.isdigit() else None

    def _product(self, raw_id: str) -> None:
        p = self._lookup(raw_id)
        if p is None:
            self._send(404, page("Not found", "<p>No such product.</p>"))
            return
        body = (
            f"<h1>{html.escape(p['name'])}</h1><p>${p['price']:.2f}</p>"
            f"<form method='post' action='/checkout'><input type='hidden' name='product' "
            f"value='{p['id']}'><button>Buy</button></form>"
        )
        self._send(200, page(html.escape(p["name"]), body))

    def _login(self, form: dict[str, str]) -> None:
        email, password = form.get("email", ""), form.get("password", "")
        if USERS.get(email) == password:
            self._json(200, {"ok": True})
        else:
            self._json(401, {"ok": False, "error": "wrong email or password"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _dispatch


LOGIN_FORM = (
    "<h1>Sign in</h1><form method='post' action='/login'>"
    "<label>Email <input name='email' type='email'></label>"
    "<label>Password <input name='password' type='password'></label>"
    "<button>Sign in</button></form>"
)


class StatsHandler(BaseHTTPRequestHandler):
    server_version = "koala-goods-stats/0"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, obj: object) -> None:
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/stats":
            self._send(200, STATS.snapshot())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path == "/stats/reset":
            STATS.reset()
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})


def main() -> None:
    host = os.environ.get("SHOP_HOST", "0.0.0.0")  # noqa: S104 - container network only
    shop = ThreadingHTTPServer((host, int(os.environ.get("SHOP_PORT", "8080"))), ShopHandler)
    stats_port = int(os.environ.get("SHOP_STATS_PORT", "8081"))
    stats = ThreadingHTTPServer((host, stats_port), StatsHandler)
    threading.Thread(target=stats.serve_forever, daemon=True).start()
    shop.serve_forever()


if __name__ == "__main__":
    main()
