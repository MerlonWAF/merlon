# SPDX-License-Identifier: Apache-2.0
"""M0 end-to-end checks against a running docker compose stack.

Start the stack first:  docker compose up -d --build --wait
Then run:               cd python && uv run pytest ../tests/e2e

Skipped unless MERLON_E2E_URL is set (e.g. http://localhost:8080).
"""

import json
import os
import subprocess
import time
import urllib.request
from datetime import UTC, datetime

import pytest

PROXY = os.environ.get("MERLON_E2E_URL")
ADMIN = os.environ.get("MERLON_E2E_ADMIN_URL", "http://localhost:9090")

pytestmark = pytest.mark.skipif(not PROXY, reason="MERLON_E2E_URL not set")


def fetch(url: str, data: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data)  # noqa: S310 (fixed local URLs)
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        return resp.status, dict(resp.headers), resp.read()


def test_get_passes_through() -> None:
    status, _, body = fetch(f"{PROXY}/api/orders/42?expand=items")
    assert status == 200
    echo = json.loads(body)
    assert echo["app"] == "toyapp"
    assert echo["method"] == "GET"
    assert echo["path"] == "/api/orders/42?expand=items"


def test_post_body_passes_through() -> None:
    status, _, body = fetch(f"{PROXY}/api/login", data=b'{"user":"a","password":"b"}')
    assert status == 200
    echo = json.loads(body)
    assert echo["method"] == "POST"
    assert echo["bodyBytes"] == 27


def test_admin_endpoints() -> None:
    assert fetch(f"{ADMIN}/healthz")[0] == 200
    assert fetch(f"{ADMIN}/readyz")[0] == 200
    fetch(f"{PROXY}/api/login")
    status, headers, body = fetch(f"{ADMIN}/metrics")
    assert status == 200
    assert headers["Content-Type"].startswith("text/plain")
    text = body.decode()
    assert 'merlon_http_requests_total{route="/api/login",status="2xx"}' in text
    assert "merlon_build_info" in text


# ---- M1: inspection, events, degraded mode ------------------------------------------


def compose(*args: str) -> str:
    out = subprocess.run(  # noqa: S603
        ["docker", "compose", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return out.stdout


def stream_events() -> list[dict]:
    raw = compose("exec", "-T", "redis", "redis-cli", "--raw", "XRANGE", "merlon:events", "-", "+")
    return [json.loads(line) for line in raw.splitlines() if line.startswith("{")]


def wait_for(pred, seconds: float = 10.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = pred()
        if found:
            return found
        time.sleep(0.2)
    raise AssertionError("condition not met in time")


def test_attack_is_forwarded_in_monitor_mode_and_leaves_an_event() -> None:
    status, _, body = fetch(f"{PROXY}/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--")
    assert status == 200, "monitor mode never blocks"
    assert json.loads(body)["app"] == "toyapp"

    def attack_event() -> dict | None:
        for e in stream_events():
            if any(942_000 <= r < 943_000 for r in e["t1"]["crsRules"]):
                return e
        return None

    event = wait_for(attack_event)
    assert event["t1"]["hardRule"] == "crs_critical"
    assert event["mode"] == "monitor"
    assert "UNION" not in json.dumps(event), "events never carry request content"


def test_events_are_emitted_for_clean_requests_and_never_leak_secrets() -> None:
    marker = f"Zq9Secret{int(time.time())}"
    status, _, body = fetch(
        f"{PROXY}/api/login", data=f'{{"user":"bob","password":"{marker}"}}'.encode()
    )
    assert status == 200
    assert json.loads(body)["bodyBytes"] == len(f'{{"user":"bob","password":"{marker}"}}')
    wait_for(lambda: any(e["route"] == "/api/login" for e in stream_events()))
    raw_stream = compose(
        "exec", "-T", "redis", "redis-cli", "--raw", "XRANGE", "merlon:events", "-", "+"
    )
    assert marker not in raw_stream
    assert marker not in compose("logs", "merlon")


def test_redis_outage_degrades_but_does_not_stop_traffic() -> None:
    compose("stop", "redis")
    try:
        for _ in range(5):
            assert fetch(f"{PROXY}/api/orders/1")[0] == 200
        text = fetch(f"{ADMIN}/metrics")[2].decode()
        degraded = [ln for ln in text.splitlines() if ln.startswith("merlon_t1_degraded_total")]
        assert degraded and float(degraded[0].split()[-1]) >= 1, text
    finally:
        compose("start", "redis")
    # After Redis returns, requests are served normally.
    assert fetch(f"{PROXY}/api/orders/2")[0] == 200


def test_events_written_during_a_redis_outage_reach_the_stream_afterwards() -> None:
    """The stream sink keeps events while Valkey is away and sends them once it is back."""
    started = datetime.now(UTC)
    sent = 8

    def since_outage() -> list[dict]:
        try:
            events = stream_events()
        except subprocess.CalledProcessError:  # Valkey still starting
            return []
        return [e for e in events if datetime.fromisoformat(e["ts"]) >= started]

    compose("stop", "redis")
    try:
        for i in range(sent):
            assert fetch(f"{PROXY}/api/orders/{i}")[0] == 200
        time.sleep(1)  # the writer tries, fails and keeps the events
    finally:
        compose("start", "redis")

    def delivered() -> bool:
        fetch(f"{PROXY}/api/orders/99")  # a later write also flushes what was kept
        return len(since_outage()) >= sent

    wait_for(delivered, seconds=40)
