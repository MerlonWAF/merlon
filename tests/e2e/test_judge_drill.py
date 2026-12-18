# SPDX-License-Identifier: Apache-2.0
"""Kill-the-judge drill (M6): Tier 2 is live, the judge is stopped mid-run, traffic must go on.

Run it with `make e2e-judge`. That starts the stack with deploy/docker-compose.judge.yml
(a stub judge container, Tier 2 live), runs this file with MERLON_E2E_JUDGE=1, and tears down.

The route /api/login is sensitive, so every request there goes to Tier 2. Its failure mode is
`challenge`. The stack runs in monitor mode, so the action is decided and logged, never enforced.
"""

import json
import os
import subprocess
import time
import urllib.request

import pytest

PROXY = os.environ.get("MERLON_E2E_URL")
ADMIN = os.environ.get("MERLON_E2E_ADMIN_URL", "http://localhost:9090")
FILES = ["-f", "deploy/docker-compose.yml", "-f", "deploy/docker-compose.judge.yml"]
ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

pytestmark = pytest.mark.skipif(
    not (PROXY and os.environ.get("MERLON_E2E_JUDGE")), reason="MERLON_E2E_JUDGE not set"
)


def compose(*args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["docker", "compose", *FILES, *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        cwd=ROOT,
    ).stdout


def get(path: str) -> tuple[int, float]:
    started = time.monotonic()
    with urllib.request.urlopen(f"{PROXY}{path}", timeout=5) as r:  # noqa: S310
        r.read()
        return r.status, time.monotonic() - started


def events() -> list[dict]:
    raw = compose("exec", "-T", "redis", "redis-cli", "--raw", "XRANGE", "merlon:events", "-", "+")
    return [json.loads(ln) for ln in raw.splitlines() if ln.startswith("{")]


def wait_for(pred, seconds: float = 15.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = pred()
        if found:
            return found
        time.sleep(0.3)
    raise AssertionError("condition not met in time")


def t2_statuses() -> list[str]:
    return [e["t2"]["status"] for e in events() if e["route"] == "/api/login" and e.get("t2")]


def test_judge_killed_mid_run_falls_back_and_recovers() -> None:
    # 1. Judge up: sensitive-route requests get a Tier 2 answer.
    # (The first events can be lost while the proxy is still connecting to Valkey, so keep sending.)
    def judged() -> bool:
        assert get("/api/login?u=alice")[0] == 200
        return "ok" in t2_statuses()

    wait_for(judged, seconds=30)

    compose("stop", "judge")
    try:
        # 2. Judge killed: every request still completes, fast, with the Tier 1 fallback (P6).
        for _ in range(10):
            status, took = get("/api/login?u=bob")
            assert status == 200, "monitor mode never blocks"
            assert took < 2.0, f"a dead judge must not stall requests ({took:.2f}s)"
        assert get("/api/orders/1")[0] == 200, "routes that skip Tier 2 are unaffected"

        def fell_back() -> bool:
            return any(
                e["route"] == "/api/login"
                and e.get("t2", {}).get("status") == "unavailable"
                and e["policy"]["rule"] == "P6"
                and e["policy"]["action"] == "challenge"
                for e in events()
            )

        wait_for(fell_back)
        text = urllib.request.urlopen(f"{ADMIN}/metrics", timeout=5).read().decode()  # noqa: S310
        assert 'merlon_t2_calls_total{result="unavailable"' in text
        assert urllib.request.urlopen(f"{ADMIN}/healthz", timeout=5).status == 200  # noqa: S310
    finally:
        compose("start", "judge")

    # 3. Judge back: Tier 2 answers return without restarting the proxy.
    before = t2_statuses().count("ok")

    def recovered() -> bool:
        get("/api/login?u=carol")
        return t2_statuses().count("ok") > before

    wait_for(recovered, seconds=30)
