# SPDX-License-Identifier: Apache-2.0
"""Review UI: auth, CSRF, labelling, sampling, allowlist, retention, audit."""

from __future__ import annotations

import json
import re
import time

import fakeredis
import pytest
from fastapi.testclient import TestClient

from merlon_review import allowlist as al
from merlon_review import sampling
from merlon_review.app import Settings, create_app
from merlon_review.ingest import ingest, ingest_stream
from merlon_review.store import Store

PASSWORD = "correct horse battery staple"  # noqa: S105


def event(rid="req-1", risk=50, p=None, route="/api/login"):
    e = {
        "ts": "2026-12-11T00:00:00Z",
        "requestId": rid,
        "route": route,
        "profile": "login",
        "mode": "monitor",
        "t1": {"risk": risk},
        "policy": {"action": "allow"},
    }
    if p is not None:
        e["t2"] = {"status": "ok", "pMalicious": p}
    return e


@pytest.fixture
def env(tmp_path):
    store = Store(tmp_path / "r.db")
    redis = fakeredis.FakeRedis()
    app = create_app(Settings(password=PASSWORD, https_only=False), store=store, redis=redis)
    return TestClient(app, follow_redirects=False), store, redis


def login(client):
    r = client.post("/login", data={"password": PASSWORD})
    assert r.status_code == 303
    page = client.get("/overview")
    return re.search(r'"x-csrf-token": "([^"]+)"', page.text).group(1)


def test_requires_login(env):
    client, _, _ = env
    r = client.get("/")
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert client.get("/items/x").status_code == 303


def test_wrong_password_then_lockout(env):
    client, store, _ = env
    for _ in range(5):
        assert client.post("/login", data={"password": "nope"}).status_code == 200
    assert client.post("/login", data={"password": PASSWORD}).status_code == 429
    assert any(r["action"] == "login_failed" for r in store.audit_log())


def test_empty_password_refused(tmp_path):
    with pytest.raises(ValueError):
        create_app(Settings(password="", db_path=str(tmp_path / "x.db")))


def test_label_requires_csrf_and_valid_values(env):
    client, store, _ = env
    store.add_item(event(), ["random"], context="method: GET\npath: /x")
    token = login(client)
    body = {"malicious": "yes", "category": "sqli", "severity": "3"}
    assert client.post("/items/req-1/label", data=body).status_code == 403
    assert (
        client.post("/items/req-1/label", data=body, headers={"x-csrf-token": "x"}).status_code
        == 403
    )
    h = {"x-csrf-token": token}
    assert (
        client.post("/items/req-1/label", data={**body, "category": "none"}, headers=h).status_code
        == 400
    )
    assert (
        client.post("/items/req-1/label", data={**body, "severity": "9"}, headers=h).status_code
        == 400
    )
    assert (
        client.post("/items/req-1/label", data={**body, "category": "bogus"}, headers=h).status_code
        == 400
    )
    assert client.post("/items/req-1/label", data=body, headers=h).status_code == 200
    assert store.get("req-1")["status"] == "labelled"
    assert store.get("req-1")["l_cat"] == "sqli"


def test_benign_label_normalises_category_and_severity(env):
    client, store, _ = env
    store.add_item(event(), ["random"], context="ctx")
    token = login(client)
    client.post(
        "/items/req-1/label",
        data={"malicious": "no", "category": "sqli", "severity": "4"},
        headers={"x-csrf-token": token},
    )
    got = store.get("req-1")
    assert (got["l_mal"], got["l_cat"], got["l_sev"]) == (0, "none", 1)


def test_context_is_html_escaped(env):
    client, store, _ = env
    store.add_item(event(), ["random"], context="q=<script>alert(1)</script>")
    login(client)
    html = client.get("/items/req-1").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_every_request_is_audited(env):
    client, store, _ = env
    client.get("/login")
    login(client)
    client.get("/audit")
    actions = [r["action"] for r in store.audit_log()]
    assert "GET /login" in actions
    assert "login" in actions
    assert "GET /audit" in actions


def test_security_headers(env):
    client, _, _ = env
    r = client.get("/login")
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_sampling_rules():
    assert "disagreement" in sampling.reasons(event(risk=90, p=0.05))
    assert "disagreement" in sampling.reasons(event(risk=5, p=0.95))
    assert "low_confidence" in sampling.reasons(event(risk=50, p=0.5))
    assert sampling.reasons(event(risk=50, p=0.97)) == [] or sampling.reasons(
        event(risk=50, p=0.97)
    ) == ["random"]
    picked = sum("random" in sampling.reasons(event(rid=f"r{i}")) for i in range(20000))
    assert 100 < picked < 320  # about 1%


def test_ingest_queues_only_sampled_events(env, tmp_path):
    _, store, _ = env
    log = tmp_path / "events.jsonl"
    lines = [event("a", risk=95, p=0.01), event("b", risk=50, p=0.99), "not json", "{}"]
    log.write_text("\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines))
    out = ingest(store, log)
    assert out["seen"] == 2
    ids = {i["request_id"] for i in store.list()}
    assert "a" in ids


def test_lookup_and_allowlist_flow(env):
    client, store, redis = env
    redis.set(al.REF_PREFIX + "ref-9", json.dumps({"ip": "203.0.113.7", "route": "/api/login"}))
    store.add_item(event("ref-9"), ["random"])
    token = login(client)
    h = {"x-csrf-token": token}
    r = client.post("/lookup", data={"reference": "ref-9"}, headers=h)
    assert "203.0.113.7" in r.text
    assert "appeal" in store.get("ref-9")["reasons"]
    r = client.post("/allowlist/add", data={"reference": "ref-9", "minutes": 30}, headers=h)
    assert r.status_code == 303
    entries = al.active(redis)
    assert entries[0]["ip"] == "203.0.113.7"
    assert 29 * 60 < entries[0]["expires"] - time.time() <= 30 * 60
    assert "203.0.113.7" in client.get("/allowlist").text
    client.post("/allowlist/remove", data={"ip": "203.0.113.7", "route": "/api/login"}, headers=h)
    assert al.active(redis) == []


def test_allowlist_unknown_reference_and_csrf(env):
    client, _, _ = env
    token = login(client)
    assert client.post("/allowlist/add", data={"reference": "nope"}).status_code == 403
    r = client.post("/allowlist/add", data={"reference": "nope"}, headers={"x-csrf-token": token})
    assert r.status_code == 404


def test_allowlist_ttl_is_capped_and_expired_entries_are_trimmed():
    r = fakeredis.FakeRedis()
    r.set(al.REF_PREFIX + "x", json.dumps({"ip": "1.2.3.4", "route": "/a"}))
    got = al.add(r, "x", 10**9, now=1000.0)
    assert got["expires"] == 1000.0 + al.MAX_TTL_SECS
    assert al.add(r, "x", 1, now=1000.0)["expires"] == 1060.0  # floor of one minute
    assert al.active(r, now=2000.0) == []
    assert r.zcard(al.ALLOWLIST_KEY) == 0


def test_corrupt_reference_record_is_ignored():
    r = fakeredis.FakeRedis()
    r.set(al.REF_PREFIX + "bad", "{not json")
    assert al.lookup(r, "bad") is None
    assert al.add(r, "bad", 60) is None


def test_retention(tmp_path):
    store = Store(tmp_path / "r.db")
    now = time.time()
    store.add_item(event("old"), ["random"], context="c", now=now - 31 * 86400)
    store.add_item(event("new"), ["random"], context="c", now=now)
    store.label("old", malicious=True, category="xss", severity=2, reviewer="admin")
    out = store.purge(now)
    assert out == {"items": 1, "labels": 0}  # the label (12 months) outlives the queue entry
    assert store.get("old") is None
    assert store.get("new") is not None
    assert store.purge(now + 366 * 86400)["labels"] == 1


def test_export_labels_hmacs_ids_and_skips_contextless(tmp_path):
    store = Store(tmp_path / "r.db")
    store.add_item(event("with"), ["random"], context="state text")
    store.add_item(event("without"), ["random"], context=None)
    for rid in ("with", "without"):
        store.label(rid, malicious=True, category="xss", severity=3, reviewer="admin")
    out = tmp_path / "labels.jsonl"
    assert store.export_labels(out, b"k1") == 1
    row = json.loads(out.read_text())
    assert row["state"] == "state text"
    assert "with" not in row["id"]
    store.export_labels(tmp_path / "b.jsonl", b"k2")
    assert json.loads((tmp_path / "b.jsonl").read_text())["id"] != row["id"]


# ---- pagination, downloads, overview ------------------------------------------------


def fill(store, n, reasons=("random",), now=1_000_000.0):
    for i in range(n):
        store.add_item(event(f"bulk-{i:04d}"), list(reasons), now=now + i)


def test_queue_is_paginated_and_clamps(env):
    client, store, _ = env
    fill(store, 120)
    login(client)
    first = client.get("/queue?per=50").text
    assert first.count('href="/items/bulk-') == 50
    assert "1&ndash;50 of 120" in first
    assert "Page 1 of 3" in first
    last = client.get("/queue?per=50&page=3").text
    assert last.count('href="/items/bulk-') == 20
    assert "101&ndash;120 of 120" in last
    assert "Page 3 of 3" in client.get("/queue?per=50&page=99").text, "past the end clamps"
    assert client.get("/queue?per=7").status_code == 400
    assert client.get("/queue?page=0").status_code == 422


def test_reason_filter_is_exact_past_the_old_500_row_cap(env):
    client, store, _ = env
    store.add_item(event("old-appeal"), ["appeal"], now=1.0)  # the oldest item
    fill(store, 700)
    login(client)
    page = client.get("/queue?reason=appeal").text
    assert "old-appeal" in page
    assert "1&ndash;1 of 1" in page


def test_queue_csv_download(env):
    client, store, _ = env
    store.add_item(
        event("=HYPERLINK(1)", p=0.8, route="=cmd|' /C calc'!A0"),
        ["disagreement", "low_confidence"],
        context="SECRET-MASKED-CONTEXT",
    )
    login(client)
    r = client.get("/export/queue.csv?status=pending")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    lines = r.text.splitlines()
    assert lines[0].startswith("request_id,ts,route,profile,status,reasons,t1_risk")
    assert "SECRET-MASKED-CONTEXT" not in r.text
    assert "'=HYPERLINK(1)" in r.text and "'=cmd" in r.text, "formula cells are neutralised"
    assert "disagreement;low_confidence" in r.text
    assert any(a["action"] == "export_queue" for a in store.audit_log())


def test_queue_jsonl_context_is_opt_in(env):
    client, store, _ = env
    store.add_item(event("req-1", p=0.9), ["random"], context="SECRET-MASKED-CONTEXT")
    login(client)
    plain = client.get("/export/queue.jsonl?status=pending")
    assert plain.status_code == 200
    assert "SECRET-MASKED-CONTEXT" not in plain.text
    assert json.loads(plain.text.splitlines()[0])["requestId"] == "req-1"
    full = client.get("/export/queue.jsonl?status=pending&context=true")
    assert json.loads(full.text.splitlines()[0])["context"] == "SECRET-MASKED-CONTEXT"
    detail = [a["detail"] for a in store.audit_log() if a["action"] == "export_queue"]
    assert any("context=True" in d for d in detail), "asking for the context is audited"
    assert client.get("/export/queue.csv?context=true").status_code == 400


def test_queue_download_streams_every_row_not_one_page(env):
    client, store, _ = env
    fill(store, 130)
    login(client)
    body = client.get("/export/queue.csv?status=pending").text
    assert len(body.splitlines()) == 131


def test_audit_is_paginated_and_downloadable(env):
    client, store, _ = env
    for i in range(80):
        store.audit("admin", f"thing-{i}")
    login(client)
    page = client.get("/audit?per=25&page=2").text
    assert "Page 2 of" in page
    r = client.get("/export/audit.csv")
    assert r.status_code == 200
    assert r.text.splitlines()[0] == "id,at_unix,actor,action,target,detail"
    assert len(r.text.splitlines()) > 80
    assert any(a["action"] == "export_audit" for a in store.audit_log())


def test_label_export_needs_post_csrf_and_a_key(tmp_path):
    store = Store(tmp_path / "r.db")
    store.add_item(event("req-1"), ["random"], context="state-text")
    store.label("req-1", malicious=True, category="sqli", severity=3, reviewer="admin")
    keyed = create_app(
        Settings(password=PASSWORD, https_only=False, hmac_key="k" * 16), store=store
    )
    client = TestClient(keyed, follow_redirects=False)
    csrf = login(client)
    assert client.get("/export/labels.jsonl").status_code == 405, "GET must not download labels"
    assert client.post("/export/labels.jsonl", data={"csrf": "bad"}).status_code == 403
    r = client.post("/export/labels.jsonl", data={"csrf": csrf})
    assert r.status_code == 200
    rec = json.loads(r.text.splitlines()[0])
    assert rec["state"] == "state-text" and rec["category"] == "sqli"
    assert rec["id"].startswith("review-") and "req-1" not in r.text, "ids are HMAC'd"
    assert any(a["action"] == "export_labels" for a in store.audit_log())

    unkeyed = TestClient(
        create_app(Settings(password=PASSWORD, https_only=False), store=store),
        follow_redirects=False,
    )
    csrf = login(unkeyed)
    assert unkeyed.post("/export/labels.jsonl", data={"csrf": csrf}).status_code == 503


def test_downloads_require_login(env):
    client, _, _ = env
    for path in ("/export/queue.csv", "/export/queue.jsonl", "/export/audit.csv", "/overview"):
        assert client.get(path).status_code == 303, path
    assert client.post("/export/labels.jsonl").status_code in (403, 303)


def test_overview_numbers(env):
    client, store, _ = env
    now = time.time()
    flagged_attack = event("a", p=0.9)
    flagged_attack["policy"]["action"] = "block"
    flagged_benign = event("b", p=0.8)
    flagged_benign["policy"]["action"] = "challenge"
    quiet_attack = event("c", p=0.1)
    for e, why in (
        (flagged_attack, "disagreement"),
        (flagged_benign, "random"),
        (quiet_attack, "appeal"),
    ):
        store.add_item(e, [why], context="s", now=now - 3600)
    store.add_item(event("d", p=0.5), ["low_confidence"], now=now - 86400 * 3)
    store.label("a", malicious=True, category="sqli", severity=3, reviewer="admin")
    store.label("b", malicious=False, category="none", severity=1, reviewer="admin")
    store.label("c", malicious=True, category="xss", severity=2, reviewer="admin")
    s = store.stats(now)
    assert s["status"] == {"pending": 1, "labelled": 3, "skipped": 0}
    assert s["model"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 0}
    assert s["model_precision"] == 0.5
    assert (s["acted_total"], s["acted_benign"]) == (2, 1), "block + challenge, one was benign"
    assert s["categories"] == {"sqli": 1, "xss": 1}
    assert s["reasons"] == {"low_confidence": 1}
    assert s["per_day"][-1] == 3 and s["per_day"][-4] == 1
    login(client)
    html = client.get("/overview").text
    assert "Model against reviewers" in html and "50%" in html
    assert 'href="/export/audit.csv"' in html


def test_login_lands_on_the_overview(env):
    client, _, _ = env
    r = client.post("/login", data={"password": PASSWORD})
    assert (r.status_code, r.headers["location"]) == (303, "/overview")
    assert "Overview" in client.get("/overview").text


def test_root_redirects_and_old_queue_links_still_work(env):
    client, store, _ = env
    store.add_item(event("req-1"), ["random"])
    login(client)
    r = client.get("/")
    assert (r.status_code, r.headers["location"]) == (303, "/overview")
    r = client.get("/?status=labelled&reason=appeal")
    assert (r.status_code, r.headers["location"]) == (303, "/queue?status=labelled&reason=appeal")
    assert "req-1" in client.get("/queue").text
    assert 'href="/queue"' in client.get("/overview").text
    assert 'href="/queue"' in client.get("/items/req-1").text, "the back link"


def _xadd(redis, ev):
    redis.xadd("merlon:events", {"event": ev if isinstance(ev, str) else json.dumps(ev)})


def test_ingest_stream_resumes_after_the_last_event(env):
    _, store, redis = env
    _xadd(redis, event("s1", risk=95, p=0.01))
    _xadd(redis, "not json")
    _xadd(redis, event("s2", risk=50, p=0.99))
    out = ingest_stream(store, redis)
    assert out["seen"] == 2
    ids = {i["request_id"] for i in store.list()}
    assert "s1" in ids and "s2" not in ids  # s2 matches no sampling rule
    # Nothing new: nothing read twice.
    assert ingest_stream(store, redis) == {"seen": 0, "queued": 0}
    _xadd(redis, event("s3", risk=5, p=0.95))
    out = ingest_stream(store, redis)
    assert out["seen"] == 1
    assert "s3" in {i["request_id"] for i in store.list()}


def test_ingest_stream_keeps_its_place_across_restarts(tmp_path):
    redis = fakeredis.FakeRedis()
    db = tmp_path / "r.db"
    _xadd(redis, event("a", risk=95, p=0.01))
    assert ingest_stream(Store(db), redis)["seen"] == 1
    _xadd(redis, event("b", risk=95, p=0.01))
    assert ingest_stream(Store(db), redis)["seen"] == 1  # a new process reads only "b"


def test_ingest_stream_reads_in_batches(env):
    _, store, redis = env
    for i in range(25):
        _xadd(redis, event(f"x{i}", risk=95, p=0.01))
    assert ingest_stream(store, redis, batch=10)["seen"] == 25


def test_overview_stats_are_cached_and_cleared_by_changes(tmp_path, monkeypatch):
    store = Store(tmp_path / "s.db")
    calls = []
    real = store._compute_stats
    monkeypatch.setattr(store, "_compute_stats", lambda *a: calls.append(a) or real(*a))
    assert store.stats()["total"] == 0
    assert store.stats()["total"] == 0
    assert len(calls) == 1, "the second call reuses the first"
    store.add_item(event("c1", risk=95, p=0.01), ["random"])
    assert store.stats()["total"] == 1, "a new item clears the cache"
    store.label("c1", malicious=False, category="none", severity=1, reviewer="t")
    assert store.stats()["status"]["labelled"] == 1, "a label clears it"
    store.skip("c1")
    assert store.stats()["status"]["skipped"] == 1, "so does a skip"
    n = len(calls)
    store.audit("t", "view")
    store.stats()
    assert len(calls) == n, "page views (audit rows) do not"


def test_overview_stats_expire_and_an_explicit_time_bypasses_the_cache(tmp_path, monkeypatch):
    store = Store(tmp_path / "s.db")
    store.stats()
    # another process (the ingest container) writes: only the TTL makes it visible
    other = Store(tmp_path / "s.db")
    other.add_item(event("c2", risk=95, p=0.01), ["random"])
    assert store.stats()["total"] == 0
    assert store.stats(now=time.time())["total"] == 1, "an explicit now always recomputes"
    clock = [time.monotonic()]
    monkeypatch.setattr("merlon_review.store.time.monotonic", lambda: clock[0] + 31)
    assert store.stats()["total"] == 1, "after the TTL it is fresh again"


def _css_vars(block: str) -> dict[str, str]:
    return dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", block))


def test_light_theme_defines_every_colour_the_dark_theme_does_in_both_places():
    from pathlib import Path

    import merlon_review

    css = (Path(merlon_review.__file__).parent / "static" / "review.css").read_text()
    dark = _css_vars(css.split(":root[data-theme")[0])
    forced = _css_vars(css.split(':root[data-theme="light"]')[1].split("@media")[0])
    system = _css_vars(css.split("@media (prefers-color-scheme: light)")[1].split("* {")[0])
    colours = set(dark) - {"--radius", "--mono"}
    assert colours <= set(forced), f"missing in the light theme: {colours - set(forced)}"
    assert forced == system, "the forced and the system-driven light palettes must be identical"
    assert "color-scheme: light" in css.split(':root[data-theme="light"]')[1]


def test_theme_switch_is_in_every_page_and_needs_no_inline_script(env):
    client, _, _ = env
    login_page = client.get("/login")
    assert 'id="theme-toggle"' in login_page.text, "available before logging in"
    assert '<script src="/static/theme.js"></script>' in login_page.text
    token = login(client)
    for path in ("/overview", "/queue"):
        page = client.get(path)
        assert 'id="theme-toggle"' in page.text
        # the CSP only allows scripts from this origin, so nothing may be inline
        assert not re.search(r"<script(?![^>]*\bsrc=)", page.text), path
    js = client.get("/static/theme.js")
    assert js.status_code == 200 and "localStorage" in js.text
    assert token


def test_purge_runs_once_a_day_and_remembers_it(tmp_path):
    from merlon_review.ingest import PURGE_EVERY_SECS, purge_if_due

    db = tmp_path / "p.db"
    store = Store(db)
    day = 86400
    old, fresh = 1_000_000.0, 1_000_000.0 + 40 * day
    store.add_item(event("old", risk=95, p=0.01), ["random"], now=old)
    store.add_item(event("fresh", risk=95, p=0.01), ["random"], now=fresh)
    out = purge_if_due(store, now=fresh + 1)
    assert out == {"items": 1, "labels": 0}, "the 40-day-old item goes, the new one stays"
    assert store.get("old") is None and store.get("fresh") is not None
    assert purge_if_due(store, now=fresh + 3600) is None, "not due again within a day"
    assert purge_if_due(Store(db), now=fresh + 3600) is None, "a restart does not repeat it"
    assert purge_if_due(store, now=fresh + 1 + PURGE_EVERY_SECS) == {"items": 0, "labels": 0}
