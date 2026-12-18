# SPDX-License-Identifier: Apache-2.0
"""CSIC parsing and synthetic traffic generation."""

from __future__ import annotations

import json
from collections import Counter

from merlon_train import synthetic
from merlon_train.data import csic_category, parse_raw_http

RAW_GET = (
    "GET /tienda1/publico/autenticar.jsp?login=kenkel&pwd=%20 HTTP/1.1\\nUser-Agent: Konqueror\\n"
    "Host: localhost:8080\\nCookie: JSESSIONID=ABC\\nConnection: close"
)
RAW_POST = (
    "POST /tienda1/publico/vaciar.jsp HTTP/1.1\\nUser-Agent: Konqueror\\nContent-Type: "
    "application/x-www-form-urlencoded\\nContent-Length: 17\nB2=Vaciar+carrito"
)


def test_parse_get_with_escaped_newlines() -> None:
    r = parse_raw_http(RAW_GET)
    assert r["method"] == "GET"
    assert r["target"] == "/tienda1/publico/autenticar.jsp?login=kenkel&pwd=%20"
    assert ["host", "localhost:8080"] in r["headers"]
    assert r["body"] == ""


def test_parse_post_body_follows_the_last_header() -> None:
    r = parse_raw_http(RAW_POST)
    assert r["method"] == "POST" and r["target"] == "/tienda1/publico/vaciar.jsp"
    assert r["body"] == "B2=Vaciar+carrito"
    assert ["content-length", "17"] in r["headers"]


def test_csic_category_is_conservative() -> None:
    def cat(target: str, body: str = "") -> str | None:
        return csic_category({"target": target, "body": body})

    assert cat("/a?id=1%20UNION%20SELECT%20password%20FROM%20users") == "sqli"
    assert cat("/a?q=%3Cscript%3Ealert(1)%3C/script%3E") == "xss"
    assert cat("/a?f=../../etc/passwd") == "path_traversal"
    # Unknown stays unknown: no guessing.
    assert cat("/tienda1/publico/productos.jsp.inc") is None
    assert cat("/a?login=kenkel&pwd=%20") is None


def test_generation_is_deterministic_and_labelled() -> None:
    a = [r.to_json() for r in synthetic.generate(300, split="train", seed=1)]
    b = [r.to_json() for r in synthetic.generate(300, split="train", seed=1)]
    assert a == b
    rows = [json.loads(x) for x in a]
    cats = Counter(r["category"] for r in rows)
    assert set(cats) <= set(synthetic.CATEGORIES) and cats["none"] > 80
    for r in rows:
        assert (r["malicious"] == 0) == (r["category"] == "none")
        assert r["severity"] is not None and 1 <= r["severity"] <= 5
        assert r["request"]["method"] in {"GET", "POST"}


def test_train_and_test_payload_pools_are_disjoint() -> None:
    def idxs(split: str) -> set[tuple[str, int]]:
        out = set()
        for r in synthetic.generate(2000, split=split, seed=3):
            if r.malicious and "payload_idx" in r.meta:
                out.add((r.category, r.meta["payload_idx"]))
        return out

    train, test = idxs("train"), idxs("test")
    assert train and test and not (train & test)


def test_behavioural_attacks_carry_their_signal() -> None:
    rows = list(synthetic.generate(1500, split="train", seed=5))
    stuffing = [r for r in rows if r.category == "credential_stuffing"]
    benign_logins = [
        r
        for r in rows
        if not r.malicious
        and r.request["method"] == "POST"
        and r.request["target"] in synthetic._LOGIN_PATHS
    ]
    assert stuffing and benign_logins
    assert min(r.request["rate"]["failed_auth_15m"] for r in stuffing) >= 15
    assert max(r.request["rate"]["failed_auth_15m"] for r in benign_logins) <= 3


def test_normal_sign_ins_look_like_credential_stuffing_except_for_rates() -> None:
    """ADR 0033: sign-in shape (path, encoding, browser) must not predict the label."""
    rows = list(synthetic.generate(6000, split="train", seed=11))
    stuffing = [r for r in rows if r.category == "credential_stuffing"]
    benign = [r for r in rows if not r.malicious and r.request["target"] in synthetic._LOGIN_PATHS]
    assert len(benign) > len(stuffing), "sign-ins in training should be mostly normal"

    def ctype(r):
        return dict(r.request["headers"])["content-type"]

    for group in (benign, stuffing):
        assert {r.request["target"] for r in group} == set(synthetic._LOGIN_PATHS)
        assert {ctype(r) for r in group} == {
            "application/json",
            "application/x-www-form-urlencoded",
        }
    # Normal sign-ins on a busy site: the route counter overlaps with stuffing's.
    assert max(r.request["rate"]["route_per_min"] for r in benign) > 300


def test_browser_identities_vary_and_avoid_the_test_set_versions() -> None:
    import random

    rng = random.Random(3)  # noqa: S311 - seeded on purpose
    uas = {synthetic._browser_ua(rng) for _ in range(3000)}
    assert len(uas) > 500
    assert any("Linux" in u and "Firefox" in u for u in uas)
    # merlon_train.browser_eval uses Chrome/Edge 152, Firefox 148 and iOS 19: never in training.
    assert not any(v in u for u in uas for v in ("Chrome/152", "Firefox/148", "OS 19_"))


def test_injection_through_sign_in_forms() -> None:
    rows = list(synthetic.generate(6000, split="train", seed=12))
    hits = [
        r
        for r in rows
        if r.malicious
        and r.category in ("sqli", "xss")
        and r.request["target"] in synthetic._LOGIN_PATHS
    ]
    assert hits


def test_benign_values_carry_the_punctuation_people_type() -> None:
    """ADR 0034: "bags < $100", "pour-over" or "wool / merino" must not read as attacks."""
    import random

    rng = random.Random(8)  # noqa: S311 - seeded on purpose
    values = [synthetic._benign_value(rng) for _ in range(4000)]
    for ch in "<>$/-&\"(:%#;'":
        assert any(ch in v for v in values), ch
    assert sum(any(c in v for c in "<$&/") for v in values) > 120


def test_rate_counters_mark_only_behavioural_attacks() -> None:
    """ADR 0034: payload attacks share normal requests' counters, busy pages overlap scraping's
    route counter, and only the per-address rate marks scraping."""
    rows = list(synthetic.generate(12000, split="train", seed=13))

    def ordinary(r) -> bool:
        return r.request["route"] not in synthetic._LOGIN_PATHS

    payload_cats = {"sqli", "xss", "rce", "path_traversal", "ssrf", "business_logic"}
    benign = [r for r in rows if not r.malicious and ordinary(r)]
    payload = [r for r in rows if r.category in payload_cats and ordinary(r)]
    scraping = [r for r in rows if r.category == "scraping"]

    def values(group, key):
        return [r.request["rate"].get(key, 0) for r in group]

    def busy_share(group):
        return sum(v > 120 for v in values(group, "route_per_min")) / len(group)

    assert max(values(benign, "route_per_min")) > 2000
    assert min(values(scraping, "route_per_min")) < max(values(benign, "route_per_min"))
    assert min(values(scraping, "ip_per_min")) > max(values(benign, "ip_per_min"))
    assert max(values(payload, "ip_per_min")) == max(values(benign, "ip_per_min")) == 30
    assert abs(busy_share(payload) - busy_share(benign)) < 0.05


def test_a_clean_build_drops_what_the_audit_fails(tmp_path, monkeypatch, fake_render) -> None:
    """ADR 0036: broken parses, attack copies of normal rows and attacks that show nothing go,
    before and after augmentation; CSIC is split by state; counts land in clean.json."""
    from merlon_train import audit, data

    def csic(files):
        base = {"severity": None, "source": "csic", "split": "test"}
        yield {**base, "request": parse_raw_http(RAW_GET), "malicious": 0, "category": "none"}
        yield {**base, "request": parse_raw_http(RAW_GET), "malicious": 1, "category": None}
        broken = {"method": "ERRORMSG=','0');WAITFOR", "target": "/", "headers": [], "body": ""}
        yield {**base, "request": broken, "malicious": 1, "category": "sqli"}
        attack = parse_raw_http(RAW_GET.replace("login=kenkel", "login=%27%20OR%201%3D1--"))
        yield {**base, "request": attack, "malicious": 1, "category": "sqli"}
        for i in range(40):
            req = parse_raw_http(RAW_GET.replace("kenkel", f"user{i}"))
            yield {**base, "request": req, "malicious": 0, "category": "none"}

    monkeypatch.setattr(data, "fetch_csic", lambda d: {})
    monkeypatch.setattr(data, "csic_rows", csic)
    out = tmp_path / "corpus"
    counts = data.build_corpus(
        out,
        tmp_path / "csic",
        synthetic_train=300,
        synthetic_val=30,
        synthetic_test=60,
        clean=True,
        clients=(200, 20, 40),
        augment_rate=0.3,
    )
    report = json.loads((out / "clean.json").read_text())
    assert report["rows"] == counts
    dropped = Counter()
    for split in report["build"]["csic"].values():
        dropped.update(split)
    assert dropped["not a request"] == 1 and dropped["copy of a normal row"] == 1
    rows = audit.load_corpus(out)
    sources = {r["source"] for r in rows}
    assert {"csic", "synthetic", "clients", "synthetic+adv"} <= sources
    assert {r["split"] for r in rows if r["source"] == "csic"} != {"test"}, "split by state"
    assert all(r["evidence"] is not None for r in rows if r["label"])
    twins = audit.check_twins(rows)
    assert twins["contradicted_train_rows"] == {} and twins["rate_only_twins"] == {}
    assert all(v["in_train"] == 0 for by in twins["leaks"].values() for v in by.values())
    assert audit.check_visibility(rows)["failed"] == []
