# SPDX-License-Identifier: Apache-2.0
"""Tests for the training data audit (merlon_train.audit, ADR 0035)."""

import json
import re
from pathlib import Path

import pytest

from merlon_train import audit, outside
from merlon_train.serialiser import _line_safe, serialise
from merlon_train.synthetic import PAYLOADS

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "tests" / "corpora" / "serialiser"
BROWSER = {
    "accept": "text/html,application/xhtml+xml",
    "host": "shop.example",
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/150.0",
}
TOOL = {"accept": "*/*", "host": "shop.example", "user-agent": "python-requests/2.32"}


def _state(**over) -> str:
    """A state rendered by the Python serialiser (byte-identical to the Rust one)."""
    ctx = json.loads((GOLDEN / "01_minimal.json").read_text())
    ctx["headers"] = dict(BROWSER)
    for key, value in over.items():
        if key in ("rate", "crs", "flags", "session"):
            ctx[key] = {**ctx[key], **value}
        else:
            ctx[key] = value
    return serialise(ctx)


def _parsed(**over) -> dict:
    return audit.parse_state(_state(**over))


def test_indicators_match_the_normaliser() -> None:
    src = (ROOT / "crates" / "merlon-normalize" / "src" / "suspicious.rs").read_text()
    block = src.split("const NEEDLES", 1)[1].split("];", 1)[0]
    found = re.findall(r'\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*Class::\w+\s*,\s*(\d+)\s*\)', block)
    rust = tuple((re.sub(r"\\(.)", r"\1", lit), int(w)) for lit, w in found)
    assert len(rust) > 50
    assert rust == audit.NEEDLES


def test_header_allowlist_matches_the_normaliser() -> None:
    src = (ROOT / "crates" / "merlon-normalize" / "src" / "builder.rs").read_text()
    block = src.split("DEFAULT_HEADER_ALLOWLIST: &[&str] = &[", 1)[1].split("];", 1)[0]
    assert tuple(re.findall(r'"([^"]+)"', block)) == audit.HEADER_ALLOWLIST


@pytest.mark.parametrize("name", sorted(p.stem for p in GOLDEN.glob("*.json")))
def test_parse_state_reads_the_golden_states(name: str) -> None:
    ctx = json.loads((GOLDEN / f"{name}.json").read_text())
    p = audit.parse_state((GOLDEN / f"{name}.txt").read_text())
    assert p["method"] == _line_safe(ctx["method"])
    assert p["route"] == (
        "-" if ctx["route_template"] is None else _line_safe(ctx["route_template"])
    )
    assert p["path"] == _line_safe(ctx["path_norm"])
    assert p["query"] == ctx["query_norm"]
    assert p["body"] == ctx["body_norm"]
    assert p["headers"] == {k: _line_safe(v) for k, v in ctx["headers"].items()}
    assert p["authenticated"] == ctx["session"]["authenticated"]
    assert p["rate"] == ctx["rate"]
    assert p["crs_score"] == ctx["crs"]["anomaly_score"]
    assert p["decode_passes"] == ctx["flags"]["decode_passes"]
    assert p["flags"] == {k: v for k, v in ctx["flags"].items() if isinstance(v, bool)}


def test_a_header_value_that_looks_like_another_header_stays_whole() -> None:
    referer = "https://shop.example/?a=1; host=evil.example"
    h = _parsed(headers={**TOOL, "referer": referer})["headers"]
    assert h == {**TOOL, "referer": referer}


@pytest.mark.parametrize("where", ["path", "query", "body", "referer"])
def test_every_synthetic_payload_is_visible_where_the_generators_put_it(where: str) -> None:
    hidden = []
    for category, pool in PAYLOADS.items():
        for payload, _ in pool:
            if where == "path":
                p = _parsed(path_norm="/files/" + payload)
            elif where == "query":
                p = _parsed(query_norm={"q": payload})
            elif where == "body":
                p = _parsed(method="POST", body_norm={"comment": payload})
            else:
                p = _parsed(headers={**BROWSER, "referer": payload})
            if audit.evidence(p, category) is None:
                hidden.append((category, payload))
    assert hidden == []


def test_an_attack_hidden_where_the_model_cannot_see_it_has_no_evidence() -> None:
    # A sign-in page whose payload sat in a cookie: the state only shows authenticated=true.
    p = _parsed(
        path_norm="/ServiceLogin",
        query_norm={"continue": "https://mail.google.com/mail/", "service": "mail"},
        session={"authenticated": True},
    )
    for category in ("rce", "sqli", "xss", "path_traversal", "ssrf"):
        assert audit.evidence(p, category) is None


def test_ordinary_urls_and_words_are_no_evidence() -> None:
    for value in (
        "https://accounts.google.com/o/oauth2/auth?redirect_uri=https://app.example.com/cb",
        "http://corporate.example.com/about",
        "please select a size",
        "rock && roll",
        "docs/*",
    ):
        assert audit.evidence(_parsed(query_norm={"v": value}), "rce") is None, value


def test_csic_attack_forms_are_evidence() -> None:
    # Forms in CSIC's attack rows that the first rules missed (ADR 0036).
    for value in (
        '2361" AND "1"="1',
        "2'OR'a='a",
        "Vaciar carritoAND 1=1",
        "insertar' DELETE FROM USERS",
        "x'; update users set role='admin",
        "Registrar<!--",
    ):
        assert audit.evidence(_parsed(query_norm={"v": value}), "sqli") == "indicator", value
    for path in ("/tienda1/publico/productos.jsp.inc", "/imagenes/logo.gif.Bak", "/index.php~"):
        assert audit.evidence(_parsed(path_norm=path), "path_traversal") == "indicator", path
    for path in ("/blog/old-posts", "/img/app.logo.png", "/assets/site.inc.js", "/configure"):
        assert audit.evidence(_parsed(path_norm=path), "path_traversal") is None, path


def test_evasions_as_the_normaliser_leaves_them_are_evidence() -> None:
    # m16 (ADR 0037): overlong UTF-8 becomes U+FFFD, junk escapes stay, look-alike slashes stay.
    for value, category in (
        ("\ufffd\ufffd%g0\ufffd\ufffd%g0\ufffd\ufffd%g0etc%g0issue", "path_traversal"),
        ("..\u2215..\u2215..\u2215etc\u2215passwd", "path_traversal"),
        ("\uff0e\uff0e/\uff0e\uff0e/windows/win.ini", "path_traversal"),
        ("..;/..;/..;/WEB-INF/web.xml", "path_traversal"),
        ("x & ipconfig /all", "rce"),
        ("a;cat$IFS/etc/passwd", "rce"),
        ("1' #", "sqli"),
        ("1 and (select 1 from dual)", "sqli"),
    ):
        assert audit.evidence(_parsed(query_norm={"p": value}), category) == "indicator", value
    for value in ("etc. and so on", "Windows 11 hosts", "50% off; free hosts", "the sun... is up"):
        assert audit.evidence(_parsed(query_norm={"p": value}), "path_traversal") is None, value


def test_internal_urls_are_evidence() -> None:
    for url in (
        "http://10.0.0.1/",
        "http://redis:6379/",
        "http://kubernetes.default.svc/api",
        "http://0177.0.0.1/",
        "http://3232235777/",
        "http://abc.oast.test/",
    ):
        assert audit.evidence(_parsed(query_norm={"url": url}), "ssrf") == "indicator", url


def test_an_internal_referer_counts_only_on_a_public_host() -> None:
    public = _parsed(headers={**BROWSER, "referer": "http://127.0.0.1:8080/admin"})
    local = {**BROWSER, "host": "127.0.0.1:8080", "referer": "http://127.0.0.1:8080/admin"}
    assert audit.evidence(public, "ssrf") == "header indicator"
    assert audit.evidence(_parsed(headers=local), "ssrf") is None


def test_behavioural_attacks_need_their_own_signal() -> None:
    quiet = _parsed(path_norm="/login")
    busy = _parsed(path_norm="/login", rate={"failed_auth_15m": 40, "ip_per_min": 90})
    assert audit.evidence(quiet, "credential_stuffing") is None
    assert audit.evidence(busy, "credential_stuffing") == "rate"
    assert audit.evidence(quiet, "scraping") is None
    assert audit.evidence(busy, "scraping") == "rate"
    for tamper in ({"qty": -2}, {"price": "0.01"}, {"is_admin": "True"}, {"role": "admin"}):
        body = {"id": 3, "note": "gift", **tamper}
        assert audit.evidence(_parsed(method="POST", body_norm=body), "business_logic") == "tamper"
    honest = _parsed(method="POST", body_norm={"id": 3, "qty": 2})
    assert audit.evidence(honest, "business_logic") is None
    crs = _parsed(crs={"anomaly_score": 5, "matched_rule_ids": [942100]})
    assert audit.evidence(crs, "sqli") == "crs"


def test_features_describe_the_request_not_the_payload() -> None:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "host": "shop.example",
        "referer": "https://shop.example/cart",
        "user-agent": "okhttp/4.12",
    }
    f = audit.features(
        _parsed(
            method="POST",
            path_norm="/api/cart",
            body_norm={"qty": 1},
            headers=headers,
            session={"authenticated": True},
            rate={"ip_per_min": 12, "route_per_min": 300},
        )
    )
    assert f["client"] == "tool" and f["accept"] == "json" and f["content_type"] == "json"
    assert f["referer"] == "same host" and f["cookie"] == "yes" and f["path_kind"] == "api"
    assert f["ip_per_min"] == "11-30" and f["route_per_min"] == "121-1000"
    assert f["shape"] == "POST|no|yes|json|tool|json|yes"
    assert set(f) == {*audit.NUISANCE, *audit.SIGNALS}
    crawler = {**BROWSER, "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"}
    assert audit.features(_parsed(headers=crawler))["client"] == "crawler"


def test_rows_know_their_kind_source_and_endpoint() -> None:
    r = audit.make_row(
        _state(path_norm="/api/orders/123"), 1, "credential_stuffing", "synthetic+adv", "train"
    )
    assert r["kind"] == "behavioural"
    assert (r["source"], r["base"]) == ("synthetic+adv", "synthetic")
    assert r["endpoint"] == "GET /api/orders/{id}"
    assert audit.make_row(_state(), 0, "none", "csic", "train")["kind"] == "normal"


def test_contradictions_rate_only_twins_and_leaks_are_found() -> None:
    boots = {"path_norm": "/search", "query_norm": {"q": "boots"}}
    specs = [
        (_state(path_norm="/cart"), 0, "none", "ext_wamm", "train"),
        (_state(path_norm="/cart"), 1, "rce", "ext_wamm", "train"),
        (_state(**boots, rate={"ip_per_min": 5}), 0, "none", "synthetic", "train"),
        (_state(**boots, rate={"ip_per_min": 50}), 1, "sqli", "synthetic", "train"),
        (_state(path_norm="/cart"), 0, "none", "ext_wamm", "test"),
        (_state(path_norm="/about"), 0, "none", "ext_wamm", "test"),
        # Random counters must not hide a request that is in both splits (ADR 0036).
        (_state(**boots, rate={"ip_per_min": 9}), 0, "none", "synthetic", "val"),
    ]
    t = audit.check_twins([audit.make_row(*s) for s in specs])
    assert t["contradicted_train_rows"] == {"ext_wamm": 2}
    assert t["rate_only_twins"] == {"synthetic": 1}
    assert t["leaks"]["test"]["ext_wamm"] == {
        "rows": 2,
        "in_train": 1,
        "in_train_with_other_label": 1,
        "share": 0.5,
    }
    assert t["leaks"]["val"]["synthetic"]["in_train"] == 1
    assert len(t["failed"]) == 4


def test_shortcuts_and_gaps_are_measured_against_reference_traffic() -> None:
    train = [
        audit.make_row(_state(path_norm=f"/p/{i}"), 0, "none", "synthetic", "train")
        for i in range(300)
    ] + [
        audit.make_row(
            _state(path_norm="/search", query_norm={"q": f"' or 1=1-- {i}"}, headers=TOOL),
            1,
            "sqli",
            "synthetic",
            "train",
        )
        for i in range(150)
    ]
    ref = [audit.make_row(_state(headers=TOOL), 0, None, "ref", "reference")] * 10 + [
        audit.make_row(_state(method="PUT", path_norm="/api/items/1"), 0, None, "ref", "reference")
    ] * 10
    s = audit.check_shortcuts(train, {"ref": ref})
    shortcuts = {(e["feature"], e["value"]) for e in s["shortcuts"]}
    gaps = {(e["feature"], e["value"]) for e in s["normal_gaps"]}
    assert ("client", "tool") in shortcuts
    assert ("client", "browser") not in shortcuts
    assert ("method", "PUT") in gaps
    assert ("method", "GET") not in gaps
    assert s["failed"]


def test_signals_only_attacks_carry_and_attack_only_endpoints_are_warnings() -> None:
    crs = {"anomaly_score": 5, "matched_rule_ids": [942100]}
    train = [
        audit.make_row(_state(path_norm=f"/p/{i}"), 0, "none", "synthetic", "train")
        for i in range(300)
    ] + [
        audit.make_row(
            _state(path_norm="/ServiceLogin", query_norm={"n": str(i)}, crs=crs),
            1,
            "rce",
            "ext_wamm",
            "train",
        )
        for i in range(250)
    ]
    s = audit.check_shortcuts(train, {})
    assert [(e["feature"], e["value"]) for e in s["signals_only_attacks_carry"]] == [("crs", "5+")]
    assert s["endpoints_with_only_attacks"][0]["endpoint"] == "GET /ServiceLogin"
    assert not s["failed"] and len(s["warned"]) == 2


def _shape_rows(label_follows_method: bool) -> list[dict]:
    rows = []
    for split, n in (("train", 600), ("test", 400)):
        for i in range(n):
            label = i % 2
            post = label if label_follows_method else (i // 2) % 2
            state = _state(method="POST" if post else "GET", query_norm={"v": str(i)})
            rows.append(audit.make_row(state, label, "sqli" if label else "none", "csic", split))
    return rows


def test_the_cheat_test_fails_labels_that_request_details_alone_predict() -> None:
    c = audit.check_cheating(_shape_rows(label_follows_method=True))
    assert c["groups"]["csic"]["auroc"] > 0.99
    assert c["failed"] == ["all 1.0000", "csic 1.0000"]
    assert c["attack_leaning"][0][0] in ("method=POST", "shape=POST|yes|no|page|browser|none|no")


def test_the_cheat_test_passes_when_request_details_say_nothing() -> None:
    c = audit.check_cheating(_shape_rows(label_follows_method=False))
    assert c["groups"]["csic"]["auroc"] == pytest.approx(0.5, abs=0.02)
    assert c["failed"] == [] and c["warned"] == []


def _write_corpus(path: Path, splits: dict[str, list[tuple]]) -> None:
    path.mkdir()
    for split, rows in splits.items():
        with (path / f"{split}.jsonl").open("w") as f:
            for i, (state, label, category, source) in enumerate(rows):
                row = {
                    "id": f"{split}-{i}",
                    "source": source,
                    "split": split,
                    "state": state,
                    "malicious": label,
                    "category": category,
                    "severity": 3 if label else 1,
                }
                f.write(json.dumps(row) + "\n")


def _clean(n: int, offset: int) -> list[tuple]:
    rows = []
    for i in range(offset, offset + n):
        rows.append(
            (_state(path_norm=f"/p/{i}", query_norm={"q": f"boots {i}"}), 0, "none", "synthetic")
        )
        attack = _state(path_norm=f"/p/{i}", query_norm={"q": f"' or 1=1-- {i}"})
        rows.append((attack, 1, "sqli", "synthetic"))
    return rows


def test_training_needs_a_passing_audit_of_the_same_files(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    _write_corpus(
        corpus, {"train": _clean(40, 0), "val": _clean(10, 1000), "test": _clean(10, 2000)}
    )
    with pytest.raises(SystemExit, match="no data audit"):
        audit.require_pass(corpus)
    assert audit.main([str(corpus)]) == 0
    audit.require_pass(corpus)
    report = json.loads((corpus / "audit" / "audit.json").read_text())
    assert report["verdict"] == "pass" and set(report["files"]) == {"train", "val", "test"}
    assert "Verdict: **pass**" in (corpus / "audit" / "audit.md").read_text()
    with (corpus / "train.jsonl").open("a") as f:
        f.write(json.dumps({"id": "x", "source": "synthetic", "state": _state(), "malicious": 0}))
        f.write("\n")
    with pytest.raises(SystemExit, match="other files"):
        audit.require_pass(corpus)


def test_a_corpus_with_hidden_attacks_fails_and_is_refused(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    hidden = [
        (_state(path_norm="/ServiceLogin", query_norm={"n": str(i)}), 1, "rce", "ext_wamm")
        for i in range(20)
    ]
    train = _clean(40, 0) + hidden
    _write_corpus(corpus, {"train": train, "val": _clean(10, 1000), "test": _clean(10, 2000)})
    assert audit.main([str(corpus), "--examples", "3"]) == 1
    examples = (corpus / "audit" / "invisible.jsonl").read_text().splitlines()
    assert len(examples) == 3 and json.loads(examples[0])["source"] == "ext_wamm"
    report = json.loads((corpus / "audit" / "audit.json").read_text())
    assert report["failed"]["visible_attacks"] == ["ext_wamm 100.0%"]
    with pytest.raises(SystemExit, match="failed"):
        audit.require_pass(corpus)
    assert audit.main([str(corpus), "--warn-only"]) == 0
    # CSIC is judged too since ADR 0036: an anomaly the model cannot see teaches it nothing.
    csic = tmp_path / "csic"
    train = _clean(40, 0) + [(state, 1, None, "csic") for state, *_ in hidden]
    _write_corpus(csic, {"train": train, "val": _clean(10, 1000), "test": _clean(10, 2000)})
    assert audit.main([str(csic)]) == 1
    report = json.loads((csic / "audit" / "audit.json").read_text())
    assert report["failed"]["visible_attacks"] == ["csic 100.0%"]


def test_ai_waf_halves_are_fixed_and_disjoint() -> None:
    pairs = [
        (f"GET /item/{i} HTTP/1.1\nHost: a.example\n\n", "benign" if i % 3 else "malicious")
        for i in range(200)
    ]
    rows = outside.rows_from_pairs(pairs, "ai_waf")
    ref = outside.ai_waf_half(rows, "reference")
    scored = outside.ai_waf_half(rows, "scored")
    assert len(ref) + len(scored) == len(rows)
    assert 60 < len(ref) < 140
    targets = {r["request"]["target"] for r in ref}
    assert targets.isdisjoint(r["request"]["target"] for r in scored)
    assert outside.ai_waf_half(rows, "reference") == ref
    with pytest.raises(ValueError):
        outside.ai_waf_half(rows, "all")


def test_auroc_averages_ties_like_the_calibration_helper() -> None:
    import numpy as np

    from merlon_train.calibration import auroc as reference

    rng = np.random.default_rng(3)
    score = rng.integers(0, 4, 500).astype(float)
    label = rng.random(500) < 0.3
    assert audit.auroc(score, label) == pytest.approx(reference(score, label))
    assert audit.auroc(np.zeros(10), np.arange(10) % 2 == 0) == pytest.approx(0.5)
    assert audit.auroc(np.zeros(3), np.zeros(3, bool)) is None


def _mix(n_normal: int, n_attack: int, source: str, **state) -> list[dict]:
    """Rows of one look: ``n_normal`` normal and ``n_attack`` attack-labelled."""
    rows = []
    for i in range(n_normal + n_attack):
        label = int(i >= n_normal)
        st = _state(**{"path_norm": f"/p/{i}", **state})
        rows.append(audit.make_row(st, label, "rce" if label else "none", source, "train"))
    return rows


def test_a_value_that_multiplies_the_attack_odds_is_a_shortcut() -> None:
    cookie = {"session": {"authenticated": True}}
    form = {"method": "POST", "body_norm": {"a": "b"}}
    train = (
        _mix(2000, 300, "ext_oa_benign", query_norm={"q": "x"})
        + _mix(120, 180, "ext_wamm", **cookie)  # bare page loads with a cookie: odds x 5
        + _mix(170, 130, "ext_wamm", **form)  # forms: odds x 2.6
    )
    ref = [audit.make_row(_state(**cookie), 0, None, "ref", "reference")] * 5 + [
        audit.make_row(_state(**form), 0, None, "ref", "reference")
    ] * 5
    s = audit.check_shortcuts(train, {"ref": ref})
    strong = {(e["feature"], e["value"]) for e in s["shortcuts"]}
    moderate = {(e["feature"], e["value"]) for e in s["moderate_shortcuts"]}
    assert ("shape", "GET|no|no|page|browser|none|yes") in strong
    assert ("shape", "POST|no|yes|page|browser|none|no") in moderate
    assert any(f.endswith(" shortcuts") for f in s["failed"])


def test_a_value_only_attacks_have_within_one_source_is_a_shortcut() -> None:
    # Synthetic normal GETs always carry a query; its bare GETs are all attacks. OpenAppSec's
    # bare GETs are normal, so across all rows the value looks harmless.
    train = (
        _mix(300, 0, "synthetic", query_norm={"q": "boots"})
        + _mix(0, 200, "synthetic")
        + _mix(0, 300, "synthetic", query_norm={"q": "' or 1=1--"})
        + _mix(2000, 0, "ext_oa_benign")
    )
    ref = [audit.make_row(_state(), 0, None, "ref", "reference")] * 10
    s = audit.check_shortcuts(train, {"ref": ref})
    assert not any(e["value"] == "GET|no|no|page|browser|none|no" for e in s["shortcuts"])
    within = {(e["source"], e["feature"], e["value"]) for e in s["within_sources"]}
    assert ("synthetic", "query", "no") in within
    assert ("synthetic", "shape", "GET|no|no|page|browser|none|no") in within
    assert "shortcuts within a source" in " ".join(s["failed"])


def test_value_characters_skip_keys_placeholders_and_truncation_marks() -> None:
    p = _parsed(
        query_norm={"a|b": "x (y)"},
        method="POST",
        body_norm={"password": "<secret len=8 class=mixed>", "bio": "run …[+500 bytes]… far"},
    )
    assert audit.value_chars(p) == "()"
    assert audit.value_chars(_parsed(body_norm="C:\\fakepath\\cat.jpg | `x`")) == ".:\\`|"


def test_a_character_only_a_generated_sources_attacks_have_fails() -> None:
    # A pipe: in synthetic only in attacks (as m16's command payloads made it), in CSIC also
    # only in attacks, and common in normal reference traffic.
    train = (
        _mix(300, 0, "synthetic", query_norm={"q": "boots"})
        + _mix(0, 150, "synthetic", query_norm={"q": "x | tasklist"})
        + _mix(300, 0, "csic", query_norm={"q": "boots"})
        + _mix(0, 150, "csic", query_norm={"q": "x | dir"})
        + _mix(2000, 0, "ext_oa_benign", query_norm={"q": "red|blue"})
    )
    ref = [audit.make_row(_state(query_norm={"bio": "a | b"}), 0, None, "ref", "reference")] * 10
    s = audit.check_shortcuts(train, {"ref": ref})
    pipes = [e for e in s["within_sources"] if e["feature"] == "value_char" and e["value"] == "|"]
    assert {(e["source"], e["warn_only"]) for e in pipes} == {
        ("synthetic", False),
        ("csic", True),
    }
    assert "1 shortcuts within a source" in s["failed"]
    assert any("outside dataset" in w for w in s["warned"])
    # with normal pipes in synthetic too, it passes
    train += _mix(150, 0, "synthetic", query_norm={"q": "a | b"})
    s = audit.check_shortcuts(train, {"ref": ref})
    assert not any("within a source" in f for f in s["failed"])
