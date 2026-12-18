# SPDX-License-Identifier: Apache-2.0
"""Tests for the traffic of clients the other sources lack (merlon_train.clients, ADR 0036)."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from collections import Counter

import pytest

from merlon_train import audit, clients, synthetic


def _rows(n: int = 4000, split: str = "train", seed: int = 4) -> list:
    return list(clients.generate(n, split=split, seed=seed))


def _headers(r) -> dict:
    return dict(r.request["headers"])


def test_generation_is_deterministic_and_labelled() -> None:
    a = [r.to_json() for r in clients.generate(300, split="train", seed=1)]
    assert a == [r.to_json() for r in clients.generate(300, split="train", seed=1)]
    for r in map(json.loads, a):
        assert (r["malicious"] == 0) == (r["category"] == "none")
        assert r["category"] in synthetic.CATEGORIES
        assert r["source"] == "clients" and 1 <= r["severity"] <= 5


def test_every_kind_method_and_body_type_is_covered() -> None:
    rows = _rows()
    assert set(Counter(r.meta["kind"] for r in rows)) == set(clients.KINDS)
    methods = Counter(r.request["method"] for r in rows)
    assert set(methods) == {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
    ctypes = " ".join(_headers(r).get("content-type", "") for r in rows)
    for kind in ("json", "json-patch+json", "xml", "soap+xml", "multipart/form-data", "urlencoded"):
        assert kind in ctypes, kind
    uas = {_headers(r)["user-agent"] for r in rows}
    for family in (*clients.TOOLS[:3], "Googlebot", "kube-probe", "Stripe", "ShopApp"):
        assert any(family in ua for ua in uas), family


def test_attacks_are_about_a_quarter_and_health_checks_are_always_normal() -> None:
    rows = _rows()
    share = sum(r.malicious for r in rows) / len(rows)
    assert 0.18 < share < clients.ATTACK_FRACTION + 0.03
    assert not any(r.malicious for r in rows if r.meta["kind"] == "health")
    cats = Counter(r.category for r in rows if r.malicious)
    assert set(cats) == {"sqli", "xss", "rce", "path_traversal", "ssrf", "business_logic"}


def test_no_detail_of_a_shape_leans_to_attacks() -> None:
    """Query strings, parameter names and the download endpoint appear in normal rows too."""
    rows = _rows(8000)
    by: dict = {}
    for r in rows:
        has_query = "?" in r.request["target"]
        key = (r.request["method"], r.meta["kind"], has_query)
        by.setdefault(key, []).append(r.malicious)
    for key, labels in by.items():
        if len(labels) >= 150:
            assert sum(labels) / len(labels) < 0.45, key
    normal_names = set()
    for r in rows:
        if not r.malicious and "?" in r.request["target"]:
            normal_names |= {
                p.split("=", 1)[0] for p in r.request["target"].split("?", 1)[1].split("&")
            }
    assert set(clients._QUERY_NAMES) <= normal_names


def test_root_rows_use_the_same_parameters_for_both_labels() -> None:
    """Front controllers (``/?p=``, ``/index.php?page=``): GETs and form POSTs, normal and attack,
    and every parameter that carries a payload also carries ordinary values (ADR 0037)."""
    rows = [r for r in _rows(8000) if r.meta["kind"] == "root"]
    assert {r.request["method"] for r in rows} == {"GET", "POST"}
    assert {r.request["target"].split("?", 1)[0] for r in rows} == set(clients._ROOTS)
    attacks = [r for r in rows if r.malicious]
    assert 0.15 < len(attacks) / len(rows) < 0.35
    assert {r.meta["where"] for r in attacks} == {"query", "body"}

    def names(r) -> set:
        params = r.request["body"] or r.request["target"].split("?", 1)[1]
        return {p.split("=", 1)[0] for p in params.split("&")}

    normal = set().union(*(names(r) for r in rows if not r.malicious))
    assert normal == set(clients._ROOT_VALUES)
    assert set().union(*(names(r) for r in attacks)) <= normal
    for method in ("GET", "POST"):
        labels = [r.malicious for r in rows if r.request["method"] == method]
        assert sum(labels) / len(labels) < 0.35, method


def test_train_and_test_payloads_never_meet() -> None:
    def used(split: str) -> set:
        out = set()
        for r in _rows(4000, split, seed=7):
            for key in ("payload_idx", "xxe_idx", "probe_idx"):
                if key in r.meta:
                    out.add((r.category, key, r.meta[key]))
        return out

    train, test = used("train"), used("test")
    assert train and test and not train & test


def test_normal_bodies_never_look_tampered_and_lengths_match() -> None:
    for r in _rows():
        h = _headers(r)
        body = r.request["body"]
        if body:
            assert h["content-length"] == str(len(body.encode()))
        if not r.malicious and "json" in h.get("content-type", ""):
            assert not audit._tampered(json.loads(body))
        if "multipart" in h.get("content-type", ""):
            boundary = h["content-type"].split("boundary=", 1)[1]
            assert body.endswith(f"--{boundary}--\r\n")


def test_a_payload_in_the_path_never_becomes_a_route_template() -> None:
    rows = _rows()
    routed = [r for r in rows if "route" in r.request]
    assert 0.35 < len(routed) / len(rows) < 0.6
    for r in rows:
        if r.malicious and r.meta.get("where") == "path":
            assert "route" not in r.request
        if "route" in r.request:
            assert not re.search(r"%|'|<|\.\.", r.request["route"]), r.request["route"]


def test_xxe_rows_declare_and_use_an_entity() -> None:
    xxe = [r for r in _rows() if r.meta.get("xxe_idx") is not None]
    assert xxe
    for r in xxe:
        assert "<!DOCTYPE" in r.request["body"] and "&x;" in r.request["body"]
        assert r.category in ("path_traversal", "ssrf", "rce")


def test_in_app_browsers_appear_with_both_labels_but_never_instagram() -> None:
    """App web views (Facebook, TikTok, LinkedIn...) in normal and attack rows; Instagram's is
    left to the fresh browser test (ADR 0038)."""
    rows = _rows(6000)
    apps = re.compile(
        r"FBAN|FB_IAB|musical_ly|LinkedInApp|Pinterest/|Snapchat/|Line/|MicroMessenger|GSA/"
    )
    in_app = [r for r in rows if apps.search(_headers(r).get("user-agent", ""))]
    assert {r.malicious for r in in_app} == {0, 1}
    assert 0.02 < len(in_app) / len(rows) < 0.1
    assert not any("Instagram" in _headers(r).get("user-agent", "") for r in rows)


def test_normal_values_carry_the_punctuation_attacks_use() -> None:
    """Every character the m16 audit found only in attacks also appears in normal rows."""
    rows = [r for r in _rows(6000) if not r.malicious]
    text = " ".join(r.request["target"] + " " + r.request["body"] for r in rows)
    decoded = urllib.parse.unquote(text)
    for c in "()<>{}|\\`$%":
        assert c in decoded, c


def test_rich_text_fields_come_with_both_labels() -> None:
    """Form posts and JSON writes from a rich-text editor, added the same way to normal and
    attack rows, so neither the markup nor the field name leans to a label (ADR 0038)."""
    rows = [r for r in _rows(8000) if r.meta["kind"] in ("form", "api_write")]
    for kind in ("form", "api_write"):
        for label in (0, 1):
            group = [r for r in rows if r.meta["kind"] == kind and r.malicious == label]
            bodies = [urllib.parse.unquote_plus(r.request["body"]) for r in group]
            tags = ("<p>", "<ul>", "<h2>", "<blockquote>")
            rich = sum("description" in b and any(t in b for t in tags) for b in bodies)
            assert 0.1 < rich / len(group) < 0.5, (kind, label)


def test_browser_identities_stay_below_the_test_sets_versions() -> None:
    for r in _rows():
        ua = _headers(r)["user-agent"]
        for name, newest in (("Chrome", 151), ("Firefox", 147), ("Edg", 151), ("CriOS", 151)):
            m = re.search(rf"{name}/(\d+)", ua)
            if m:
                assert int(m.group(1)) <= newest, ua
        assert "OS 19_" not in ua and "iOS 19" not in ua


@pytest.mark.skipif(not os.environ.get("MERLON_STATE_BIN"), reason="needs the merlon-state binary")
def test_rendered_attacks_show_their_evidence() -> None:
    from merlon_train.data import render_states

    rows = _rows(3000, "test")
    hidden = 0
    for r, state in zip(rows, render_states(r.request for r in rows), strict=True):
        if r.malicious and audit.evidence(audit.parse_state(state), r.category) is None:
            hidden += 1
    assert hidden / sum(r.malicious for r in rows) < 0.03
