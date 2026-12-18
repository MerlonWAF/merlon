# SPDX-License-Identifier: Apache-2.0
"""Tests for the data fixes made while a corpus is built (merlon_train.clean, ADR 0036)."""

from __future__ import annotations

from collections import Counter

from conftest import render

from merlon_train import audit, clean

BROWSER = [
    ["host", "shop.example"],
    ["user-agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0"],
    ["accept", "text/html"],
]


def _state(target: str = "/cart", rate: dict | None = None, method: str = "GET", **extra) -> str:
    req = {"method": method, "target": target, "headers": BROWSER, "body": "", **extra}
    req["rate"] = rate or {"ip_per_min": 3, "route_per_min": 40}
    return next(render([req]))


def _row(state: str, label: int, category: str = "none", source: str = "ext_wamm", split="train"):
    return {
        "state": state,
        "malicious": label,
        "category": category,
        "source": source,
        "split": split,
    }


def test_a_broken_parse_is_not_a_request() -> None:
    broken = _state(method="ERRORMSG=','0');WAITFOR+DELAY+'0:0:15';--")
    assert not clean.is_request(audit.parse_state(broken))
    for method in ("GET", "POST", "OPTIONS", "PROPFIND", "M-SEARCH"):
        assert clean.is_request(audit.parse_state(_state(method=method))), method


def test_keys_ignore_the_rate_line_unless_asked() -> None:
    quiet, busy = _state(rate={"ip_per_min": 1}), _state(rate={"ip_per_min": 300})
    assert clean.key(quiet) == clean.key(busy)
    assert clean.key(quiet, with_rate=True) != clean.key(busy, with_rate=True)
    assert clean.key(quiet) != clean.key(_state("/about"))


def test_split_of_follows_the_state_not_its_counters() -> None:
    states = [_state(f"/p/{i}") for i in range(3000)]
    splits = Counter(clean.split_of(s, 30, 7) for s in states)
    assert abs(splits["test"] / 3000 - 0.30) < 0.03
    assert abs(splits["val"] / 3000 - 0.07) < 0.02
    for i in range(50):
        quiet = _state(f"/p/{i}", rate={"ip_per_min": 1})
        busy = _state(f"/p/{i}", rate={"ip_per_min": 99})
        assert clean.split_of(quiet, 30, 7) == clean.split_of(busy, 30, 7)


def test_ordinary_rate_is_fixed_by_its_seed() -> None:
    assert clean.ordinary_rate("a") == clean.ordinary_rate("a")
    rates = [clean.ordinary_rate(str(i)) for i in range(500)]
    assert len({r["ip_per_min"] for r in rates}) > 20
    assert all(0 <= r["ip_per_min"] <= 30 for r in rates)
    assert set(rates[0]) == {"ip_per_min", "route_per_min"}


def test_the_cleaner_drops_broken_hidden_repeated_and_copied_rows() -> None:
    cart = _state("/cart")
    sign_in = "/api/login"
    rows = [
        _row(cart, 0),
        _row(_state("/cart", rate={"ip_per_min": 20}), 0),  # repeat: only the counters differ
        _row(_state("/cart", rate={"ip_per_min": 7}), 1, "rce"),  # copy of a normal row
        _row(_state("/s?q=' or 1=1--"), 1, "sqli"),
        _row(_state("/s?q=' or 1=1--", rate={"ip_per_min": 9}), 1, "sqli"),  # repeat
        _row(_state("/ServiceLogin"), 1, "xss"),  # nothing to see
        _row(_state(method="ID=1');WAITFOR+DELAY+'0:0:15';--"), 1, "sqli", "csic"),
        _row(_state(sign_in), 0, source="synthetic"),
        # Credential stuffing differs from a normal sign-in only in its counters, which is
        # the point: it stays.
        _row(
            _state(sign_in, rate={"ip_per_min": 90, "failed_auth_15m": 50}),
            1,
            "credential_stuffing",
            "synthetic",
        ),
        # ... unless its counters are a normal sign-in's too.
        _row(_state(sign_in), 1, "credential_stuffing", "synthetic"),
        _row(_state(sign_in, rate={"ip_per_min": 5}), 1, "credential_stuffing", "synthetic"),
    ]
    cleaner = clean.Cleaner()
    assert cleaner.keep(rows) == [0, 3, 7, 8]
    report = cleaner.report()
    assert report["ext_wamm"]["train"] == {
        "kept": 2,
        "repeat": 2,
        "copy of a normal row": 1,
        "no visible evidence": 1,
    }
    assert report["csic"]["train"] == {"not a request": 1}
    assert report["synthetic"]["train"] == {
        "kept": 2,
        "copy of a normal row": 1,
        "no visible evidence": 1,
    }


def test_a_later_batch_is_compared_with_kept_rows_and_never_displaces_them() -> None:
    cleaner = clean.Cleaner()
    first = [_row(_state("/cart"), 0), _row(_state("/s?q=<script>alert(1)</script>"), 1, "xss")]
    assert cleaner.keep(first) == [0, 1]
    later = [
        _row(_state("/cart", rate={"ip_per_min": 2}), 1, "rce", "ext_wamm+adv"),
        _row(_state("/s?q=<script>alert(1)</script>", rate={"ip_per_min": 4}), 1, "xss"),
        _row(_state("/s?q=<svg onload=alert(1)>"), 1, "xss", "ext_wamm+adv"),
    ]
    assert cleaner.keep(later) == [2]
    assert cleaner.stats[("ext_wamm+adv", "train", "copy of a normal row")] == 1
    assert cleaner.stats[("ext_wamm", "train", "repeat")] == 1


def test_csic_path_only_attacks_go_and_other_sources_keep_them() -> None:
    probe = _state("/tienda1/publico/productos.jsp.inc")
    rows = [
        _row(probe, 1, "path_traversal", "csic"),
        _row(_state("/tienda1/imagenes/logo.gif.Bak"), 1, "path_traversal", "csic+adv"),
        _row(_state("/tienda1/publico/anadir.jsp?id=2'OR'a='a"), 1, "sqli", "csic"),
        _row(probe, 1, "path_traversal", "clients"),
    ]
    cleaner = clean.Cleaner()
    assert cleaner.keep(rows) == [2, 3]
    assert cleaner.stats[("csic", "train", "path-only attack")] == 1
    assert cleaner.stats[("csic+adv", "train", "path-only attack")] == 1
    assert set(cleaner.report()["csic"]["train"]) <= {"kept", *clean.REASONS}
