# SPDX-License-Identifier: Apache-2.0
"""The adapter for the public datasets (ADR 0021), on a tiny synthetic archive."""

import hashlib
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from merlon_train import external


def _rec(text: str, label: int | None, families: list[str], status: str, source: str) -> dict:
    return {
        # Deterministic: Python's str hash differs per process, and the id decides the split.
        "id": hashlib.sha256(text.encode()).hexdigest(),
        "text": text,
        "label": label,
        "families": families,
        "status": status,
        "sources": [source],
    }


def _archive(tmp_path: Path) -> Path:
    recs = [
        _rec("GET /home HTTP/1.1\nHost: a.example\n\n", 0, [], "supervised_candidate", "wamm_v2"),
        _rec("GET /a HTTP/1.1\nHost: a.example\n\n", 0, [], "supervised_candidate", "wamm_v2"),
        _rec("GET /s?q=1' OR 1=1-- HTTP/1.1\n\n", 1, ["sqli"], "supervised_candidate", "wamm_v2"),
        _rec(
            "POST /x\nHost: b\n\nA: b\ncmd=;id",
            1,
            ["command_injection"],
            "supervised_candidate",
            "wamm_v2",
        ),
        _rec("GET /weak\n\n", 1, [], "weak_only", "modsecurity_2025"),
        _rec("GET /conflict\n\n", None, [], "conflict", "wamm_v2"),
        _rec("GET /bench\n\n", 1, [], "supervised_candidate", "openappsec_attack"),
    ]
    path = tmp_path / "waf_merged.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("waf_requests.jsonl", "\n".join(json.dumps(r) for r in recs) + "\n")
    return path


def test_parse_http_splits_head_and_body_at_the_blank_line() -> None:
    r = external.parse_http("POST /x?a=1 HTTP/1.1\r\nHost: B\r\nX-Y: z\r\n\r\nA: not-a-header\nq=1")
    assert r["method"] == "POST"
    assert r["target"] == "/x?a=1"
    assert r["headers"] == [["host", "B"], ["x-y", "z"]]
    assert r["body"] == "A: not-a-header\nq=1"


def test_parse_http_without_a_version_or_body() -> None:
    r = external.parse_http("GET /label-only")
    assert (r["method"], r["target"], r["body"]) == ("GET", "/label-only", "")


def test_load_keeps_only_supervised_rows_and_maps_categories(tmp_path: Path) -> None:
    rows = external.load(_archive(tmp_path))
    assert {r["request"]["target"] for r in rows} == {
        "/home",
        "/a",
        "/s?q=1' OR 1=1--",
        "/x",
        "/bench",
    }, "weak and conflicting rows must not be used"
    by_target = {r["request"]["target"]: r for r in rows}
    assert by_target["/home"]["category"] == "none"
    assert by_target["/x"]["category"] == "rce"
    assert by_target["/s?q=1' OR 1=1--"]["category"] == "sqli"
    assert by_target["/bench"]["category"] is None, "unspecified family stays unmapped"


def test_load_samples_per_source_and_label(tmp_path: Path) -> None:
    rows = external.load(_archive(tmp_path), per_source=1)
    counts = {(r["source"], r["malicious"]) for r in rows}
    assert len(rows) == len(counts) == 3


def test_auroc() -> None:
    assert external.auroc(np.array([0.9, 0.8]), np.array([0.1, 0.2])) == 1.0
    assert external.auroc(np.array([0.1]), np.array([0.9])) == 0.0
    assert external.auroc(np.array([]), np.array([0.5])) is None


def test_corpus_rows_hold_out_the_benchmark_and_split_benign_by_host(tmp_path: Path) -> None:
    recs = [
        _rec("GET /bench\n\n", 1, [], "supervised_candidate", "openappsec_attack"),
        _rec("GET /w\nHost: a\n\n", 1, ["ssti"], "supervised_candidate", "wamm_v2"),
        _rec("GET /weak\n\n", 1, [], "weak_only", "modsecurity_2025"),
    ]
    for i in range(300):
        recs.append(
            _rec(
                f"GET /p{i}\nHost: app{i % 40}.example\n\n",
                0,
                [],
                "supervised_candidate",
                "openappsec_benign",
            )
        )
        recs[-1]["id"] = f"id{i}"
    path = tmp_path / "waf_merged.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("waf_requests.jsonl", "\n".join(json.dumps(r) for r in recs) + "\n")
    rows = external.corpus_rows(path)
    bench = [r for r in rows if r["source"] == "ext_oa_attack"]
    assert [r["split"] for r in bench] == ["test"], "the benchmark is never trained on"
    assert all(r["source"] != "modsecurity_2025" for r in rows)
    wamm = next(r for r in rows if r["source"] == "ext_wamm")
    assert (wamm["category"], wamm["severity"]) == ("rce", None)
    hosts_by_split: dict[str, set[str]] = {}
    for r in rows:
        if r["source"] == "ext_oa_benign":
            host = dict(r["request"]["headers"])["host"]
            hosts_by_split.setdefault(r["split"], set()).add(host)
    assert hosts_by_split["test"] and hosts_by_split["train"]
    assert not hosts_by_split["test"] & (hosts_by_split["train"] | hosts_by_split.get("val", set()))


def test_openappsec_normal_traffic_has_its_own_train_cap(tmp_path: Path) -> None:
    """ADR 0034: more OpenAppSec normal traffic in train, nothing else changes."""
    recs = []
    for i in range(400):
        recs.append(
            _rec(
                f"GET /p{i}\nHost: app{i % 50}.example\n\n",
                0,
                [],
                "supervised_candidate",
                "openappsec_benign",
            )
        )
        recs[-1]["id"] = f"oa{i}"
        recs.append(_rec(f"GET /w{i}\nHost: w\n\n", 0, [], "supervised_candidate", "wamm_v2"))
        recs[-1]["id"] = f"w{i}"
    path = tmp_path / "waf_merged.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("waf_requests.jsonl", "\n".join(json.dumps(r) for r in recs) + "\n")

    def count(rows, source, split):
        return sum(r["source"] == source and r["split"] == split for r in rows)

    small = external.corpus_rows(path, oa_benign_train=20)
    big = external.corpus_rows(path, oa_benign_train=10_000)
    assert count(small, "ext_oa_benign", "train") == 20
    assert count(big, "ext_oa_benign", "train") > 20
    for split in ("val", "test"):
        assert count(small, "ext_oa_benign", split) == count(big, "ext_oa_benign", split)
    for split in ("train", "val", "test"):
        assert count(small, "ext_wamm", split) == count(big, "ext_wamm", split)
    assert external.corpus_rows(path) == external.corpus_rows(
        path, oa_benign_train=external.BENIGN_CAP["train"]
    )


def test_clean_rows_are_rendered_cleaned_and_split_by_state(tmp_path: Path, fake_render) -> None:
    """ADR 0036: WAMM is cleaned before it is sampled and split by rendered state; OpenAppSec
    validation rows come from hosts of their own; every row gets ordinary counters."""
    from merlon_train import clean

    def rec(text: str, label: int, families: list[str], source: str, rid: str) -> dict:
        return {**_rec(text, label, families, "supervised_candidate", source), "id": rid}

    recs = [
        rec(f"GET /item/{i} HTTP/1.1\nHost: w.example\n\n", 0, [], "wamm_v2", f"n{i}")
        for i in range(60)
    ]
    recs += [
        rec(
            f"GET /s{i}?q=%27%20OR%201=1-- HTTP/1.1\nHost: w.example\n\n",
            1,
            ["sqli"],
            "wamm_v2",
            f"a{i}",
        )
        for i in range(40)
    ]
    recs += [
        # The payload sits in a cookie, which the state never shows.
        rec(
            "GET /ServiceLogin HTTP/1.1\nHost: w.example\nCookie: x=$(id)\n\n",
            1,
            ["os_command_injection"],
            "wamm_v2",
            "hidden",
        ),
        rec("GET /item/0 HTTP/1.1\nHost: w.example\n\n", 0, [], "wamm_v2", "repeat"),
        rec("GET /item/1 HTTP/1.1\nHost: w.example\n\n", 1, ["sqli"], "wamm_v2", "copy"),
        rec(
            "GET /a?q=<script>alert(1)</script> HTTP/1.1\nHost: x\n\n",
            1,
            [],
            "openappsec_attack",
            "b1",
        ),
        rec("GET /a HTTP/1.1\nHost: x\nCookie: q=<script>\n\n", 1, [], "openappsec_attack", "b2"),
    ]
    for i in range(600):
        host = f"app{i % 200}.example"
        recs.append(
            rec(f"GET /p{i} HTTP/1.1\nHost: {host}\n\n", 0, [], "openappsec_benign", f"o{i}")
        )
    path = tmp_path / "waf_merged.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("waf_requests.jsonl", "\n".join(json.dumps(r) for r in recs) + "\n")

    report: dict = {}
    rows = external.corpus_rows(path, clean=True, report=report)
    assert all(
        "state" in r and set(r["request"]["rate"]) == {"ip_per_min", "route_per_min"} for r in rows
    )
    wamm = [r for r in rows if r["source"] == "ext_wamm"]
    assert len(wamm) == 100
    assert all(r["split"] == clean.split_of(r["state"], *external.WAMM_SPLIT) for r in wamm)
    dropped = Counter()
    for by_split in report["ext_wamm"].values():
        dropped.update({k: v for k, v in by_split.items() if k != "kept"})
    assert dropped == {"no visible evidence": 1, "repeat": 1, "copy of a normal row": 1}
    assert [r["request"]["target"] for r in rows if r["source"] == "ext_oa_attack"] == [
        "/a?q=<script>alert(1)</script>"
    ]
    hosts: dict[str, set] = defaultdict(set)
    for r in rows:
        if r["source"] == "ext_oa_benign":
            hosts[r["split"]].add(dict(r["request"]["headers"])["host"])
    assert hosts["val"] and all(
        external._bucket(h, 100) in external.OA_VAL_HOSTS for h in hosts["val"]
    )
    assert not hosts["val"] & (hosts["train"] | hosts["test"])
    # Without ``clean`` nothing changes: no states, no counters.
    assert not any("state" in r or "rate" in r["request"] for r in external.corpus_rows(path))
