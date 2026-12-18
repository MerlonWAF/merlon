# SPDX-License-Identifier: Apache-2.0
"""The sealed exam: carved out of every split, scored with a ledger."""

import json

from merlon_train import external as ext
from merlon_train import sealed


def _rec(i, source, label=0, host="a.example"):
    return {
        "id": str(i),
        "sources": [source],
        "label": label,
        "status": "supervised_candidate",
        "families": [],
        "text": f"GET /x HTTP/1.1\nHost: {host}\n\n",
    }


def test_sealed_rows_never_reach_corpus_rows(tmp_path):
    import zipfile

    recs = [_rec(i, "openappsec_attack", 1) for i in range(400)]
    for r in recs:
        r["families"] = ["sqli"]
    recs += [_rec(1000 + i, "openappsec_benign", 0, host=f"h{i % 60}.example") for i in range(600)]
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("waf_requests.jsonl", "\n".join(json.dumps(r) for r in recs))
    sealed_ids = {r["id"] for r in recs if ext.is_sealed(r)}
    assert sealed_ids and len(sealed_ids) < len(recs)
    kept = ext.corpus_rows(z)
    assert len(kept) == len(recs) - len(sealed_ids)


def test_score_records_every_run_in_the_ledger(tmp_path):
    model = tmp_path / "m"
    model.mkdir()
    (model / "gate-report.json").write_text(json.dumps({"metrics": {"threshold": 0.5}}))
    sd = tmp_path / "s"
    sd.mkdir()
    manifest = {}
    for name, label in (("oa_attack", 1), ("oa_benign", 0), ("crs_attack", 1)):
        rows = [{"request": {"i": i}, "malicious": label, "category": None} for i in range(10)]
        (sd / f"{name}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
        manifest[name] = {"rows": 10}
    (sd / "manifest.json").write_text(json.dumps(manifest))
    ledger = tmp_path / "ledger.jsonl"

    def scorer(reqs):
        return [0.0] * len(reqs)

    r1 = sealed.score(model, sd, ledger, scorer)
    assert r1["passed"] is False  # recall 0 on both attack sets
    sealed.score(model, sd, ledger, lambda reqs: [1.0] * len(reqs))
    lines = ledger.read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["oa_benign"]["fp_rate"] == 1.0


def test_model_json_never_contains_nan(tmp_path):
    from merlon_train import export

    text = export.dumps_json({"auroc": float("nan"), "by": [{"x": float("inf")}], "ok": 0.5})
    assert "NaN" not in text and "Infinity" not in text
    assert json.loads(text) == {"auroc": None, "by": [{"x": None}], "ok": 0.5}
