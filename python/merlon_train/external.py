# SPDX-License-Identifier: Apache-2.0
"""Adapter for the public datasets merged by ``training/build.py`` (ADR 0021, milestone M6b).

    python -m merlon_train.external MODEL waf_merged.zip [--per-source 3000]

Reads ``waf_requests.jsonl`` from the builder's ZIP, turns each reconstructed request into the
``merlon-state`` input, maps the attack families to our categories and scores a model that was
**not** trained on these sources. Prints recall and false-positive rate per source and category.

Only ``supervised_candidate`` rows are used. Weak CRS-flagged rows (ModSecurity logs) are skipped,
because their labels are the verdicts of the rules we are not trying to copy.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import zipfile
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path

import numpy as np

# Builder family -> our category. ssti has no category of its own (ADR 0021); it maps to rce.
FAMILY_CATEGORY = {
    "sqli": "sqli",
    "xss": "xss",
    "path_traversal": "path_traversal",
    "ssrf": "ssrf",
    "os_command_injection": "rce",
    "command_injection": "rce",
    "code_injection": "rce",
    "ssti": "rce",
}


def parse_http(text: str) -> dict:
    """Parses a reconstructed request (real line breaks) into ``merlon-state`` input.

    The head ends at the first blank line, so a body that looks like a header stays a body.
    """
    text = text.replace("\r\n", "\n")
    head, sep, body = text.partition("\n\n")
    lines = head.split("\n")
    first = lines[0].split(" ")
    method = first[0] or "GET"
    if len(first) > 2 and first[-1].upper().startswith("HTTP/"):
        target = " ".join(first[1:-1])
    else:
        target = " ".join(first[1:]) or "/"
    headers: list[list[str]] = []
    for line in lines[1:]:
        k, colon, v = line.partition(":")
        if colon and k.strip():
            headers.append([k.strip().lower(), v.strip()])
    return {"method": method, "target": target, "headers": headers, "body": body if sep else ""}


def category_of(families: list[str]) -> str | None:
    for f in families:
        if f in FAMILY_CATEGORY:
            return FAMILY_CATEGORY[f]
    return None


def load(path: Path, per_source: int | None = None, seed: int = 7) -> list[dict]:
    """Supervised rows, optionally a random ``per_source`` sample per (source, label).

    The archive is streamed once and sampled with a seeded reservoir, so memory stays small
    even for the full 1.4M-request archive and the sample is the same on every run.

    Each row: ``request``, ``malicious`` (0/1), ``category`` (``none`` for benign, ``None`` when
    the family is unspecified), ``source``, ``id``.
    """
    rng = random.Random(seed)  # noqa: S311 (sampling, not security)
    kept: dict[tuple[str, int], list[dict]] = defaultdict(list)
    seen: dict[tuple[str, int], int] = defaultdict(int)
    for rec in _records(path):
        if rec["status"] != "supervised_candidate" or rec["label"] not in (0, 1):
            continue
        key = (rec["sources"][0], rec["label"])
        seen[key] += 1
        if not per_source or len(kept[key]) < per_source:
            kept[key].append(rec)
        elif (j := rng.randrange(seen[key])) < per_source:
            kept[key][j] = rec
    rows: list[dict] = []
    for source, label in sorted(kept):
        for rec in kept[(source, label)]:
            rows.append(
                {
                    "id": rec["id"],
                    "source": source,
                    "malicious": label,
                    "category": "none" if label == 0 else category_of(rec["families"]),
                    "request": parse_http(rec["text"]),
                }
            )
    return rows


def _records(path: Path) -> Iterator[dict]:
    with zipfile.ZipFile(path) as z, z.open("waf_requests.jsonl") as f:
        for line in f:
            yield json.loads(line)


# Per-split caps. SQL injection is 69% of WAMM's attacks, so each family is capped to keep the
# categories balanced; benign rows are capped to keep the corpus trainable in a couple of hours.
TRAIN_FAMILY_CAP = {
    "sqli": 8000,
    "path_traversal": 6000,
    "os_command_injection": 6000,
    "command_injection": 2000,
    "code_injection": 1200,
    "xss": 2500,
    "ssrf": 2200,
    "ssti": 1600,
}
BENCHMARK_CAP = 6000  # the held-out attack set has ~74k rows; keep the test split balanced
BENIGN_CAP = {"train": 30000, "val": 1500, "test": 6000}
ATTACK_CAP = {"val": 150, "test": 600}  # per family


def _bucket(text: str, n: int) -> int:
    import hashlib

    return int(hashlib.sha256(text.encode()).hexdigest(), 16) % n


def _host(text: str) -> str:
    for line in text.split("\n\n", 1)[0].split("\n")[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "host":
            return v.strip().lower()
    return ""


# Sealed final-exam data (ADR 0022): carved out of every split, built by ``merlon_train.sealed``,
# and scored once. Keep these rules in step with that module.
SEALED_ATTACK_FROM = 90  # openappsec_attack ids with bucket(id, 100) >= 90
SEALED_HOSTS = range(15, 25)  # openappsec_benign Host buckets (of 100) held back entirely


def is_sealed(rec: dict) -> bool:
    source = rec["sources"][0]
    if source == "openappsec_attack":
        return _bucket(rec["id"], 100) >= SEALED_ATTACK_FROM
    if source == "openappsec_benign":
        return _bucket(_host(rec["text"]), 100) in SEALED_HOSTS
    return False


TAG = {
    "wamm_v2": "ext_wamm",
    "openappsec_benign": "ext_oa_benign",
    "openappsec_attack": "ext_oa_attack",
}
# With ``clean`` (ADR 0036): OpenAppSec validation hosts (Host buckets of 100), so validation
# rows are applications train never saw, like test; and WAMM's split by rendered state.
OA_VAL_HOSTS = range(25, 30)
WAMM_SPLIT = (15, 5)  # test and validation shares (of 100)
# WAMM's scanner sent hundreds of mutations to a few endpoints that have almost no normal rows
# (WordPress account forms), which taught "this endpoint or form shape is an attack". With
# ``clean``, an endpoint keeps at most max(its normal rows, WAMM_ENDPOINT_FLOOR) attack rows in
# each split, chosen at random, before the family caps.
WAMM_ENDPOINT_FLOOR = 20


def _cap(split: str, source: str, label: int, family: str, oa_benign_train: int) -> int:
    if source == "openappsec_attack":
        return BENCHMARK_CAP
    if source == "openappsec_benign":
        return oa_benign_train if split == "train" else BENIGN_CAP[split]
    if label == 0:
        return BENIGN_CAP[split]
    return TRAIN_FAMILY_CAP.get(family, 500) if split == "train" else ATTACK_CAP[split]


def _family(rec: dict) -> str:
    families = [f for f in rec["families"] if f in FAMILY_CATEGORY]
    return families[0] if families else ""


def _row(rec: dict, split: str, *, rate: bool) -> dict:
    label = rec["label"]
    request = parse_http(rec["text"])
    if rate:
        from merlon_train.clean import ordinary_rate

        request["rate"] = ordinary_rate(rec["id"])
    return {
        "request": request,
        "malicious": label,
        "category": "none" if label == 0 else category_of(rec["families"]),
        "severity": 1 if label == 0 else None,
        "source": TAG[rec["sources"][0]],
        "split": split,
    }


def corpus_rows(
    path: Path,
    seed: int = 7,
    oa_benign_train: int | None = None,
    *,
    clean: bool = False,
    report: dict | None = None,
) -> list[dict]:
    """Rows for ``merlon_train.data.build_corpus`` with held-out splits (ADR 0021).

    * ``openappsec_attack`` is never trained on: it is the held-out benchmark (test).
    * ``openappsec_benign`` is split by Host, so test hosts are applications the model never saw.
    * ``wamm_v2`` is split by request id. Its attacks are scanner mutations of shared templates,
      so its own test rows are optimistic; the two OpenAppSec sets are the honest ones.

    Severity is unknown for attacks (masked out of the loss) and 1 for benign, like CSIC.
    ``oa_benign_train`` caps OpenAppSec normal traffic in train on its own (ADR 0034: real
    applications' requests are the best teacher of what normal looks like); val and test keep
    ``BENIGN_CAP``. ``None`` means ``BENIGN_CAP["train"]``, as before.

    ``clean`` (ADR 0036) renders the rows, gives every request ordinary rate counters and drops
    what ``merlon_train.clean.Cleaner`` drops. WAMM is cleaned before it is sampled (half its
    attacks show nothing, so the caps would otherwise fill with them) and split by rendered
    state instead of id; OpenAppSec validation rows come from hosts of their own
    (``OA_VAL_HOSTS``). Rows then carry their ``state``, and ``report`` (a dict) receives the
    cleaner's counts, WAMM's before sampling.
    """
    if oa_benign_train is None:
        oa_benign_train = BENIGN_CAP["train"]
    rng = random.Random(seed)  # noqa: S311 (sampling, not security)
    kept: dict[tuple, list[dict]] = defaultdict(list)
    seen: dict[tuple, int] = defaultdict(int)

    def offer(key: tuple, item, cap: int) -> None:
        seen[key] += 1
        if len(kept[key]) < cap:
            kept[key].append(item)
        elif (j := rng.randrange(seen[key])) < cap:
            kept[key][j] = item

    wamm: list[dict] = []  # with ``clean``: all of WAMM, split, cleaned and sampled once rendered
    wamm_family: list[str] = []
    for rec in _records(path):
        if rec["status"] != "supervised_candidate" or rec["label"] not in (0, 1):
            continue
        if is_sealed(rec):
            continue
        source, label = rec["sources"][0], rec["label"]
        family = _family(rec) if source == "wamm_v2" and label else ""
        if source == "openappsec_attack":
            split = "test"
        elif source == "openappsec_benign":
            h = _bucket(_host(rec["text"]), 100)
            if clean:
                split = "test" if h < 15 else "val" if h in OA_VAL_HOSTS else "train"
            else:
                split = "test" if h < 15 else "val" if _bucket(rec["id"], 20) == 0 else "train"
        elif source == "wamm_v2":
            if clean:
                wamm.append(_row(rec, "", rate=True))
                wamm_family.append(family)
                continue
            b = _bucket(rec["id"], 100)
            split = "test" if b < 15 else "val" if b < 20 else "train"
        else:
            continue  # weak or unknown sources
        offer(
            (split, source, label, family), rec, _cap(split, source, label, family, oa_benign_train)
        )
    if not clean:
        return [_row(rec, key[0], rate=False) for key in sorted(kept) for rec in kept[key]]

    from merlon_train.clean import Cleaner, split_of
    from merlon_train.data import render_states

    cleaner = Cleaner()
    for r, state in zip(wamm, render_states(r["request"] for r in wamm), strict=True):
        r["state"], r["split"] = state, split_of(state, *WAMM_SPLIT)
    passed = cleaner.keep(wamm)
    capped = _endpoint_cap(wamm, passed, rng)
    for i in passed:
        if i not in capped:
            key = (wamm[i]["split"], "wamm_v2", wamm[i]["malicious"], wamm_family[i])
            offer(key, wamm[i], _cap(*key, oa_benign_train))
    del wamm, wamm_family
    out: list[dict] = []
    oa: list[dict] = []
    for key in sorted(kept):
        if key[1] == "wamm_v2":
            out += kept[key]
        else:
            oa += [_row(rec, key[0], rate=True) for rec in kept[key]]
    for r, state in zip(oa, render_states(r["request"] for r in oa), strict=True):
        r["state"] = state
    out += [oa[i] for i in cleaner.keep(oa)]
    if report is not None:
        report.update(cleaner.report())
        over = Counter(capped.values())
        report["ext_wamm over the endpoint cap"] = dict(sorted(over.items()))
    return out


def _endpoint_cap(rows: list[dict], kept: list[int], rng: random.Random) -> dict[int, str]:
    """Indexes (of ``kept``) of attack rows over their endpoint's cap, with their split."""
    from merlon_train import audit

    normal: Counter = Counter()
    attacks: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i in kept:
        r = rows[i]
        ep = (r["split"], audit.endpoint(audit.parse_state(r["state"])))
        if r["malicious"]:
            attacks[ep].append(i)
        else:
            normal[ep] += 1
    over: dict[int, str] = {}
    for ep, idx in sorted(attacks.items()):
        limit = max(normal[ep], WAMM_ENDPOINT_FLOOR)
        if len(idx) > limit:
            keep = set(rng.sample(idx, limit))
            over.update((i, ep[0]) for i in idx if i not in keep)
    return over


def auroc(pos: np.ndarray, neg: np.ndarray) -> float | None:
    if not len(pos) or not len(neg):
        return None
    scores = np.concatenate([pos, neg])
    ranks = scores.argsort().argsort() + 1.0
    return float((ranks[: len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def evaluate(scorer, rows: list[dict], threshold: float) -> dict:
    """Per-source false-positive rate and recall at the model's gate threshold, plus recall at a
    threshold set on that source's own benign rows (0.1% false positives), which removes any
    calibration shift between sources."""
    from merlon_train.data import render_states

    states = list(render_states(r["request"] for r in rows))
    prob = scorer.prob(states)
    mal = np.array([r["malicious"] for r in rows], bool)
    src = np.array([r["source"] for r in rows])
    cat = np.array([r["category"] or "unspecified" for r in rows])
    out: dict = {"n": len(rows), "threshold": threshold, "by_source": {}, "by_category": {}}
    benign_pool = prob[~mal]
    for s in sorted(set(src)):
        m = src == s
        pos, neg = prob[m & mal], prob[m & ~mal]
        entry: dict = {"n_malicious": len(pos), "n_benign": len(neg)}
        if len(neg):
            entry["false_positive_rate"] = float((neg > threshold).mean())
        if len(pos):
            entry["recall"] = float((pos > threshold).mean())
            # recall against all benign rows from every source: a source-independent bar
            own = np.quantile(benign_pool, 0.999) if len(benign_pool) else threshold
            entry["recall_at_pooled_0.1pct_fpr"] = float((pos > own).mean())
        entry["auroc_vs_all_benign"] = auroc(pos, benign_pool) if len(pos) else None
        out["by_source"][str(s)] = entry
    for c in sorted(set(cat[mal])):
        m = mal & (cat == c)
        out["by_category"][str(c)] = {
            "n": int(m.sum()),
            "recall": float((prob[m] > threshold).mean()),
        }
    return out


def main() -> None:
    from merlon_train import gate

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("archive", type=Path, help="waf_merged.zip from training/build.py")
    p.add_argument("--per-source", type=int, default=3000)
    p.add_argument("--threshold", type=float, default=None)
    p.add_argument(
        "--held-out",
        action="store_true",
        help="score only test-split rows (never trained on; sealed rows excluded)",
    )
    p.add_argument(
        "--clean",
        action="store_true",
        help="with --held-out: the test rows of a corpus built with --clean (ADR 0036)",
    )
    a = p.parse_args()
    scorer = gate.Scorer(a.model)
    want = int(os.environ.get("MERLON_STATE_MAX_TOKENS", "512"))
    if scorer.max_len != want:
        raise SystemExit(f"model reads {scorer.max_len} tokens, MERLON_STATE_MAX_TOKENS={want}")
    thr = a.threshold
    if thr is None:
        thr = json.loads((a.model / "gate-report.json").read_text())["metrics"]["threshold"]
    if a.held_out:
        rows = [r for r in corpus_rows(a.archive, clean=a.clean) if r["split"] == "test"]
    else:
        rows = load(a.archive, a.per_source)  # samples the whole archive, rows in training included
    print(json.dumps(evaluate(scorer, rows, thr), indent=1))


if __name__ == "__main__":
    main()
