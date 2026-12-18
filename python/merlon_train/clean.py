# SPDX-License-Identifier: Apache-2.0
"""Data fixes made while a corpus is built (ADR 0036), so that it passes the audit (ADR 0035).

The audit of corpora m10 to m14 found attacks the model cannot see, identical requests with both
labels, held-out rows that also occur in train, and outside datasets without rate counters.
:class:`Cleaner` drops, from every source and split:

* rows that are not requests: CSIC's broken parses, where a form body or an error message was
  read as the method;
* attack rows whose state is also a normal row's;
* attack rows that show the model no evidence (``audit.evidence``), such as a payload in a
  cookie, which the state never shows, or a CSIC anomaly that is only odd for its field;
* CSIC's path-only attacks (``PATH_ONLY_SOURCES``);
* repeats: one row per rendered state and label.

A row is counted under the first of these reasons that applies.

Normal and payload rows are compared without the rate line: their counters come from
:func:`ordinary_rate` (outside datasets) or the generators, and say nothing about the request.
Behavioural attacks (credential stuffing, scraping) are told apart by their counters, so for
them the whole state counts.

:func:`split_of` splits a source by its rendered state, so a state is in one split only. CSIC's
and WAMM's own splits shared thousands of states. :func:`ordinary_rate` gives a request from an
outside dataset the counters of an ordinary request: live traffic always has counters, and with
none, "no counters" told the model which dataset a row came from.
"""

from __future__ import annotations

import hashlib
import random
import re
from collections import Counter
from collections.abc import Sequence

from merlon_train import audit, synthetic

# The normaliser upper-cases the method. CSIC's broken rows have a form body there.
_METHOD = re.compile(r"[A-Z][A-Z_-]{2,19}")

REASONS = (
    "not a request",
    "copy of a normal row",
    "no visible evidence",
    "path-only attack",
    "repeat",
)
# CSIC's static attacks are GETs for hidden files (``/productos.jsp.inc``) with no query or body.
# Its normal traffic has only a few distinct requests like that, so within CSIC the missing query
# says "attack" as well as the file name does, and paths deeper than its shop's (the probes append
# a file to another file's path) say it too. They are dropped; the clients generator teaches such
# probes among normal requests of the same shapes.
PATH_ONLY_SOURCES = {"csic"}


def is_request(parsed: dict) -> bool:
    """Whether a parsed state (``audit.parse_state``) has a real request method."""
    return bool(_METHOD.fullmatch(parsed["method"]))


def _path_only(parsed: dict) -> bool:
    return parsed["query"] in ({}, None, "") and parsed["body"] in ({}, None, "")


def _digest(text: str) -> bytes:
    return hashlib.sha1(text.encode(), usedforsecurity=False).digest()


def key(state: str, *, with_rate: bool = False) -> bytes:
    """A state's identity: without the rate line unless ``with_rate``."""
    return _digest(state if with_rate else audit._RATE_LINE.sub("", state))


def split_of(state: str, test: int, val: int) -> str:
    """``test`` for the first ``test`` of 100 buckets of the state (rate line aside), ``val`` for
    the next ``val``, else ``train``."""
    bucket = int.from_bytes(key(state)[:8], "big") % 100
    return "test" if bucket < test else "val" if bucket < test + val else "train"


def ordinary_rate(seed: str) -> dict:
    """The counters of an ordinary request (``synthetic._ordinary_rate``), fixed by ``seed``."""
    return synthetic._ordinary_rate(random.Random(f"rate:{seed}"))  # noqa: S311 (not security)


class Cleaner:
    """Keeps the rows that pass the fixes above, batch by batch. Rows of a later batch are also
    compared with the kept rows of earlier ones, and earlier rows always win."""

    def __init__(self) -> None:
        self._seen: set[tuple[bytes, int]] = set()
        self._normal: set[bytes] = set()
        self._normal_full: set[bytes] = set()
        # (source, split, reason) -> rows dropped; (source, split, "kept") -> rows kept
        self.stats: Counter = Counter()

    def keep(self, rows: Sequence[dict]) -> list[int]:
        """Indexes of ``rows`` (each with ``state``, ``malicious``, ``category``, ``source`` and
        ``split``) to keep, in order."""
        parsed = [audit.parse_state(r["state"]) for r in rows]
        for r, p in zip(rows, parsed, strict=True):
            if not r["malicious"] and is_request(p):
                self._normal.add(key(r["state"]))
                self._normal_full.add(key(r["state"], with_rate=True))
        kept = []
        for i, (r, p) in enumerate(zip(rows, parsed, strict=True)):
            reason = self._reason(r, p)
            self.stats[(r["source"], r["split"], reason or "kept")] += 1
            if reason is None:
                kept.append(i)
        return kept

    def _reason(self, r: dict, p: dict) -> str | None:
        """Why a row goes (the first reason that applies), or None."""
        if not is_request(p):
            return "not a request"
        label = int(r["malicious"])
        behavioural = bool(label) and r["category"] in audit.BEHAVIOURAL
        k = key(r["state"], with_rate=behavioural)
        if label and k in (self._normal_full if behavioural else self._normal):
            return "copy of a normal row"
        if label and audit.evidence(p, r["category"]) is None:
            return "no visible evidence"
        if label and r["source"].split("+")[0] in PATH_ONLY_SOURCES and _path_only(p):
            return "path-only attack"
        if (k, label) in self._seen:
            return "repeat"
        self._seen.add((k, label))
        return None

    def report(self) -> dict:
        """``{source: {split: {"kept": n, reason: n, ...}}}``."""
        out: dict = {}
        for (source, split, what), n in sorted(self.stats.items()):
            out.setdefault(source, {}).setdefault(split, {})[what] = n
        return out
