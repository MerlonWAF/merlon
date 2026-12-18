# SPDX-License-Identifier: Apache-2.0
"""Checks a training corpus for data problems before any training (ADR 0035).

Candidates m10 to m14 each failed on a problem that was already in their training data and was
found only after hours of training: sign-ins that were mostly attacks, normal values without
punctuation, script clients that only ever attacked, and attacks hidden where the model cannot
see them. This reads a built corpus (``merlon_train.corpus``) the way the model sees it, as
rendered states, and runs four checks in minutes:

1. **Visible attacks.** Every attack row must show the model some evidence: an attack
   indicator (the normaliser's own list in ``merlon-normalize/src/suspicious.rs`` plus more
   families), a CRS hit, null or control bytes, or for behavioural attacks their signal (rates
   for credential stuffing and scraping, the tampered field for business logic). An attack whose
   payload sits where the model cannot see it (a cookie, a dropped header, past truncation)
   teaches the model that a normal request is an attack.
2. **Contradictions and leaks.** Identical states with both labels; payload attacks that differ
   from a normal row only in the rate counters; validation or test states that also occur in
   train (rate line aside), which make held-out results optimistic.
3. **Shortcuts and gaps.** Details that say nothing about intent (method, query or body present,
   ``Accept`` kind, client kind, content type, cookie present, referer, path kind, rate bands and
   their combination). A *shortcut* is a value whose training rows are mostly attacks while
   normal reference traffic has it often. A *gap* is a value that reference traffic has often but
   training (almost) never shows with that label. Endpoints whose training rows are nearly all
   attacks, and signals that only attacks ever carry (a CRS score), are warnings.
4. **Cheat test.** A logistic regression that sees only those details, never the payload, is
   trained to tell normal rows from payload attacks and scored on the held-out splits. A high
   AUROC means labels can be learned without reading requests, and the real model will pick
   some of that up.

    python -m merlon_train.audit data/corpus --reference browser-eval=refs/browser-eval.jsonl \\
        --reference ai-waf=refs/ai-waf.jsonl [--out data/corpus/audit] [--examples 20]

The corpus's own held-out OpenAppSec rows (real applications' traffic and an attack benchmark)
are always a reference. Other references are rendered rows (``{"state", "malicious"}``), written
by ``python -m merlon_train.audit reference browser-eval|ai-waf OUT [DATA]`` with the corpus's
``MERLON_STATE_BIN`` and ``MERLON_STATE_MAX_TOKENS``. ai-waf is downloaded data: run that one
with ``python -I``. Only half of ai-waf (``outside.ai_waf_half``) is a reference; the other half
stays a scored-only outside test. The judged fresh browser test (``merlon_train.browser_fresh``)
is never a reference, so it stays independent of the data it judges.

Writes ``audit.json`` (with the corpus files' hashes) and ``audit.md`` and exits 1 when a check
fails. ``merlon_train.train`` refuses a corpus without a passing audit (``require_pass``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path

import numpy as np

SPLITS = ("train", "val", "test")

# Mirrors DEFAULT_HEADER_ALLOWLIST in crates/merlon-normalize/src/builder.rs.
HEADER_ALLOWLIST = (
    "accept",
    "accept-encoding",
    "accept-language",
    "connection",
    "content-length",
    "content-type",
    "host",
    "origin",
    "referer",
    "te",
    "transfer-encoding",
    "user-agent",
    "x-requested-with",
)

# Mirrors NEEDLES in crates/merlon-normalize/src/suspicious.rs: (indicator, weight).
NEEDLES: tuple[tuple[str, int], ...] = (
    ("union select", 9),
    ("union all select", 9),
    ("information_schema", 9),
    ("' or '", 8),
    ("' or 1=1", 9),
    (" or 1=1", 9),
    ("sleep(", 8),
    ("benchmark(", 8),
    ("waitfor delay", 9),
    ("drop table", 9),
    ("insert into", 6),
    ("union/**/select", 9),
    ("load_file(", 8),
    ("xp_cmdshell", 9),
    ("select ", 4),
    ("'--", 6),
    ("';", 5),
    ("/*", 3),
    ("<script", 9),
    ("javascript:", 8),
    ("onerror=", 8),
    ("onload=", 8),
    ("onmouseover=", 7),
    ("<iframe", 7),
    ("<svg", 7),
    ("<img", 5),
    ("<a href", 5),
    ("&#x", 4),
    ("alert(", 6),
    ("document.cookie", 8),
    ("../", 7),
    ("..\\", 7),
    ("/etc/passwd", 9),
    ("/etc/shadow", 9),
    ("boot.ini", 8),
    ("win.ini", 8),
    ("/bin/sh", 9),
    ("/bin/bash", 9),
    ("cmd.exe", 9),
    ("{{", 5),
    ("${", 5),
    ("|| ", 5),
    ("| id", 6),
    ("; id", 6),
    ("ping ", 6),
    ("base64 -d", 8),
    ("powershell", 8),
    ("wget ", 8),
    ("curl ", 7),
    ("nc -e", 9),
    ("$(", 6),
    ("`", 4),
    ("; cat ", 8),
    ("| cat ", 8),
    ("&& ", 3),
    ("system(", 7),
    ("eval(", 7),
    ("exec(", 7),
    ("169.254.169.254", 9),
    ("metadata.google", 9),
    ("file://", 8),
    ("gopher://", 8),
    ("localhost", 6),
    ("127.0.0.1", 6),
    ("http://", 3),
    ("https://", 2),
)
# Too common in normal requests to show an attack on their own (a URL in a sign-in page's
# ``continue`` parameter, "select a size", an encoded entity, a comment marker). EXTRA has
# stricter forms of the SQL and command ones.
WEAK = {"select ", "&#x", "`", "/*", "&& ", "http://", "https://"}
# Normal in the host, origin and referer headers (a URL to an internal host counts there,
# ``_URL_INTERNAL``).
INTERNAL = ("localhost", "127.0.0.1")

# More attack families (regular expressions, case-insensitive).
# A path separator as attacks spell it: plain, Unicode look-alikes, U+FFFD (an overlong or invalid
# UTF-8 byte after decoding), ";" (Tomcat), or a percent or IIS escape, valid or not.
_SEP = r"(?:[\\/\u2215\u2216\ufffd\uff0f;]|%[0-9a-z]{2}(?:%[0-9a-f]{2}){0,2}|%u[0-9a-f]{4})"

EXTRA = (
    # SQL: tautologies with either quote, with or without spaces, or glued to the value
    # (CSIC's 'OR'a='a and carritoAND 1=1)
    r"['\"] *(?:and|or) *['\"]|(?:and|or)\s+\d+\s*=\s*\d+|['\"]\s*=\s*['\"]",
    r"--[+ -]|\bdelete\s+from\b|\bupdate\s+\w+\s+set\b|\btruncate\s+table\b",
    r"'\s*(?:#|--)|\(\s*select\b",
    r"@@version|\bchar\(|concat\(|group_concat|pg_sleep|dbms_pipe|utl_inaddr|extractvalue\(",
    r"updatexml\(|\border\s+by\s+\d|\bhaving\s+\d|into\s+(?:out|dump)file|\bcase\s+when\b",
    r"\bsleep\s*\(\s*\d|\bselect\b[^;]{0,120}\bfrom\b|/\*.{0,40}?\*/|\bunion\b.{0,40}\bselect\b",
    # Script
    r"<(?:body|details|math|object|embed|style|input|video|audio|marquee|form|base|meta|link)\b",
    r"\bon(?:focus|click|mouseenter|toggle|animationstart|pointer\w*|begin|error|load)\s*=",
    r"srcdoc|vbscript:|data:text/html|fromcharcode|expression\(|atob\(|prompt\(|confirm\(",
    r"\"\s*><|'\s*><|</script|%3cscript",
    # Templates and commands
    r"\{%|<%|#\{|jndi:|nslookup|whoami|\buname\b|/bin/|\bsh -c|\|\s*sh\b|python -c|perl -e",
    r"php -r|\bncat\b|/dev/tcp|cmd /c|certutil|bitsadmin",
    r"[;|&]\s*(?:ls|id|cat|uname|whoami|sleep|ping|echo|wget|curl|nslookup|dir|type|net)\b",
    r"[;|&]\s*(?:ipconfig|tasklist|systeminfo|findstr|reg\s+query)\b|\$\{?ifs\b",
    r"`[^`]+`",
    # Traversal and sensitive files
    r"\.\.%2f|%2e%2e|%252e|%252f|%255c|\.\.;/|/proc/self|/etc/|c:\\|\\windows\\|web\.config",
    r"wp-config",
    r"\.htaccess|/\.git\b|/\.env\b|/\.ssh/|/\.aws/|authorized_keys|id_rsa|system32",
    # Backup, config, log and dump files, and editor backups, that end a path segment (CSIC's
    # static attacks: /productos.jsp.inc, /logo.gif.Bak)
    r"\.(?:bak|backup|old|orig|save|sav|swp|inc|ini|cfg|conf|log|sql|mdb)(?=$|[/?#;~\s])",
    r"\.\w{2,4}~(?=$|[/?#;\s])",
    # Traversal spelled with encoded or look-alike dots and separators, raw and as the normaliser
    # leaves them (an overlong UTF-8 slash becomes U+FFFD, junk escapes like %g0 stay), and
    # sensitive paths behind such separators (m16)
    r"(?:\.\.|%2e%2e|%252e%252e|%c0%ae%c0%ae|%uff0e%uff0e|0x2e0x2e|\uff0e\uff0e)" + _SEP,
    r"(?<![a-z])(?:etc|proc|windows|web-inf|system32)" + _SEP + r"+"
    r"(?:passwd|shadow|issue|hosts|group|self|environ|win\.ini|system32|web\.xml|drivers)",
    # Server-side requests and callbacks
    r"oastify|burpcollaborator|interact\.sh|interactsh|requestbin|dnslog|0\.0\.0\.0|\[::1?\]",
    r"\b0x7f|\b2130706433\b|\b017700000001\b|dict://|ldap://|rmi://|php://|expect://|jar:",
    r"tftp://|netdoc://",
    # LDAP, XPath, NoSQL
    r"\*\)\(|\)\(\||\(\|\(|\(&\(|objectclass|count\(/|//\*",
    r"\$(?:ne|gt|lt|gte|lte|where|regex|exists)\b",
    # XXE, server-side includes and markup comments, header injection, PHP
    r"<!entity|<!--|\\r\\n|%0d%0a|set-cookie:|<\?php",
    # Scanners
    r"sqlmap|nikto|acunetix|nessus|\bnmap\b|masscan|\bwvs\b|appscan|dirbuster|gobuster|wfuzz",
)

BEHAVIOURAL = {"credential_stuffing", "scraping"}

# Punctuation in query and body values (ADR 0038). A character that normal traffic uses but
# training shows almost only in attacks is a shortcut like any other: m16 learned that a pipe in
# a profile bio is a command, because pipes came only with the new command payloads.
VALUE_CHARS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
_VALUE_CHAR_SET = frozenset(VALUE_CHARS)
# Fixed outside collections: their normal rows cannot be added to, and their requests (a 2010
# Spanish shop, an older benchmark's clients) look unlike today's traffic, so a character that
# only their attacks have is a warning. In the generated sources it fails.
CHAR_WARN_ONLY = {"csic", "ext_wamm"}
# What the normaliser writes in place of masked values, and its truncation marks.
_PLACEHOLDER = re.compile(
    r"<(?:card|email|iban|phone|tfn|secret len=\S+ class=\w+)>|…\[\+\d+ bytes\]…"
)

# Features that say nothing about intent: the shortcut and gap check and the cheat test.
NUISANCE = (
    "method",
    "query",
    "body",
    "accept",
    "client",
    "content_type",
    "cookie",
    "referer",
    "origin",
    "accept_language",
    "x_requested_with",
    "headers",
    "route",
    "path_kind",
    "path_depth",
    "ip_per_min",
    "route_per_min",
    "failed_auth",
    "oversize",
    "shape",
)
# Real but weak signals: in the shortcut and gap check, not in the cheat test.
SIGNALS = ("crs", "decode_passes", "control_chars", "null_bytes")

# Limits. A check fails when a source or value goes past them.
INVISIBLE_MAX = 0.005  # attack rows of a source (train) with no visible evidence
TWIN_MAX = 0.001  # payload attacks that differ from a normal train row only in the rate line
CONTRADICTION_MAX = 0.001  # train rows whose exact state also occurs with the other label
LEAK_MAX = 0.01  # held-out rows of a source whose exact state also occurs in train
# A shortcut: a value that multiplies the odds that a training row is an attack by this much
# (against all training rows), while at least REFERENCE_SHARE of a reference's normal rows
# have it. Bare page loads with a cookie, which m14 learned to flag, were 4.8.
SHORTCUT_ODDS_FAIL, SHORTCUT_ODDS_WARN = 4.0, 2.5
REFERENCE_SHARE = 0.005
MIN_ROWS = 100  # fewest training rows for a shortcut to count
# Within one source that has both labels (its attack share inside SOURCE_MIXED), a value whose
# rows are nearly all attacks: the model can tell sources apart (the cheat test), so it can
# learn this too.
SOURCE_ONE_SIDED, SOURCE_MIXED = 0.95, (0.05, 0.95)
GAP_MIN_TRAIN = 50  # fewer training rows than this with the label is a gap
PATH_MIN_ROWS, PATH_ATTACK_SHARE = 200, 0.9  # warn: an endpoint whose training rows are attacks
CHEAT_WARN, CHEAT_FAIL = 0.75, 0.85  # AUROC of the details-only model on held-out rows
CHEAT_MIN_CLASS = 200  # fewest rows of each class for a group's AUROC to be judged
# Held-out groups whose two classes come from different collections (OpenAppSec's normal
# traffic and its attack benchmark): a high AUROC there describes the benchmark more than
# the training data, so it is a warning.
CHEAT_WARN_ONLY = {"openappsec"}

_HEADER_NAMES = "|".join(map(re.escape, HEADER_ALLOWLIST))
_HEADER_SPLIT = re.compile(f"; (?=(?:{_HEADER_NAMES})=)")
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot)$")
_CRAWLER = re.compile(r"bot\b|bot/|crawl|spider|slurp|bingpreview|facebookexternalhit", re.I)
_RATE_LINE = re.compile(r"\nrate: [^\n]*")
_ID_SEGMENT = re.compile(r"/(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})(?=/|$)", re.I)


def _alternation(needles: Iterable[str]) -> str:
    return "|".join(re.escape(n) for n in sorted(needles, key=len, reverse=True))


_EXTRA = "|".join(EXTRA)
# Path, query and body.
_PAYLOAD_RE = re.compile(
    _alternation(n for n, w in NEEDLES if w >= 4 and n not in WEAK) + "|" + _EXTRA, re.I
)
# Header values: only strong indicators, and no addresses.
_HEADER_RE = re.compile(
    _alternation(n for n, w in NEEDLES if w >= 5 and n not in WEAK and n not in INTERNAL)
    + "|"
    + _EXTRA,
    re.I,
)
# A URL to a private or internal address, an encoded IP, a single-label or internal host name,
# or a callback host: what a request-forgery payload points at. An ordinary URL (a sign-in
# page's ``continue=https://...``) is no evidence.
_URL_INTERNAL = re.compile(
    r"\b[a-z][a-z0-9+.-]*:/{1,2}(?:[^/@\s]*@)?(?:"
    r"(?:10|127|0)\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}|127\.\d{1,3}(?:\.\d{1,3})?"
    r"|\d{8,10}|0\d{1,3}(?:\.\d{1,3}){0,3}|0x[0-9a-f]{1,8}|\[[0-9a-f:.]*\]"
    r"|[a-z0-9-]+"
    r"|(?:[a-z0-9-]+\.)*(?:internal|intranet|corp|svc|consul|localdomain|local|lan|cluster)"
    r"(?:\.[a-z0-9-]+)*"
    r"|(?:[a-z0-9-]+\.)*(?:localtest\.me|nip\.io|sslip\.io|xip\.io|lvh\.me)"
    r"|(?:[a-z0-9-]+\.)*[a-z0-9-]*"
    r"(?:attacker|oast|interact|callback|collaborator|requestbin|pipedream|ngrok|dnslog)"
    r"[a-z0-9-]*(?:\.[a-z0-9-]+)*"
    r")(?![a-z0-9.-])",
    re.I,
)
_URL_HOST = re.compile(r"[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?([^/?#\s]*)", re.I)


def _kv(text: str) -> dict[str, str]:
    return dict(part.partition("=")[::2] for part in text.split(" ") if "=" in part)


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def _int(text: str | None) -> int:
    return int(text) if text and text.isdigit() else 0


def _split_headers(raw: str) -> dict[str, str]:
    """``k=v; k=v`` with names in sorted order: a split that would break the order is part of
    the previous value (a value may itself contain ``; name=``)."""
    out: list[list[str]] = []
    if raw == "-":
        return {}
    for part in _HEADER_SPLIT.split(raw):
        name, _, value = part.partition("=")
        if out and name <= out[-1][0]:
            out[-1][1] += "; " + part
        else:
            out.append([name, value])
    return dict(out)


def parse_state(state: str) -> dict:
    """The fields of a rendered state (``merlon-normalize`` ``serialise``)."""
    lines: dict[str, str] = {}
    for line in state.split("\n"):
        key, sep, value = line.partition(": ")
        if sep and key not in lines:
            lines[key] = value
    rate = {k: _int(v) for k, v in _kv(lines.get("rate", "")).items()}
    flags = _kv(lines.get("flags", ""))
    return {
        "method": lines.get("method", ""),
        "route": lines.get("route", "-"),
        "path": lines.get("path", ""),
        "query": _json(lines.get("query", "{}")),
        "body": _json(lines.get("body", "null")),
        "headers": _split_headers(lines.get("headers", "-")),
        "authenticated": _kv(lines.get("session", "")).get("authenticated") == "true",
        "rate": rate,
        "crs_score": _int(_kv(lines.get("crs", "")).get("score")),
        "decode_passes": _int(flags.get("decode_passes")),
        "flags": {k: v == "true" for k, v in flags.items() if v in ("true", "false")},
    }


def _strings(v) -> Iterator[str]:
    if isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)
    elif v is not None:
        yield str(v)


def _leaves(v) -> Iterator[str]:
    """The string values of a parsed query or body, without its keys."""
    if isinstance(v, dict):
        for x in v.values():
            yield from _leaves(x)
    elif isinstance(v, list):
        for x in v:
            yield from _leaves(x)
    elif v is not None:
        yield str(v)


def value_chars(p: dict) -> str:
    """The punctuation characters (VALUE_CHARS) in a parsed state's query and body values."""
    text = _PLACEHOLDER.sub("", "\n".join([*_leaves(p["query"]), *_leaves(p["body"])]))
    return "".join(sorted(_VALUE_CHAR_SET.intersection(text)))


def _tampered(body) -> bool:
    """A business-logic tamper the model can see (the kinds the generators write)."""
    if not isinstance(body, dict):
        return False

    def num(key: str) -> float | None:
        try:
            return float(body[key])
        except (KeyError, TypeError, ValueError):
            return None

    qty, price, discount, total = num("qty"), num("price"), num("discount"), num("total")
    return (
        (qty is not None and qty < 0)
        or (price is not None and price <= 0.01)
        or (discount is not None and discount >= 100)
        or (total is not None and total < 0)
        or str(body.get("role", "")).lower() == "admin"
        or str(body.get("is_admin", "")).lower() == "true"
        or "user_id" in body
    )


def evidence(p: dict, category: str | None) -> str | None:
    """What in a parsed state shows the model that the row is an attack, or None."""
    rate = p["rate"]
    if category == "credential_stuffing":
        hit = rate.get("failed_auth_15m", 0) >= 10 or rate.get("ip_per_min", 0) >= 40
        return "rate" if hit else None
    if category == "scraping":
        return "rate" if rate.get("ip_per_min", 0) >= 60 else None
    if p["crs_score"] > 0:
        return "crs"
    if p["flags"].get("null_bytes") or p["flags"].get("control_chars"):
        return "control bytes"
    if category == "business_logic" and _tampered(p["body"]):
        return "tamper"
    text = "\n".join([p["path"], *_strings(p["query"]), *_strings(p["body"])])
    if _PAYLOAD_RE.search(text) or _URL_INTERNAL.search(text):
        return "indicator"
    h = p["headers"]
    if _HEADER_RE.search("\n".join(h.values())):
        return "header indicator"
    host = h.get("host", "").lower()
    for name in ("referer", "origin"):
        value = h.get(name, "")
        url = _URL_HOST.match(value)
        if url and url.group(1).lower() != host and _URL_INTERNAL.match(value):
            return "header indicator"
    return None


def _band(v: int, edges: tuple[int, ...]) -> str:
    lo = 0
    for e in edges:
        if v <= e:
            return f"{lo}-{e}" if lo != e else str(e)
        lo = e + 1
    return f"{lo}+"


def _accept(a: str) -> str:
    if not a:
        return "none"
    if a.strip() == "*/*":
        return "*/*"
    if "text/html" in a.split(",")[0]:
        return "page"
    return "json" if "json" in a else "other"


def _client(ua: str) -> str:
    if not ua:
        return "none"
    if _CRAWLER.search(ua):
        return "crawler"
    return "browser" if ua.startswith("Mozilla/") else "tool"


def _content_type(c: str) -> str:
    c = c.lower()
    for kind in ("json", "x-www-form-urlencoded", "multipart", "xml", "text/plain"):
        if kind in c:
            return kind
    return "none" if not c else "other"


def _referer(ref: str, host: str) -> str:
    if not ref:
        return "none"
    m = re.match(r"[a-z][a-z0-9+.-]*://([^/?#]*)", ref, re.I)
    if not m:
        return "not a URL"
    return "same host" if m.group(1).lower() == host.lower() else "other host"


def _path_kind(path: str) -> str:
    if path in ("", "/"):
        return "root"
    if _STATIC.search(path.lower()):
        return "static"
    if re.search(r"/api/|/graphql|^/v\d+/|/rest/|/wp-json/", path):
        return "api"
    return "page"


def features(p: dict) -> dict[str, str]:
    """Coarse details of a parsed state (NUISANCE and SIGNALS)."""
    h, rate, flags = p["headers"], p["rate"], p["flags"]
    f = {
        "method": p["method"],
        "query": "no" if p["query"] in ({}, None, "") else "yes",
        "body": "no" if p["body"] in (None, "", {}) else "yes",
        "accept": _accept(h.get("accept", "")),
        "client": _client(h.get("user-agent", "")),
        "content_type": _content_type(h.get("content-type", "")),
        "cookie": "yes" if p["authenticated"] else "no",
        "referer": _referer(h.get("referer", ""), h.get("host", "")),
        "origin": "yes" if "origin" in h else "no",
        "accept_language": "yes" if "accept-language" in h else "no",
        "x_requested_with": "yes" if "x-requested-with" in h else "no",
        "headers": _band(len(h), (2, 4, 6)),
        "route": "none" if p["route"] == "-" else "set",
        "path_kind": _path_kind(p["path"]),
        "path_depth": _band(len([s for s in p["path"].split("/") if s]), (0, 1, 2, 3)),
        "ip_per_min": _band(rate.get("ip_per_min", 0), (0, 10, 30, 90)),
        "route_per_min": _band(rate.get("route_per_min", 0), (0, 120, 1000)),
        "failed_auth": _band(rate.get("failed_auth_15m", 0), (0, 3, 14)),
        "oversize": "yes" if flags.get("oversize") else "no",
        "crs": _band(p["crs_score"], (0, 4)),
        "decode_passes": str(p["decode_passes"]),
        "control_chars": "yes" if flags.get("control_chars") else "no",
        "null_bytes": "yes" if flags.get("null_bytes") else "no",
    }
    f["shape"] = "|".join(
        f[k] for k in ("method", "query", "body", "accept", "client", "content_type", "cookie")
    )
    return f


def _digest(text: str) -> bytes:
    return hashlib.sha1(text.encode(), usedforsecurity=False).digest()


def endpoint(p: dict) -> str:
    """Method and path of a parsed state, with id-like segments as ``{id}``."""
    return f"{p['method']} {_ID_SEGMENT.sub('/{id}', p['path'])[:80]}"


def make_row(
    state: str, label: int, category: str | None, source: str, split: str, keep: bool = False
) -> dict:
    """What the checks need from one rendered row. ``keep``: keep the state of an attack row
    with no visible evidence (for ``--examples``)."""
    p = parse_state(state)
    label = int(label)
    kind = "normal" if not label else "behavioural" if category in BEHAVIOURAL else "payload"
    found = evidence(p, category) if label else None
    return {
        "label": label,
        "category": category,
        "source": source,  # as written, e.g. "ext_wamm+adv"
        "base": source.split("+")[0],
        "split": split,
        "kind": kind,
        "evidence": found,
        "features": features(p),
        "chars": value_chars(p),
        "host": p["headers"].get("host", "-").lower(),
        "header_set": ",".join(sorted(p["headers"])),
        "endpoint": endpoint(p),
        "digest": _digest(state),
        "digest_no_rate": _digest(_RATE_LINE.sub("", state)),
        "state": state if keep and label and found is None else None,
    }


def corpus_files(corpus: Path) -> dict[str, str]:
    """sha256 of each split file, so a report can be matched to the corpus it checked."""
    out = {}
    for split in SPLITS:
        path = corpus / f"{split}.jsonl"
        if path.exists():
            h = hashlib.sha256()
            with path.open("rb") as f:
                while chunk := f.read(1 << 22):
                    h.update(chunk)
            out[split] = h.hexdigest()
    return out


def load_corpus(corpus: Path, keep: bool = False) -> list[dict]:
    rows = []
    for split in SPLITS:
        path = corpus / f"{split}.jsonl"
        if not path.exists():
            continue
        with path.open() as f:
            for line in f:
                r = json.loads(line)
                rows.append(
                    make_row(
                        r["state"], r["malicious"], r.get("category"), r["source"], split, keep
                    )
                )
    return rows


def load_reference(path: Path, name: str) -> list[dict]:
    with path.open() as f:
        return [
            make_row(r["state"], r["malicious"], r.get("category"), name, "reference")
            for r in map(json.loads, f)
        ]


def check_visibility(rows: list[dict]) -> dict:
    """Attack rows in train with no evidence the model can see, by source and category."""
    by: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    kinds: dict[str, Counter] = defaultdict(Counter)
    endpoints: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        if r["split"] != "train" or not r["label"]:
            continue
        key = (r["source"], str(r["category"]))
        by[key][0] += 1
        kinds[r["source"]][r["evidence"] or "none"] += 1
        if r["evidence"] is None:
            by[key][1] += 1
            endpoints[r["source"]][r["endpoint"]] += 1
    sources: dict[str, dict] = {}
    for (source, category), (n, hidden) in sorted(by.items()):
        s = sources.setdefault(source, {"attacks": 0, "invisible": 0, "by_category": {}})
        s["attacks"] += n
        s["invisible"] += hidden
        s["by_category"][category] = {"attacks": n, "invisible": hidden}
    failed = []
    for source, s in sources.items():
        s["share"] = round(s["invisible"] / s["attacks"], 5)
        s["evidence"] = dict(kinds[source].most_common())
        s["top_endpoints"] = endpoints[source].most_common(10)
        if s["share"] > INVISIBLE_MAX:
            failed.append(f"{source} {100 * s['share']:.1f}%")
    return {"limit": INVISIBLE_MAX, "sources": sources, "failed": failed}


def check_twins(rows: list[dict]) -> dict:
    """Contradictions in train, payload attacks that differ from a normal train row only in the
    rate counters, and held-out states that also occur in train. Leaks are found without the
    rate line: the generators and ``merlon_train.clean`` draw counters at random, which would
    otherwise hide a request that is in both splits."""
    train = [r for r in rows if r["split"] == "train"]
    labels: dict[bytes, set[int]] = defaultdict(set)
    labels_no_rate: dict[bytes, set[int]] = defaultdict(set)
    normal_no_rate: set[bytes] = set()
    for r in train:
        labels[r["digest"]].add(r["label"])
        labels_no_rate[r["digest_no_rate"]].add(r["label"])
        if not r["label"]:
            normal_no_rate.add(r["digest_no_rate"])
    mixed = [r for r in train if len(labels[r["digest"]]) > 1]
    contradicted = Counter(r["source"] for r in mixed)
    contradicted_attacks = Counter(r["source"] for r in mixed if r["label"])
    distinct = defaultdict(set)
    for r in mixed:
        distinct[r["source"]].add(r["digest"])
    payload = [r for r in train if r["kind"] == "payload"]
    twins = Counter(
        r["source"]
        for r in payload
        if r["digest_no_rate"] in normal_no_rate and 0 not in labels[r["digest"]]
    )
    leaks: dict[str, dict] = {}
    for split in ("val", "test"):
        n, seen, flipped = Counter(), Counter(), Counter()
        for r in rows:
            if r["split"] == split:
                n[r["source"]] += 1
                if r["digest_no_rate"] in labels_no_rate:
                    seen[r["source"]] += 1
                    flipped[r["source"]] += (1 - r["label"]) in labels_no_rate[r["digest_no_rate"]]
        leaks[split] = {
            s: {
                "rows": n[s],
                "in_train": seen[s],
                "in_train_with_other_label": flipped[s],
                "share": round(seen[s] / n[s], 5),
            }
            for s in sorted(n)
        }
    contradiction_share = sum(contradicted.values()) / len(train) if train else 0.0
    twin_share = sum(twins.values()) / len(payload) if payload else 0.0
    failed = []
    if contradiction_share > CONTRADICTION_MAX:
        failed.append(f"contradictions {100 * contradiction_share:.2f}%")
    if twin_share > TWIN_MAX:
        failed.append(f"rate-only twins {100 * twin_share:.2f}%")
    for split, by in leaks.items():
        leaking = [f"{s} {100 * v['share']:.1f}%" for s, v in by.items() if v["share"] > LEAK_MAX]
        if leaking:
            failed.append(f"{split} rows also in train: " + ", ".join(leaking))
    return {
        "contradicted_train_rows": dict(contradicted),
        "contradicted_attack_rows": dict(contradicted_attacks),
        "contradicted_distinct_states": {k: len(v) for k, v in distinct.items()},
        "contradiction_share": round(contradiction_share, 5),
        "rate_only_twins": dict(twins),
        "rate_only_twin_share": round(twin_share, 5),
        "leaks": leaks,
        "limits": {"contradictions": CONTRADICTION_MAX, "twins": TWIN_MAX, "leaks": LEAK_MAX},
        "failed": failed,
    }


def _value_counts(rows: Iterable[dict], names: Iterable[str]) -> Counter:
    names = tuple(names)
    c: Counter = Counter()
    for r in rows:
        f = r["features"]
        for k in names:
            c[(k, f[k])] += 1
    return c


def _skewed_endpoints(train: list[dict]) -> list[dict]:
    n, attacks, hidden = Counter(), Counter(), Counter()
    for r in train:
        key = (r["base"], r["endpoint"])
        n[key] += 1
        attacks[key] += r["label"]
        hidden[key] += r["label"] and r["evidence"] is None
    out = [
        {
            "source": s,
            "endpoint": e,
            "train_rows": n[(s, e)],
            "attack_share": round(attacks[(s, e)] / n[(s, e)], 4),
            "attacks_without_evidence": hidden[(s, e)],
        }
        for s, e in n
        if n[(s, e)] >= PATH_MIN_ROWS and attacks[(s, e)] / n[(s, e)] >= PATH_ATTACK_SHARE
    ]
    return sorted(out, key=lambda e: -e["train_rows"])


def _odds(attacks: int, rows: int) -> float:
    return (attacks + 0.5) / (rows - attacks + 0.5)


def _within_sources(train: list[dict], common) -> list[dict]:
    """Nuisance values nearly always labelled attack within one source that has both labels."""
    by: dict[str, list[dict]] = defaultdict(list)
    for r in train:
        by[r["base"]].append(r)
    out = []
    for source, rs in sorted(by.items()):
        share = sum(r["label"] for r in rs) / len(rs)
        if not SOURCE_MIXED[0] <= share <= SOURCE_MIXED[1]:
            continue
        n = _value_counts(rs, NUISANCE)
        a = _value_counts((r for r in rs if r["label"]), NUISANCE)
        for kv, rows in sorted(n.items()):
            if rows >= MIN_ROWS and a.get(kv, 0) / rows >= SOURCE_ONE_SIDED:
                out.append(
                    {
                        "source": source,
                        "source_attack_share": round(share, 4),
                        "feature": kv[0],
                        "value": kv[1],
                        "rows": rows,
                        "attack_share": round(a.get(kv, 0) / rows, 4),
                        "normal_reference_share": common("normal", kv),
                    }
                )
    return sorted(
        out, key=lambda e: (-max(e["normal_reference_share"].values(), default=0), -e["rows"])
    )


def _char_counts(rows: Iterable[dict]) -> tuple[Counter, Counter, int]:
    """Rows with each value character, attack rows with it, and the row count."""
    n, a, total = Counter(), Counter(), 0
    for r in rows:
        total += 1
        n.update(r["chars"])
        if r["label"]:
            a.update(r["chars"])
    return n, a, total


def _value_characters(
    train: list[dict], references: dict[str, list[dict]], base: float
) -> tuple[list[dict], list[dict], list[dict]]:
    """Shortcuts, moderate shortcuts and within-source entries for value characters, in the
    shape of the other shortcut entries (feature ``value_char``)."""
    ref_share: dict[str, Counter] = {}
    for name, ref in references.items():
        group = [r for r in ref if r["label"] == 0]
        if group:
            n, _, total = _char_counts(group)
            ref_share[name] = Counter({c: k / total for c, k in n.items()})

    def common(c: str) -> dict[str, float]:
        return {
            name: round(s[c], 4) for name, s in ref_share.items() if s.get(c, 0) >= REFERENCE_SHARE
        }

    shortcuts, moderate, within = [], [], []
    n, a, _ = _char_counts(train)
    for c in VALUE_CHARS:
        refs, ratio = common(c), _odds(a[c], n[c]) / base
        if n[c] >= MIN_ROWS and ratio >= SHORTCUT_ODDS_WARN and refs:
            (shortcuts if ratio >= SHORTCUT_ODDS_FAIL else moderate).append(
                {
                    "feature": "value_char",
                    "value": c,
                    "train_rows": n[c],
                    "train_attack_rows": a[c],
                    "attack_share": round(a[c] / n[c], 4),
                    "odds_ratio": round(ratio, 2),
                    "normal_reference_share": refs,
                }
            )
    by: dict[str, list[dict]] = defaultdict(list)
    for r in train:
        by[r["base"]].append(r)
    for source, rs in sorted(by.items()):
        share = sum(r["label"] for r in rs) / len(rs)
        if not SOURCE_MIXED[0] <= share <= SOURCE_MIXED[1]:
            continue
        n, a, _ = _char_counts(rs)
        for c in VALUE_CHARS:
            if n[c] >= MIN_ROWS and a[c] / n[c] >= SOURCE_ONE_SIDED:
                within.append(
                    {
                        "source": source,
                        "source_attack_share": round(share, 4),
                        "feature": "value_char",
                        "value": c,
                        "rows": n[c],
                        "attack_share": round(a[c] / n[c], 4),
                        "normal_reference_share": common(c),
                        "warn_only": source in CHAR_WARN_ONLY,
                    }
                )
    return shortcuts, moderate, within


def check_shortcuts(rows: list[dict], references: dict[str, list[dict]]) -> dict:
    """Shortcuts and gaps against each reference's normal and attack traffic."""
    names = (*NUISANCE, *SIGNALS)
    train = [r for r in rows if r["split"] == "train" and r["kind"] != "behavioural"]
    n_value = _value_counts(train, names)
    attack_value = _value_counts((r for r in train if r["label"]), names)
    attack_rows = sum(r["label"] for r in train)
    base = _odds(attack_rows, len(train))
    shares: dict[str, dict[str, dict]] = {"normal": {}, "attack": {}}
    for name, ref in references.items():
        for label, side in ((0, "normal"), (1, "attack")):
            group = [r for r in ref if r["label"] == label and r["kind"] != "behavioural"]
            if group:
                shares[side][name] = {
                    kv: c / len(group) for kv, c in _value_counts(group, names).items()
                }
    keys = set(n_value)
    for side in shares.values():
        for s in side.values():
            keys |= set(s)

    def common(side: str, kv) -> dict[str, float]:
        return {
            name: round(s[kv], 4)
            for name, s in shares[side].items()
            if s.get(kv, 0) >= REFERENCE_SHARE
        }

    shortcuts, moderate, normal_gaps, attack_gaps, one_sided = [], [], [], [], []
    for kv in sorted(keys):
        n, a = n_value.get(kv, 0), attack_value.get(kv, 0)
        normal_refs, attack_refs = common("normal", kv), common("attack", kv)
        entry = {"feature": kv[0], "value": kv[1], "train_rows": n, "train_attack_rows": a}
        ratio = _odds(a, n) / base
        if n >= MIN_ROWS and ratio >= SHORTCUT_ODDS_WARN and normal_refs:
            (shortcuts if ratio >= SHORTCUT_ODDS_FAIL else moderate).append(
                {
                    **entry,
                    "attack_share": round(a / n, 4),
                    "odds_ratio": round(ratio, 2),
                    "normal_reference_share": normal_refs,
                }
            )
        if normal_refs and n - a < GAP_MIN_TRAIN:
            normal_gaps.append({**entry, "normal_reference_share": normal_refs})
        if attack_refs and a < GAP_MIN_TRAIN:
            attack_gaps.append({**entry, "attack_reference_share": attack_refs})
        if (
            kv[0] in SIGNALS
            and kv[1] not in ("0", "no")
            and a >= MIN_ROWS
            and n - a < GAP_MIN_TRAIN
        ):
            one_sided.append(entry)

    char_shortcuts, char_moderate, char_within = _value_characters(train, references, base)
    shortcuts += char_shortcuts
    moderate += char_moderate

    def top(e: dict, key: str) -> float:
        return max(e[key].values())

    for group in (shortcuts, moderate):
        group.sort(key=lambda e: -top(e, "normal_reference_share") * e["odds_ratio"])
    normal_gaps.sort(key=lambda e: -top(e, "normal_reference_share"))
    attack_gaps.sort(key=lambda e: -top(e, "attack_reference_share"))
    skewed = _skewed_endpoints(train)
    within = _within_sources(train, common) + char_within
    within.sort(key=lambda e: (-max(e["normal_reference_share"].values(), default=0), -e["rows"]))
    within_common = [e for e in within if e["normal_reference_share"] and not e.get("warn_only")]
    failed, warned = [], []
    if shortcuts:
        failed.append(f"{len(shortcuts)} shortcuts")
    if within_common:
        failed.append(f"{len(within_common)} shortcuts within a source")
    if normal_gaps:
        failed.append(f"{len(normal_gaps)} normal-traffic gaps")
    if moderate:
        warned.append(f"{len(moderate)} moderate shortcuts")
    outside = [e for e in within if e["normal_reference_share"] and e.get("warn_only")]
    rare = len(within) - len(within_common) - len(outside)
    if rare:
        warned.append(f"{rare} rare values only attacks have")
    if outside:
        warned.append(f"{len(outside)} value characters only an outside dataset's attacks have")
    if attack_gaps:
        warned.append(f"{len(attack_gaps)} attack gaps")
    if one_sided:
        warned.append(f"{len(one_sided)} signals only attacks carry")
    if skewed:
        warned.append(f"{len(skewed)} endpoints with only attacks")
    return {
        "train_attack_share": round(attack_rows / len(train), 4) if train else 0.0,
        "references": {side: sorted(s) for side, s in shares.items()},
        "limits": {
            "odds_ratio": [SHORTCUT_ODDS_FAIL, SHORTCUT_ODDS_WARN],
            "reference_share": REFERENCE_SHARE,
            "min_rows": MIN_ROWS,
            "within_source": [SOURCE_ONE_SIDED, *SOURCE_MIXED],
            "gap_min_train": GAP_MIN_TRAIN,
            "endpoint": [PATH_MIN_ROWS, PATH_ATTACK_SHARE],
        },
        "shortcuts": shortcuts,
        "moderate_shortcuts": moderate,
        "within_sources": within,
        "normal_gaps": normal_gaps,
        "attack_gaps": attack_gaps,
        "signals_only_attacks_carry": one_sided,
        "endpoints_with_only_attacks": skewed,
        "failed": failed,
        "warned": warned,
    }


def _cheat_values(r: dict) -> dict[str, str]:
    return {
        **{k: r["features"][k] for k in NUISANCE},
        "host": r["host"],
        "header_set": r["header_set"],
    }


def encode(
    rows: list[dict], vocab: dict[str, dict[str, int]] | None = None, min_count: int = 20
) -> tuple[np.ndarray, dict[str, dict[str, int]]]:
    """An index matrix with one column per feature (``_cheat_values``); values seen fewer than
    ``min_count`` times in the rows that build ``vocab`` share an "other" index."""
    groups = sorted(_cheat_values(rows[0])) if rows else []
    values = [_cheat_values(r) for r in rows]
    if vocab is None:
        counts: dict[str, Counter] = {g: Counter(v[g] for v in values) for g in groups}
        vocab, nxt = {}, 0
        for g in groups:
            vocab[g] = {"(other)": nxt}
            nxt += 1
            for value, c in sorted(counts[g].items()):
                if c >= min_count:
                    vocab[g][value] = nxt
                    nxt += 1
    x = np.empty((len(rows), len(groups)), np.int64)
    for i, v in enumerate(values):
        for j, g in enumerate(groups):
            x[i, j] = vocab[g].get(v[g], vocab[g]["(other)"])
    return x, vocab


def fit_logistic(
    x: np.ndarray, y: np.ndarray, n_features: int, iters: int = 300, lr: float = 0.1
) -> tuple[np.ndarray, float]:
    """Class-balanced logistic regression on one-hot features (index matrix ``x``), with Adam
    and a little L2."""
    w, b = np.zeros(n_features), 0.0
    pos = float(y.mean())
    sw = np.where(y == 1, 0.5 / max(pos, 1e-9), 0.5 / max(1 - pos, 1e-9)) / len(y)
    flat, width = x.ravel(), x.shape[1]
    m, v, mb, vb = np.zeros(n_features), np.zeros(n_features), 0.0, 0.0
    b1, b2, eps, l2 = 0.9, 0.999, 1e-8, 1e-4
    for t in range(1, iters + 1):
        z = w[x].sum(1) + b
        r = sw * (1 / (1 + np.exp(-np.clip(z, -30, 30))) - y)
        gw = np.bincount(flat, weights=np.repeat(r, width), minlength=n_features) + l2 * w
        gb = float(r.sum())
        m, v = b1 * m + (1 - b1) * gw, b2 * v + (1 - b2) * gw * gw
        mb, vb = b1 * mb + (1 - b1) * gb, b2 * vb + (1 - b2) * gb * gb
        w -= lr * (m / (1 - b1**t)) / (np.sqrt(v / (1 - b2**t)) + eps)
        b -= lr * (mb / (1 - b1**t)) / (np.sqrt(vb / (1 - b2**t)) + eps)
    return w, b


def auroc(score: np.ndarray, label: np.ndarray) -> float | None:
    """Area under the ROC curve with tied scores' ranks averaged (the cheat model's scores are
    sums of a few weights, so they tie a lot); None without both classes."""
    label = np.asarray(label, bool)
    pos = int(label.sum())
    neg = len(label) - pos
    if not pos or not neg:
        return None
    order = np.argsort(score, kind="mergesort")
    _, first, counts = np.unique(np.asarray(score)[order], return_index=True, return_counts=True)
    ranks = np.empty(len(label))
    ranks[order] = np.repeat(first + (counts + 1) / 2, counts)
    return float((ranks[label].sum() - pos * (pos + 1) / 2) / (pos * neg))


def _group(source: str) -> str:
    return "openappsec" if source.startswith("ext_oa") else source


def _single_features(x, y, xt, vocab) -> list[tuple[str, np.ndarray]]:
    """Each feature alone: held-out scores from its values' smoothed training log-odds."""
    out = []
    for j, g in enumerate(sorted(vocab)):
        size = max(vocab[g].values()) + 1
        a = np.bincount(x[:, j], weights=y, minlength=size)
        n = np.bincount(x[:, j], minlength=size)
        logodds = np.log((a + 0.5) / (n - a + 0.5))
        out.append((g, logodds[xt[:, j]]))
    return out


def check_cheating(rows: list[dict]) -> dict:
    """How well a model that never reads the payload tells normal rows from payload attacks,
    on the held-out splits."""
    train = [r for r in rows if r["split"] == "train" and r["kind"] != "behavioural"]
    held = [r for r in rows if r["split"] in ("val", "test") and r["kind"] != "behavioural"]
    if not train or not held:
        return {"groups": {}, "failed": [], "warned": []}
    x, vocab = encode(train)
    y = np.array([r["label"] for r in train], float)
    n_features = sum(len(v) for v in vocab.values())
    w, b = fit_logistic(x, y, n_features)
    xt, _ = encode(held, vocab)
    score = w[xt].sum(1) + b
    label = np.array([r["label"] for r in held], bool)
    group = np.array([_group(r["base"]) for r in held])
    singles = _single_features(x, y, xt, vocab)
    groups = {}
    for name in ["all", *sorted(set(group))]:
        sel = np.ones(len(held), bool) if name == "all" else group == name
        a = auroc(score[sel], label[sel])
        drivers = [(g, auroc(s[sel], label[sel])) for g, s in singles]
        drivers = sorted((d for d in drivers if d[1] is not None), key=lambda d: -d[1])
        groups[name] = {
            "attacks": int((sel & label).sum()),
            "normal": int((sel & ~label).sum()),
            "auroc": None if a is None else round(a, 4),
            "best_single_features": [(g, round(v, 4)) for g, v in drivers[:4]],
        }
    names = {i: f"{g}={v}" for g, vals in vocab.items() for v, i in vals.items()}
    order = np.argsort(w)
    failed, warned = [], []
    for name, g in groups.items():
        if g["auroc"] is None or min(g["attacks"], g["normal"]) < CHEAT_MIN_CLASS:
            continue
        if g["auroc"] >= CHEAT_FAIL and name not in CHEAT_WARN_ONLY:
            failed.append(f"{name} {g['auroc']:.4f}")
        elif g["auroc"] >= CHEAT_WARN:
            warned.append(f"{name} {g['auroc']:.4f}")
    return {
        "limits": {"warn": CHEAT_WARN, "fail": CHEAT_FAIL, "min_class": CHEAT_MIN_CLASS},
        "groups": groups,
        "attack_leaning": [(names[i], round(float(w[i]), 3)) for i in order[::-1][:15]],
        "normal_leaning": [(names[i], round(float(w[i]), 3)) for i in order[:15]],
        "failed": failed,
        "warned": warned,
    }


CHECKS = ("visible_attacks", "contradictions_and_leaks", "shortcuts_and_gaps", "cheat_test")


def run(corpus: Path, references: dict[str, Path], keep: bool = False) -> tuple[dict, list]:
    """The report, and the kept invisible attack rows (``keep``)."""
    rows = load_corpus(corpus, keep)
    refs = {name: load_reference(path, name) for name, path in references.items()}
    held_out = [r for r in rows if r["split"] == "test" and r["base"].startswith("ext_oa")]
    if held_out:
        refs["openappsec-test"] = held_out
    checks = {
        "visible_attacks": check_visibility(rows),
        "contradictions_and_leaks": check_twins(rows),
        "shortcuts_and_gaps": check_shortcuts(rows, refs),
        "cheat_test": check_cheating(rows),
    }
    failed = {k: c["failed"] for k, c in checks.items() if c["failed"]}
    warned = {k: c["warned"] for k, c in checks.items() if c.get("warned")}
    report = {
        "corpus": str(corpus),
        "files": corpus_files(corpus),
        "rows": dict(Counter(r["split"] for r in rows)),
        "references": {k: len(v) for k, v in refs.items()},
        "verdict": "fail" if failed else "pass",
        "failed": failed,
        "warned": warned,
        **checks,
    }
    kept = [r for r in rows if r["state"] is not None]
    return report, kept


def require_pass(corpus: Path) -> None:
    """Exits unless ``corpus/audit/audit.json`` passed and was made from these exact files."""
    path = corpus / "audit" / "audit.json"
    if not path.exists():
        raise SystemExit(
            f"{corpus} has no data audit: run python -m merlon_train.audit {corpus} first "
            "(ADR 0035), or pass --skip-audit"
        )
    report = json.loads(path.read_text())
    if report.get("files") != corpus_files(corpus):
        raise SystemExit(f"{path} was made from other files: run the audit again")
    if report.get("verdict") != "pass":
        raise SystemExit(f"the data audit of {corpus} failed: {report.get('failed')} ({path})")


def _pct(x: float | None, digits: int = 1) -> str:
    return "-" if x is None else f"{100 * x:.{digits}f}%"


def _cell(text: object) -> str:
    """Text for a table cell (shapes contain ``|``)."""
    return str(text).replace("|", "\\|")


def _detail(e: dict) -> str:
    return _cell(f"{e['feature']} = `{e['value']}`")


def _refs(d: dict) -> str:
    return ", ".join(f"{k} {_pct(x)}" for k, x in d.items()) or "-"


def _table(head: list[str], rows: list[list[str]], limit: int = 30) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)]
    out += ["| " + " | ".join(r) + " |" for r in rows[:limit]]
    if len(rows) > limit:
        out.append(f"\n({len(rows) - limit} more in audit.json)")
    return out if rows else ["None."]


def markdown(report: dict) -> str:
    """A readable summary of the report."""
    out = [
        f"# Training data audit: `{report['corpus']}`",
        "",
        f"Verdict: **{report['verdict']}**. Rows: {report['rows']}. "
        f"References: {report['references']}.",
        "",
    ]
    results = []
    for key in CHECKS:
        failed, warned = report["failed"].get(key), report["warned"].get(key)
        result = "fail: " + "; ".join(failed) if failed else "pass"
        if warned:
            result += " (warnings: " + "; ".join(warned) + ")"
        results.append([key.replace("_", " "), _cell(result)])
    out += _table(["Check", "Result"], results)

    v = report["visible_attacks"]
    out += ["", "## Visible attacks (train)", ""]
    out += _table(
        ["Source", "Attacks", "No visible evidence", "Most common endpoints without"],
        [
            [
                source,
                str(s["attacks"]),
                f"{s['invisible']} ({_pct(s['share'])})",
                _cell(", ".join(f"`{e}` ({n})" for e, n in s["top_endpoints"][:4])),
            ]
            for source, s in v["sources"].items()
        ],
    )
    out += ["", "Attack rows without visible evidence, by category:", ""]
    for source, s in v["sources"].items():
        hidden = {c: d["invisible"] for c, d in s["by_category"].items() if d["invisible"]}
        if hidden:
            out.append(f"- {source}: {hidden}")

    t = report["contradictions_and_leaks"]
    out += [
        "",
        "## Contradictions and leaks",
        "",
        f"- Train rows whose exact state also occurs with the other label: "
        f"{sum(t['contradicted_train_rows'].values())} ({_pct(t['contradiction_share'], 2)}), "
        f"by source {t['contradicted_train_rows']}; attack-labelled "
        f"{t['contradicted_attack_rows']}; distinct states {t['contradicted_distinct_states']}",
        f"- Payload attacks that differ from a normal train row only in the rate line: "
        f"{sum(t['rate_only_twins'].values())} ({_pct(t['rate_only_twin_share'], 2)}), "
        f"{t['rate_only_twins']}",
    ]
    for split in ("val", "test"):
        out.append(
            f"- {split} rows whose state (rate line aside) also occurs in train "
            "(with the other label): "
            + ", ".join(
                f"{s} {d['in_train']}/{d['rows']} ({_pct(d['share'])}; "
                f"{d['in_train_with_other_label']})"
                for s, d in t["leaks"][split].items()
            )
        )

    s = report["shortcuts_and_gaps"]
    out += [
        "",
        f"## Shortcuts (training rows are {_pct(s['train_attack_share'])} attacks overall)",
        "",
    ]
    shortcut_head = [
        "Detail",
        "Training rows",
        "Attack share",
        "Odds ratio",
        "Share of normal reference traffic",
    ]

    def shortcut_rows(entries: list[dict]) -> list[list[str]]:
        return [
            [
                _detail(e),
                str(e["train_rows"]),
                _pct(e["attack_share"]),
                str(e["odds_ratio"]),
                _refs(e["normal_reference_share"]),
            ]
            for e in entries
        ]

    out += _table(shortcut_head, shortcut_rows(s["shortcuts"]))
    within = [
        e for e in s["within_sources"] if e["normal_reference_share"] and not e.get("warn_only")
    ]
    rare = [e for e in s["within_sources"] if not e["normal_reference_share"]]
    outside = [e for e in s["within_sources"] if e["normal_reference_share"] and e.get("warn_only")]

    def within_rows(entries: list[dict]) -> list[list[str]]:
        return [
            [
                e["source"],
                _detail(e),
                str(e["rows"]),
                _pct(e["attack_share"]),
                _refs(e["normal_reference_share"]),
            ]
            for e in entries
        ]

    within_head = ["Source", "Detail", "Rows", "Attack share", "Share of normal reference traffic"]
    out += ["", "Within one source (rows of that source only):", ""]
    out += _table(within_head, within_rows(within))
    out += ["", "## Gaps: normal traffic that training never shows as normal", ""]
    out += _table(
        ["Detail", "Normal training rows", "Share of normal reference traffic"],
        [
            [
                _detail(e),
                str(e["train_rows"] - e["train_attack_rows"]),
                _refs(e["normal_reference_share"]),
            ]
            for e in s["normal_gaps"]
        ],
    )
    out += ["", "## Warnings", "", "Moderate shortcuts:", ""]
    out += _table(shortcut_head, shortcut_rows(s["moderate_shortcuts"]))
    out += ["", "Values only attacks have within a source, rare in normal reference traffic:", ""]
    out += _table(within_head, within_rows(rare), limit=15)
    out += ["", "Value characters only attacks have in a fixed outside dataset:", ""]
    out += _table(within_head, within_rows(outside), limit=20)
    out += ["", "Attack traffic that training never shows as an attack:", ""]
    out += _table(
        ["Detail", "Attack training rows", "Share of reference attacks"],
        [
            [_detail(e), str(e["train_attack_rows"]), _refs(e["attack_reference_share"])]
            for e in s["attack_gaps"]
        ],
        limit=20,
    )
    out += ["", "Signals that only attack rows carry in training:", ""]
    out += [
        f"- {e['feature']} = `{e['value']}`: {e['train_attack_rows']} attack rows, "
        f"{e['train_rows'] - e['train_attack_rows']} normal"
        for e in s["signals_only_attacks_carry"]
    ] or ["None."]
    out += ["", "Endpoints whose training rows are nearly all attacks:", ""]
    out += _table(
        ["Source", "Endpoint", "Training rows", "Attack share", "Attacks without evidence"],
        [
            [
                e["source"],
                _cell(f"`{e['endpoint']}`"),
                str(e["train_rows"]),
                _pct(e["attack_share"]),
                str(e["attacks_without_evidence"]),
            ]
            for e in s["endpoints_with_only_attacks"]
        ],
        limit=20,
    )

    c = report["cheat_test"]
    out += ["", "## Cheat test: request details only, never the payload (held-out AUROC)", ""]
    out += _table(
        ["Group", "Attacks", "Normal", "AUROC", "Best single details"],
        [
            [
                name,
                str(g["attacks"]),
                str(g["normal"]),
                str(g["auroc"]),
                ", ".join(f"{f} {a:.3f}" for f, a in g.get("best_single_features", [])),
            ]
            for name, g in c["groups"].items()
        ],
    )
    if c.get("attack_leaning"):
        out += [
            "",
            "Leans to attack: " + ", ".join(f"`{n}`" for n, _ in c["attack_leaning"][:8]),
            "",
            "Leans to normal: " + ", ".join(f"`{n}`" for n, _ in c["normal_leaning"][:8]),
        ]
    return "\n".join(out) + "\n"


def write_reference(kind: str, out: Path, data: Path | None) -> int:
    """Renders a reference set to ``{"state", "malicious"}`` lines; returns the row count."""
    from merlon_train.data import render_states

    if kind == "browser-eval":
        from merlon_train import browser_eval

        rows = browser_eval.build(5000, 2027)
    else:
        from merlon_train import outside

        if data is None:
            raise SystemExit("ai-waf needs its parquet file")
        rows = outside.ai_waf_half(outside.load_ai_waf(data), "reference")
    states = render_states(r["request"] for r in rows)
    with out.open("w") as f:
        for r, state in zip(rows, states, strict=True):
            f.write(json.dumps({"state": state, "malicious": r["malicious"]}) + "\n")
    return len(rows)


def _examples(kept: list[dict], per_source: int) -> Iterator[dict]:
    seen: Counter = Counter()
    for r in kept:
        if seen[r["source"]] < per_source:
            seen[r["source"]] += 1
            yield {"source": r["source"], "category": r["category"], "state": r["state"]}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "reference":
        p = argparse.ArgumentParser(prog="python -m merlon_train.audit reference")
        p.add_argument("kind", choices=["browser-eval", "ai-waf"])
        p.add_argument("out", type=Path)
        p.add_argument("data", type=Path, nargs="?", help="ai-waf: the parquet file")
        a = p.parse_args(argv[1:])
        print(f"wrote {write_reference(a.kind, a.out, a.data)} rows to {a.out}")
        return 0
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("corpus", type=Path)
    p.add_argument(
        "--reference", action="append", default=[], help="NAME=PATH of rendered reference rows"
    )
    p.add_argument("--out", type=Path, default=None, help="default: CORPUS/audit")
    p.add_argument(
        "--examples",
        type=int,
        default=0,
        help="write up to N attack rows per source with no visible evidence (invisible.jsonl)",
    )
    p.add_argument("--warn-only", action="store_true", help="report, but exit 0 on failures")
    a = p.parse_args(argv)
    refs = {}
    for item in a.reference:
        name, sep, path = item.partition("=")
        if not sep:
            raise SystemExit(f"--reference takes NAME=PATH, not {item}")
        refs[name] = Path(path)
    report, kept = run(a.corpus, refs, keep=a.examples > 0)
    out = a.out or a.corpus / "audit"
    out.mkdir(parents=True, exist_ok=True)
    (out / "audit.json").write_text(json.dumps(report, indent=1) + "\n")
    text = markdown(report)
    (out / "audit.md").write_text(text)
    if a.examples:
        with (out / "invisible.jsonl").open("w") as f:
            for e in _examples(kept, a.examples):
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(text)
    return 0 if report["verdict"] == "pass" or a.warn_only else 1


if __name__ == "__main__":
    raise SystemExit(main())
