# SPDX-License-Identifier: Apache-2.0
"""Plain-language descriptions of the standard options, shared by the model backends.

LLM backends need words, not just option ids. Unknown options fall back to
their own name, so profiles can define their own questions.
"""

from __future__ import annotations

from merlon_judge_service.wire import Question

CATEGORY_TEXT = {
    "none": "normal, legitimate traffic",
    "sqli": "SQL injection",
    "xss": "cross-site scripting",
    "rce": "remote command or code execution",
    "path_traversal": "path traversal or local file access",
    "ssrf": "server-side request forgery",
    "credential_stuffing": "automated credential stuffing or password guessing",
    "scraping": "automated scraping or content harvesting",
    "business_logic": "business-logic abuse such as tampering with prices, quantities or roles",
}

SEVERITY_TEXT = {
    "1": "trivial or no impact",
    "2": "low: probing, scraping, minor abuse",
    "3": "medium: a working attempt with limited impact",
    "4": "high: likely data exposure or account compromise",
    "5": "critical: remote code execution or mass data theft",
}

DEFAULT_TEXT = {
    "malicious": "Is this request an attack or abuse attempt?",
    "category": "Which kind of attack or abuse is this request?",
    "severity": "How severe would this request be if it succeeded?",
}


def question_text(q: Question) -> str:
    return q.text or DEFAULT_TEXT.get(q.id) or q.id.replace("_", " ").capitalize() + "?"


def option_text(q: Question, option: str) -> str:
    if q.id == "category":
        return CATEGORY_TEXT.get(option, option)
    if q.id == "severity":
        return SEVERITY_TEXT.get(option, option)
    return option
