# SPDX-License-Identifier: Apache-2.0
"""Judge service: wire validation, normalisation, deadlines and failure handling."""

from __future__ import annotations

import asyncio
import logging

import httpx
import pytest
from pydantic import ValidationError

from merlon_judge_service.app import create_app
from merlon_judge_service.backends.stub import StubBackend
from merlon_judge_service.wire import Question, build_answer, normalise

QUESTIONS = [
    {"id": "malicious", "type": "boolean", "text": "Is this an attack?"},
    {"id": "category", "type": "choice", "options": ["none", "sqli", "xss"]},
    {"id": "severity", "type": "scale", "options": ["1", "2", "3", "4", "5"]},
]


def client(backend=None, **kw) -> httpx.AsyncClient:
    app = create_app(backend or StubBackend(), **kw)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


async def post(c: httpx.AsyncClient, _state: str = "x", **extra):
    body = {"state": _state, "profile": "login", "deadlineMs": 200, "questions": QUESTIONS}
    return await c.post("/v1/judge", json=body | extra)


@pytest.mark.asyncio
async def test_answers_have_the_wire_shape() -> None:
    async with client() as c:
        r = await post(c, "GET /s?q=1 union select x")
    assert r.status_code == 200
    j = r.json()
    assert set(j) == {"answers", "model", "calibration", "latencyMs"}
    assert j["calibration"] == "none"  # calibration happens in Rust
    mal = j["answers"]["malicious"]
    assert set(mal["dist"]) == {"true", "false"}
    assert mal["dist"]["true"] > 0.9
    assert abs(sum(mal["dist"].values()) - 1.0) < 1e-6
    assert j["answers"]["category"]["dist"]["sqli"] > 0.8
    assert j["answers"]["severity"]["expected"] > 3
    assert "expected" in j["answers"]["severity"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad",
    [
        {"questions": []},
        {"questions": [{"id": "a", "type": "choice", "options": []}]},
        {"questions": [{"id": "a", "type": "boolean", "options": ["x"]}]},
        {"questions": [{"id": "a", "type": "choice", "options": [str(i) for i in range(21)]}]},
        {"questions": [{"id": "a", "type": "weird"}]},
        {"questions": [{"id": "bad id!", "type": "boolean"}]},
        {"questions": [*QUESTIONS, QUESTIONS[0]]},
        {"deadlineMs": 0},
        {"state": "x" * (64 * 1024 + 1)},
    ],
)
async def test_invalid_requests_are_rejected(bad) -> None:
    async with client() as c:
        r = await post(c, **bad)
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_deadline_gives_504_and_errors_give_502_without_echoing_content(caplog) -> None:
    async with client() as c:
        assert (await post(c, "STUB_SLOW", deadlineMs=50)).status_code == 504
        with caplog.at_level(logging.DEBUG):
            r = await post(c, "STUB_ERROR secret-token-abc123")
    assert r.status_code == 502
    assert "secret-token-abc123" not in r.text
    assert "secret-token-abc123" not in caplog.text


@pytest.mark.asyncio
async def test_saturation_is_refused_with_503() -> None:
    async with client(max_concurrency=1) as c:
        slow = asyncio.create_task(post(c, "STUB_SLOW", deadlineMs=3000))
        await asyncio.sleep(0.1)
        busy = await post(c, "hello")
        assert busy.status_code == 503
        assert (await slow).status_code == 200


@pytest.mark.asyncio
async def test_a_backend_returning_garbage_still_gives_valid_distributions() -> None:
    class Garbage:
        name = "garbage"

        def answer(self, state, questions):
            return {
                "malicious": {"true": float("nan"), "false": -3.0, "extra": 9.0},
                "category": {"sqli": 2.0, "xss": 2.0},
            }

    async with client(Garbage()) as c:
        r = await post(c, "x")
    j = r.json()
    assert j["answers"]["malicious"]["dist"] == {"true": 0.5, "false": 0.5}
    assert j["answers"]["category"]["dist"] == {"none": 0.0, "sqli": 0.5, "xss": 0.5}
    assert j["answers"]["severity"]["dist"]["3"] == pytest.approx(0.2)  # missing: uniform


def test_normalise_and_expected_value() -> None:
    q = Question(id="s", type="scale", options=["1", "2", "3"])
    assert normalise(q, {"1": 1, "2": 1, "3": 2}) == {"1": 0.25, "2": 0.25, "3": 0.5}
    a = build_answer(q, {"1": 1, "3": 1})
    assert a.expected == pytest.approx(2.0)
    assert a.confidence == pytest.approx(0.5)
    with pytest.raises(ValidationError):
        Question(id="c", type="choice", options=["a", "a"])


@pytest.mark.asyncio
async def test_healthz() -> None:
    async with client() as c:
        r = await c.get("/healthz")
    assert r.json() == {"status": "ok", "backend": "stub-1"}
