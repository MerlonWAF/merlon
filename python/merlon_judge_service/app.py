# SPDX-License-Identifier: Apache-2.0
"""The FastAPI app: ``POST /v1/judge``.

Privacy: this service never logs request content (the ``state`` field) and makes no
outbound network calls at runtime; models are fetched at build time.
"""

from __future__ import annotations

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, HTTPException

from merlon_judge_service.backends import Backend
from merlon_judge_service.wire import JudgeRequest, JudgeResponse, build_answer

log = logging.getLogger("merlon.judge")


def create_app(backend: Backend, *, max_concurrency: int = 4) -> FastAPI:
    """Builds the app around ``backend``.

    At most ``max_concurrency`` calls run at once; further calls are refused with 503 so
    the proxy fails over to its policy instead of queueing behind a slow model.
    """
    app = FastAPI(title="Merlon judge service", docs_url=None, redoc_url=None)
    pool = ThreadPoolExecutor(max_workers=max_concurrency, thread_name_prefix="judge")
    inflight = 0

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "backend": backend.name}

    @app.post("/v1/judge")
    async def judge(req: JudgeRequest) -> JudgeResponse:
        nonlocal inflight
        if inflight >= max_concurrency:
            raise HTTPException(status_code=503, detail="busy")
        inflight += 1
        started = time.perf_counter()
        try:
            loop = asyncio.get_running_loop()
            work = loop.run_in_executor(pool, backend.answer, req.state, req.questions)
            raw = await asyncio.wait_for(work, timeout=req.deadlineMs / 1000.0)
        except TimeoutError:
            raise HTTPException(status_code=504, detail="deadline exceeded") from None
        except Exception:
            # No exception text: it could echo request content.
            log.exception("backend failed")
            raise HTTPException(status_code=502, detail="backend error") from None
        finally:
            inflight -= 1
        answers = {q.id: build_answer(q, raw.get(q.id, {})) for q in req.questions}
        return JudgeResponse(
            answers=answers,
            model=backend.name,
            calibration="none",
            latencyMs=(time.perf_counter() - started) * 1000.0,
        )

    return app
