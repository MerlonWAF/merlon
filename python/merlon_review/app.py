# SPDX-License-Identifier: Apache-2.0
"""The review UI: FastAPI + Jinja + HTMX, no SPA (docs/design.md 5.10).

Single admin password, signed cookie session (SameSite=strict), CSRF token on every POST and
an audit log row for every request, including failed logins.
"""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from merlon_review import allowlist as al
from merlon_review import exports
from merlon_review.prelabel import QUESTIONS
from merlon_review.store import Store

HERE = Path(__file__).parent
CATEGORIES = [c for c in QUESTIONS[1]["options"] if c != "none"]
LOGIN_WINDOW_SECS = 300
LOGIN_MAX_FAILURES = 5
PAGE_SIZES = (25, 50, 100, 200)
STATUSES = ("pending", "labelled", "skipped")


@dataclass
class Settings:
    password: str
    db_path: str = "review.db"
    secret: str = field(default_factory=lambda: secrets.token_hex(32))
    redis_url: str | None = None
    https_only: bool = True
    hmac_key: str = ""  # rotating key for label ids in the training export (section 7)


def ago(seconds: float | None) -> str:
    """A short human age such as ``5 min`` or ``3 d``."""
    if seconds is None:
        return "-"
    s = max(0, round(seconds))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 129600:
        return f"{round(s / 3600)} h"
    return f"{round(s / 86400)} d"


def paging(page: int, per: int, total: int) -> dict:
    pages = max(1, -(-total // per))
    page = min(max(page, 1), pages)
    return {
        "page": page,
        "per": per,
        "total": total,
        "pages": pages,
        "first": 0 if total == 0 else (page - 1) * per + 1,
        "last": min(page * per, total),
    }


def create_app(settings: Settings, store: Store | None = None, redis=None) -> FastAPI:
    if not settings.password:
        raise ValueError("an admin password is required (MERLON_REVIEW_PASSWORD)")
    store = store or Store(settings.db_path)
    if redis is None and settings.redis_url:
        import redis as redis_lib

        redis = redis_lib.Redis.from_url(settings.redis_url)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["dict_merge"] = lambda a, b: {**a, **b}
    templates.env.filters["ago"] = ago
    app = FastAPI(title="Merlon review", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret,
        same_site="strict",
        https_only=settings.https_only,
        max_age=8 * 3600,
        session_cookie="merlon_review",
    )
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    failures: dict[str, list[float]] = {}

    @app.middleware("http")
    async def audit_and_headers(request: Request, call_next):
        response = await call_next(request)
        actor = request.session.get("user", "-") if "session" in request.scope else "-"
        store.audit(actor, f"{request.method} {request.url.path}", detail=str(response.status_code))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def user(request: Request) -> str:
        who = request.session.get("user")
        if not who:
            if request.headers.get("hx-request"):
                raise HTTPException(401, headers={"HX-Redirect": "/login"})
            raise HTTPException(303, headers={"Location": "/login"})
        return who

    def csrf_token(request: Request) -> str:
        if "csrf" not in request.session:
            request.session["csrf"] = secrets.token_urlsafe(24)
        return request.session["csrf"]

    async def check_csrf(request: Request, csrf: str = Form("")) -> None:
        sent = request.headers.get("x-csrf-token") or csrf
        want = request.session.get("csrf", "")
        if not want or not hmac.compare_digest(sent, want):
            raise HTTPException(403, "bad CSRF token")

    def page(request: Request, name: str, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(
            request, name, {"csrf": csrf_token(request), "user": request.session.get("user"), **ctx}
        )

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return page(request, "login.html", error=None)

    @app.post("/login")
    def login(request: Request, password: str = Form("")):
        ip = request.client.host if request.client else "?"
        now = time.time()
        recent = [t for t in failures.get(ip, []) if now - t < LOGIN_WINDOW_SECS]
        failures[ip] = recent
        if len(recent) >= LOGIN_MAX_FAILURES:
            return HTMLResponse("Too many failed attempts. Try again later.", status_code=429)
        if not hmac.compare_digest(password.encode(), settings.password.encode()):
            failures[ip].append(now)
            store.audit("-", "login_failed", detail=ip)
            return page(request, "login.html", error="Wrong password.")
        request.session.clear()  # new session on login
        request.session["user"] = "admin"
        csrf_token(request)
        store.audit("admin", "login")
        return RedirectResponse("/overview", status_code=303)

    @app.post("/logout", dependencies=[Depends(check_csrf)])
    def logout(request: Request):
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/")
    def home(request: Request, _: str = Depends(user)):
        # Old bookmarks such as /?status=labelled keep working; a bare / is the overview.
        query = request.url.query
        return RedirectResponse(f"/queue?{query}" if query else "/overview", status_code=303)

    @app.get("/queue", response_class=HTMLResponse)
    def queue(
        request: Request,
        status: str = "pending",
        reason: str | None = None,
        page_no: int = Query(1, alias="page", ge=1, le=100_000),
        per: int = Query(50),
        _: str = Depends(user),
    ):
        if status not in STATUSES:
            raise HTTPException(400, "bad status")
        if per not in PAGE_SIZES:
            raise HTTPException(400, "bad page size")
        _items, total = store.page(status, reason, 1, 1)
        pg = paging(page_no, per, total)
        items, _total = store.page(status, reason, pg["page"], per)
        return page(
            request,
            "queue.html",
            items=items,
            status=status,
            reason=reason,
            counts=store.counts(),
            pg=pg,
            sizes=PAGE_SIZES,
        )

    @app.get("/overview", response_class=HTMLResponse)
    def overview(request: Request, _: str = Depends(user)):
        return page(
            request,
            "overview.html",
            stats=store.stats(),
            now=time.time(),
            can_export_labels=bool(settings.hmac_key),
        )

    def download(rows, name: str, media: str) -> StreamingResponse:
        return StreamingResponse(
            rows,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/export/queue.{fmt}")
    def export_queue(
        fmt: str,
        status: str = "pending",
        reason: str | None = None,
        context: bool = False,
        who: str = Depends(user),
    ):
        if fmt not in ("csv", "jsonl") or status not in STATUSES:
            raise HTTPException(400, "bad export")
        if context and fmt != "jsonl":
            raise HTTPException(400, "the masked context is only available in JSON Lines")
        total = store.page(status, reason, 1, 1)[1]
        store.audit(
            who,
            "export_queue",
            fmt,
            f"status={status} reason={reason or '-'} rows={total} context={context}",
        )
        items = store.iter_items(status, reason)
        if fmt == "csv":
            return download(exports.queue_csv(items), f"merlon-queue-{status}.csv", "text/csv")
        return download(
            exports.queue_jsonl(items, context),
            f"merlon-queue-{status}.jsonl",
            "application/x-ndjson",
        )

    @app.get("/export/audit.csv")
    def export_audit(who: str = Depends(user)):
        store.audit(who, "export_audit", "csv", f"rows={store.audit_page(1, 1)[1]}")
        return download(exports.audit_csv(store.iter_audit()), "merlon-audit.csv", "text/csv")

    @app.post("/export/labels.jsonl", dependencies=[Depends(check_csrf)])
    def export_labels(who: str = Depends(user)):
        if not settings.hmac_key:
            raise HTTPException(503, "label export needs MERLON_REVIEW_HMAC_KEY")
        records = list(store.iter_label_records(settings.hmac_key.encode()))
        store.audit(who, "export_labels", "jsonl", f"rows={len(records)}")
        return download(exports.jsonl(records), "merlon-labels.jsonl", "application/x-ndjson")

    @app.get("/items/{request_id}", response_class=HTMLResponse)
    def item(request: Request, request_id: str, _: str = Depends(user)):
        found = store.get(request_id)
        if found is None:
            raise HTTPException(404)
        tpl = "_item.html" if request.headers.get("hx-request") else "item_page.html"
        return page(request, tpl, item=found, categories=CATEGORIES)

    @app.post("/items/{request_id}/label", dependencies=[Depends(check_csrf)])
    def label(
        request: Request,
        request_id: str,
        malicious: str = Form(...),
        category: str = Form("none"),
        severity: int = Form(1),
        note: str = Form(""),
        who: str = Depends(user),
    ):
        if malicious not in ("yes", "no") or category not in ["none", *CATEGORIES]:
            raise HTTPException(400, "bad label")
        if not 1 <= severity <= 5:
            raise HTTPException(400, "bad severity")
        is_mal = malicious == "yes"
        if is_mal and category == "none":
            raise HTTPException(400, "an attack needs a category")
        if not store.label(
            request_id,
            malicious=is_mal,
            category=category,
            severity=severity,
            reviewer=who,
            note=note,
        ):
            raise HTTPException(404)
        store.audit(who, "label", request_id, f"malicious={is_mal} category={category}")
        return item(request, request_id, who)

    @app.post("/items/{request_id}/skip", dependencies=[Depends(check_csrf)])
    def skip(request: Request, request_id: str, who: str = Depends(user)):
        store.skip(request_id)
        store.audit(who, "skip", request_id)
        return Response(status_code=204, headers={"HX-Redirect": "/queue"})

    @app.get("/lookup", response_class=HTMLResponse)
    def lookup_form(request: Request, _: str = Depends(user)):
        return page(request, "lookup.html", ref=None, found=None, queued=False, checked=False)

    @app.post("/lookup", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def lookup(request: Request, reference: str = Form(""), who: str = Depends(user)):
        reference = reference.strip()[:128]
        store.audit(who, "lookup", reference)
        client = al.lookup(redis, reference) if redis is not None else None
        in_queue = store.get(reference)
        if in_queue is not None:
            store.add_reason(reference, "appeal")
        return page(
            request,
            "lookup.html",
            ref=reference,
            found=client,
            queued=in_queue is not None,
            checked=True,
            redis_missing=redis is None,
        )

    @app.post("/allowlist/add", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def allow_add(
        request: Request,
        reference: str = Form(...),
        minutes: int = Form(60),
        who: str = Depends(user),
    ):
        if redis is None:
            raise HTTPException(503, "Redis is not configured")
        added = al.add(redis, reference.strip(), minutes * 60)
        if added is None:
            raise HTTPException(404, "unknown or expired reference id")
        store.audit(who, "allowlist_add", reference, f"{added['route']} for {minutes}m")
        return RedirectResponse("/allowlist", status_code=303)

    @app.post("/allowlist/remove", dependencies=[Depends(check_csrf)])
    def allow_remove(ip: str = Form(...), route: str = Form(...), who: str = Depends(user)):
        if redis is None:
            raise HTTPException(503, "Redis is not configured")
        al.remove(redis, ip, route)
        store.audit(who, "allowlist_remove", route)
        return RedirectResponse("/allowlist", status_code=303)

    @app.get("/allowlist", response_class=HTMLResponse)
    def allow_list(request: Request, _: str = Depends(user)):
        entries = al.active(redis) if redis is not None else []
        return page(
            request, "allowlist.html", entries=entries, now=time.time(), redis_missing=redis is None
        )

    @app.get("/audit", response_class=HTMLResponse)
    def audit(
        request: Request,
        page_no: int = Query(1, alias="page", ge=1, le=100_000),
        per: int = Query(50),
        _: str = Depends(user),
    ):
        if per not in PAGE_SIZES:
            raise HTTPException(400, "bad page size")
        pg = paging(page_no, per, store.audit_page(1, 1)[1])
        rows, _total = store.audit_page(pg["page"], per)
        return page(request, "audit.html", rows=rows, now=time.time(), pg=pg, sizes=PAGE_SIZES)

    return app
