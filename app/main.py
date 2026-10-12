"""Turnstile - FastAPI application: server-rendered pages + HTTP API.

Identity (GitHub OAuth phase 1) -> access workflow (seeding/approval) ->
ts- API key management. The gateway validates keys and posts usage via
/internal/* endpoints guarded by a shared secret.
"""
from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import config
from . import security
from .auth import (
    active_user,
    approver_user,
    current_user,
    get_or_create_user,
    github_identity,
    github_token_exchange,
    login_url,
    page_active_user,
    page_approver_user,
    set_session_cookie,
)
from .db import Base, engine, get_db
from .models import ApiKey, MgmtKey, Usage, User, audit

log = logging.getLogger("turnstile")
logging.basicConfig(level=logging.INFO)
from .tracing import init_tracing

_tracing_on = init_tracing("turnstile-app")

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
app = FastAPI(
    title="Turnstile",
    version="0.1.0",
    openapi_tags=[
        {"name": "Access", "description": "Access request and approval workflow"},
        {"name": "Model Keys", "description": "Model API keys (ts-) for the gateway"},
        {"name": "Management Keys", "description": "Management keys (tm-) for this API"},
        {"name": "Models", "description": "Models the gateway serves"},
        {"name": "Users", "description": "User identity (any active user) and user directory (approvers only)"},
        {"name": "Usage", "description": "Token usage queries"},
        {"name": "System", "description": "Operational endpoints"},
        {"name": "internal", "description": "Gateway callbacks — used by the turnstile gateway only"},
    ],
)


_openapi_orig = app.openapi


def _openapi():
    if app.openapi_schema is not None:
        return app.openapi_schema
    schema = _openapi_orig()
    schema["paths"] = {p: v for p, v in schema["paths"].items()
                      if p.startswith("/api/") or p.startswith("/internal/")}
    app.openapi_schema = schema
    return schema


app.openapi = _openapi

Base.metadata.create_all(bind=engine)


# --------------------------------------------------------------------------- metrics (/metrics, prometheus)

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest

HTTP_REQUESTS = Counter("turnstile_http_requests_total", "HTTP requests served", ["method", "route", "status"])
GAUGE_KEYS_ACTIVE = Gauge("turnstile_keys_active", "Active model keys")
GAUGE_KEYS_REVOKED = Gauge("turnstile_keys_revoked", "Revoked model keys")
GAUGE_USERS_PENDING = Gauge("turnstile_users_pending", "Users pending approval")
GAUGE_MGMT_KEYS_ACTIVE = Gauge("turnstile_mgmt_keys_active", "Active management keys")


@app.middleware("http")
async def _metrics_http(request: Request, call_next):
    response = await call_next(request)
    route = request.scope.get("route")
    path = getattr(route, "path", None) or request.url.path
    HTTP_REQUESTS.labels(method=request.method, route=path, status=response.status_code).inc()
    return response


if _tracing_on:
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
    from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
    from .db import engine

    FastAPIInstrumentor.instrument_app(app)
    HTTPXClientInstrumentor().instrument()
    SQLAlchemyInstrumentor().instrument(engine=engine)


@app.get("/metrics", tags=["System"], include_in_schema=False)
def metrics(db: Session = Depends(get_db)):
    GAUGE_KEYS_ACTIVE.set(db.query(ApiKey).filter(ApiKey.revoked_at.is_(None)).count())
    GAUGE_KEYS_REVOKED.set(db.query(ApiKey).filter(ApiKey.revoked_at.isnot(None)).count())
    GAUGE_USERS_PENDING.set(db.query(User).filter(User.status == "pending").count())
    GAUGE_MGMT_KEYS_ACTIVE.set(db.query(MgmtKey).filter(MgmtKey.revoked_at.is_(None)).count())
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _require_csrf(request: Request, user: User) -> None:
    token = request.headers.get("X-CSRF-Token") or (request.headers.get("X-Csrf-Token"))
    if not security.verify_csrf(user.id, token):
        raise HTTPException(400, "csrf check failed")


def _internal_secret(request: Request) -> None:
    expected = config.INTERNAL_SHARED_SECRET
    if not expected:
        raise HTTPException(503, "TURNSTILE_INTERNAL_SECRET not configured")
    supplied = request.headers.get("X-Turnstile-Internal") or ""
    if not secrets.compare_digest(supplied, expected):
        raise HTTPException(401, "bad internal secret")


# --------------------------------------------------------------------------- auth routes

@app.get("/auth/login")
def auth_login(request: Request):
    if not config.GITHUB_CLIENT_ID:
        raise HTTPException(503, "GITHUB_CLIENT_ID not configured")
    url, state = login_url()
    resp = RedirectResponse(url)
    resp.set_cookie("ts_oauth_state", state, httponly=True, samesite="lax", max_age=600,
                   secure=config.PUBLIC_URL.startswith("https://"))
    return resp


@app.get("/auth/callback")
def auth_callback(request: Request, code: str = "", state: str = "", db: Session = Depends(get_db)):
    if not code or state != request.cookies.get("ts_oauth_state", "\0"):
        raise HTTPException(403, "state mismatch")
    token = github_token_exchange(code)
    identity = github_identity(token)
    user = get_or_create_user(db, identity)
    db.commit()
    resp = RedirectResponse("/")
    set_session_cookie(resp, user)
    resp.delete_cookie("ts_oauth_state")
    return resp


@app.post("/auth/logout")
async def auth_logout(request: Request, user: User = Depends(current_user)):
    form = await request.form()
    token = request.headers.get("X-CSRF-Token") or (form.get("csrf") or "")
    if not security.verify_csrf(user.id, token):
        raise HTTPException(400, "csrf check failed")
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(config.COOKIE)
    return resp


# --------------------------------------------------------------------------- pages

@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    token = request.cookies.get(config.COOKIE, "")
    session = security.verify_session(token) if token else None
    user = None
    if session and session.get("uid"):
        user = db.get(User, session["uid"])
    return templates.TemplateResponse(request, "home.html", {
        "user": user,
        "csrf": security.csrf_token(user.id) if user else "",
        "gateway_url": config.GATEWAY_URL,
        "models": available_models(db, user) if user else config.MODELS,
        "model_meta": config.MODEL_META,
    })


@app.exception_handler(HTTPException)
async def _http_exception_html_for_browsers(request: Request, exc: HTTPException):
    if exc.status_code == 403 and "text/html" in request.headers.get("accept", ""):
        user = None
        token = request.cookies.get(config.COOKIE, "")
        session = security.verify_session(token) if token else None
        if session and session.get("uid"):
            from .db import SessionLocal
            with SessionLocal() as db:
                user = db.get(User, session["uid"])
        return templates.TemplateResponse(
            request, "no_access.html",
            {"user": user, "csrf": security.csrf_token(user.id) if user else "", "reason": str(exc.detail)},
            status_code=403,
        )
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))


@app.get("/keys", response_class=HTMLResponse)
def keys_page(request: Request, user: User = Depends(page_active_user), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "keys.html", {
        "user": user,
        "csrf": security.csrf_token(user.id),
        "gateway_url": config.GATEWAY_URL,
        "models": available_models(db, user),
    })


@app.get("/approvals", response_class=HTMLResponse)
def approvals_page(request: Request, user: User = Depends(page_approver_user)):
    return templates.TemplateResponse(request, "approvals.html", {"user": user, "csrf": security.csrf_token(user.id)})


@app.get("/usage", response_class=HTMLResponse)
def usage_page(request: Request, user: User = Depends(page_active_user)):
    return templates.TemplateResponse(request, "usage.html", {"user": user, "csrf": security.csrf_token(user.id)})


@app.get("/mgmt-keys", response_class=HTMLResponse)
def mgmt_keys_page(request: Request, user: User = Depends(page_active_user)):
    return templates.TemplateResponse(request, "mgmt_keys.html", {"user": user, "csrf": security.csrf_token(user.id)})


@app.get("/models", response_class=HTMLResponse)
def models_page(request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "home.html", {
        "user": user,
        "csrf": security.csrf_token(user.id),
        "gateway_url": config.GATEWAY_URL,
        "models": available_models(db, user),
    })


# --------------------------------------------------------------------------- management-key auth (/api/v1, Bearer tm-)


def _responses(example: dict) -> dict:
    """OpenAPI response examples for machine-facing (/api/v1 + /internal) docs."""
    return {200: {"content": {"application/json": {"example": example}}}}


def _mgmt_key(request: Request, db: Session = Depends(get_db)) -> User:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing management key")
    key = auth[len("Bearer "):].strip()
    try:
        key_hash = security.hash_mgmt_key(key)
    except ValueError:
        raise HTTPException(401, "invalid management key")
    mk = db.query(MgmtKey).filter(MgmtKey.key_hash == key_hash).one_or_none()
    if mk is None or mk.revoked_at is not None:
        raise HTTPException(401, "invalid management key")
    user = db.get(User, mk.user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "user not active")
    mk.last_used_at = datetime.now(timezone.utc)
    db.commit()
    return user


def _mgmt_approver(user: User = Depends(_mgmt_key)) -> User:
    if not user.is_approver:
        raise HTTPException(403, "approver role required")
    return user


def _me(user: User) -> dict:
    return {
        "id": user.id,
        "provider": user.provider,
        "subject": user.subject,
        "username": user.username,
        "display_name": user.display_name,
        "status": user.status,
        "role": user.role,
    }


@app.get("/_ui/me", tags=["Users"])
def ui_me(user: User = Depends(current_user)):
    return _me(user)


@app.get("/api/v1/me", summary="Get current user", tags=["Users"], responses=_responses({"id": "f371e68e-d710-4807-bdfd-2ade08b0dfb3", "provider": "github", "subject": "octocat", "username": "octocat", "display_name": "Octo Cat", "status": "active", "role": "approver"}))
def api_me(user: User = Depends(_mgmt_key)):
    return _me(user)


@app.get("/api/health", summary="Service health", tags=["System"], responses=_responses({"status": "ok", "seed": "TURNSTILE_SEED_ACTIVE/TURNSTILE_APPROVERS configured", "github_oauth": True}))
def api_health():
    ok, msg = config.seed_state()
    return {"status": "ok" if ok else "degraded", "seed": msg, "github_oauth": bool(config.GITHUB_CLIENT_ID)}


# --------------------------------------------------------------------------- api: access workflow

class AccessDecision(BaseModel):
    user_id: str


@app.post("/_ui/access/request", tags=["Access"])
def ui_access_request(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _access_request(user, db)


def _access_request(user: User, db: Session) -> dict:
    if user.is_active:
        return {"status": user.status, "role": user.role}
    user.status = "pending"
    user.requested_at = datetime.now(timezone.utc)
    db.commit()
    audit(db, "access_requested", actor=user.id)
    db.commit()
    return {"status": user.status}


@app.get("/_ui/access/requests", tags=["Access"])
def ui_access_requests(user: User = Depends(approver_user), db: Session = Depends(get_db)):
    return _access_requests(db)


@app.get("/api/v1/access/requests", summary="List access requests", tags=["Access"], responses=_responses([{"id": "b71f2eaa-1111-2222-3333-444444444444", "username": "newbie", "provider": "github", "requested_at": "2026-09-20T12:00:00+00:00", "display_name": "New Bee"}]))
def api_access_requests(user: User = Depends(_mgmt_approver), db: Session = Depends(get_db)):
    return _access_requests(db)


def _access_requests(db: Session) -> list[dict]:
    pending = db.query(User).filter(User.status == "pending").order_by(User.requested_at.asc()).all()
    return [
        {"id": u.id, "username": u.username, "provider": u.provider, "requested_at": u.requested_at,
         "display_name": u.display_name}
        for u in pending
    ]


@app.post("/_ui/access/requests/{user_id}/approve", tags=["Access"])
def ui_access_approve(user_id: str, request: Request, user: User = Depends(approver_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _access_decide(db, user, user_id, "active")


@app.post("/api/v1/access/requests/{user_id}/approve", summary="Approve access request", tags=["Access"], responses=_responses({"id": "b71f2eaa-1111-2222-3333-444444444444", "status": "active"}))
def api_access_approve(user_id: str, user: User = Depends(_mgmt_approver), db: Session = Depends(get_db)):
    return _access_decide(db, user, user_id, "active")


@app.post("/_ui/access/requests/{user_id}/reject", tags=["Access"])
def ui_access_reject(user_id: str, request: Request, user: User = Depends(approver_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _access_decide(db, user, user_id, "rejected")


@app.post("/api/v1/access/requests/{user_id}/reject", summary="Reject access request", tags=["Access"], responses=_responses({"id": "b71f2eaa-1111-2222-3333-444444444444", "status": "rejected"}))
def api_access_reject(user_id: str, user: User = Depends(_mgmt_approver), db: Session = Depends(get_db)):
    return _access_decide(db, user, user_id, "rejected")


def _access_decide(db: Session, user: User, user_id: str, status: str) -> dict:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "no such user")
    target.status = status
    if status == "active":
        target.approved_by = user.id
        target.approved_at = datetime.now(timezone.utc)
    audit(db, "access_approved" if status == "active" else "access_rejected", actor=user.id, target=target.id)
    db.commit()
    return {"id": target.id, "status": target.status}


# --------------------------------------------------------------------------- api: model keys

class KeyCreate(BaseModel):
    name: str
    expires_in: str | None = None  # e.g. "30d", "12h"; empty/null = no expiry
    model_scopes: list[str] | None = None  # restrict to these models; empty/null = all models


def _parse_expiry(expires_in: str | None) -> datetime | None:
    if not expires_in:
        return None
    s = expires_in.strip().lower()
    unit = s[-1]
    try:
        n = int(s[:-1])
    except ValueError:
        raise HTTPException(422, "expires_in must look like '30d' or '12h'")
    if unit == "d":
        return datetime.now(timezone.utc) + timedelta(days=n)
    if unit == "h":
        return datetime.now(timezone.utc) + timedelta(hours=n)
    if unit == "m":
        return datetime.now(timezone.utc) + timedelta(minutes=n)
    raise HTTPException(422, "expires_in unit must be d, h, or m")


def available_models(db: Session, user: User) -> list[str]:
    """Models the gateway can serve: configured list, merged with models seen in usage."""
    configured = list(config.MODELS)
    used = [r[0] for r in db.query(Usage.model).filter(Usage.user_id == user.id, Usage.model.isnot(None)).distinct()]
    return sorted({m for m in configured + used if m})


@app.post("/_ui/keys", tags=["Model Keys"])
def ui_key_create(payload: KeyCreate, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _key_create(payload, user, db)


@app.post("/api/v1/keys", summary="Create model key", tags=["Model Keys"], responses=_responses({"id": "c1a9f0aa-aaaa-4bbb-8ccc-dddddddddddd", "key": "ts-1A2b3C4d5E6f_QwErTyUiOpAsDfGhJkLzXcVbNm", "key_prefix": "ts-1A2b3C4d5E6f...", "name": "work-laptop", "expires_at": None, "model_scopes": None, "note": "copy it now; shown only once"}))
def api_key_create(payload: KeyCreate, user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    return _key_create(payload, user, db)


def _key_create(payload: KeyCreate, user: User, db: Session) -> dict:
    name = payload.name.strip()
    if not name or len(name) > 64:
        raise HTTPException(422, "name must be 1-64 chars")
    scopes = [m.strip() for m in (payload.model_scopes or []) if m.strip()] or None
    if scopes and config.MODELS:
        unknown = [m for m in scopes if m not in config.MODELS]
        if unknown:
            raise HTTPException(422, f"not an available model: {unknown[0]}")
    plaintext, key_hash, prefix = security.generate_key()
    expires_at = _parse_expiry(payload.expires_in)
    key = ApiKey(user_id=user.id, name=name, key_hash=key_hash, key_prefix=prefix,
                expires_at=expires_at, model_scopes=scopes)
    db.add(key)
    audit(db, "key_created", actor=user.id, target=user.id, detail={"prefix": prefix, "model_scopes": scopes})
    db.commit()
    return {"id": key.id, "key": plaintext, "key_prefix": prefix, "name": name,
            "expires_at": expires_at, "model_scopes": scopes, "note": "copy it now; shown only once"}


def _owned_key(db: Session, user: User, key_id: str) -> ApiKey:
    key = db.get(ApiKey, key_id)
    if key is None or key.user_id != user.id:
        raise HTTPException(404, "no such key")
    return key


def _target_user_ids(user: User, user_id: str | None) -> list[str] | None:
    """Resolve a keys/usage `user_id` filter to user ids.
    me/absent -> self; `all` -> everyone (approver); an id -> that user
    (approver if not own). Returns None to mean "no user restriction".
    """
    if user_id in (None, "", "me"):
        return [user.id]
    if not user.is_approver:
        raise HTTPException(403, "approver role required")
    if user_id == "all":
        return None
    return [user_id]


def _user_list_rows(db: Session) -> list[dict]:
    users = db.query(User).filter(User.status == "active").order_by(User.username).all()
    return [{"id": u.id, "username": u.username} for u in users]


@app.get("/_ui/users", tags=["Users"])
def ui_user_list(user: User = Depends(active_user), db: Session = Depends(get_db)):
    if not user.is_approver:
        raise HTTPException(403, "approver role required")
    return _user_list_rows(db)


@app.get("/api/v1/users", summary="List users", tags=["Users"], responses=_responses([{"id": "f371e68e-d710-4807-bdfd-2ade08b0dfb3", "username": "octocat"}, {"id": "b71f2eaa-1111-2222-3333-444444444444", "username": "newbie"}]))
def api_user_list(user: User = Depends(_mgmt_approver), db: Session = Depends(get_db)):
    return _user_list_rows(db)


def _mgmt_keys_rows(user: User, db: Session) -> list[dict]:
    keys = db.query(MgmtKey).filter(MgmtKey.user_id == user.id).order_by(MgmtKey.created_at.desc()).all()
    return [{"id": k.id, "name": k.name, "key_prefix": k.key_prefix, "status": k.effective_status,
             "created_at": k.created_at, "last_used_at": k.last_used_at} for k in keys]


@app.get("/_ui/mgmt/keys", tags=["Management Keys"])
def ui_mgmt_key_list(user: User = Depends(active_user), db: Session = Depends(get_db)):
    return _mgmt_keys_rows(user, db)


@app.get("/api/v1/mgmt/keys", summary="List management keys", tags=["Management Keys"], responses=_responses([{"id": "d8b0c1aa-aaaa-4bbb-8ccc-dddddddddddd", "name": "ci-bot", "key_prefix": "tm-9Z8y7X6w5V4u...", "status": "active", "created_at": "2026-09-20T12:00:00+00:00", "last_used_at": "2026-09-20T13:00:00+00:00"}]))
def api_mgmt_key_list(user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    return _mgmt_keys_rows(user, db)


class MgmtKeyCreate(BaseModel):
    name: str


@app.post("/_ui/mgmt/keys", tags=["Management Keys"])
def ui_mgmt_key_create(payload: MgmtKeyCreate, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _mgmt_key_create(payload, user, db)


@app.post("/api/v1/mgmt/keys", summary="Create management key", tags=["Management Keys"], responses=_responses({"id": "d8b0c1aa-aaaa-4bbb-8ccc-dddddddddddd", "key": "tm-9Z8y7X6w5V4u_QwErTyUiOpAsDfGhJkLzXcVbNm", "key_prefix": "tm-9Z8y7X6w5V4u...", "name": "ci-bot", "note": "copy it now; shown only once"}))
def api_mgmt_key_create(payload: MgmtKeyCreate, user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    return _mgmt_key_create(payload, user, db)


def _mgmt_key_create(payload: MgmtKeyCreate, user: User, db: Session) -> dict:
    name = payload.name.strip()
    if not name or len(name) > 64:
        raise HTTPException(422, "name must be 1-64 chars")
    plaintext, key_hash, prefix = security.generate_mgmt_key()
    mk = MgmtKey(user_id=user.id, name=name, key_hash=key_hash, key_prefix=prefix)
    db.add(mk)
    audit(db, "mgmt_key_created", actor=user.id, target=user.id, detail={"prefix": prefix})
    db.commit()
    return {"id": mk.id, "key": plaintext, "key_prefix": prefix, "name": name, "note": "copy it now; shown only once"}


@app.delete("/_ui/mgmt/keys/{key_id}", tags=["Management Keys"])
def ui_mgmt_key_revoke(key_id: str, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    return _mgmt_key_revoke(db, user, key_id)


@app.delete("/api/v1/mgmt/keys/{key_id}", summary="Revoke management key", tags=["Management Keys"], responses=_responses({"id": "d8b0c1aa-aaaa-4bbb-8ccc-dddddddddddd", "status": "revoked"}))
def api_mgmt_key_revoke(key_id: str, user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    return _mgmt_key_revoke(db, user, key_id)


def _mgmt_key_revoke(db: Session, user: User, key_id: str) -> dict:
    mk = db.query(MgmtKey).filter(MgmtKey.id == key_id, MgmtKey.user_id == user.id).one_or_none()
    if mk is None:
        raise HTTPException(404, "no such key")
    if mk.revoked_at is None:
        mk.revoked_at = datetime.now(timezone.utc)
        audit(db, "mgmt_key_revoked", actor=user.id, target=user.id, detail={"key_id": mk.id})
        db.commit()
    return {"id": mk.id, "status": mk.effective_status}


@app.get("/_ui/keys", tags=["Model Keys"])
def ui_key_list(user: User = Depends(active_user), db: Session = Depends(get_db),
               user_id: str | None = Query(default=None)):
    return _key_list(user, db, user_id)


@app.get("/api/v1/keys", summary="List model keys", tags=["Model Keys"], responses=_responses([{"id": "c1a9f0aa-aaaa-4bbb-8ccc-dddddddddddd", "name": "work-laptop", "key_prefix": "ts-1A2b3C4d5E6f...", "status": "active", "created_at": "2026-09-20T12:00:00+00:00", "expires_at": None, "revoked_at": None, "last_used_at": "2026-09-20T13:00:00+00:00", "model_scopes": None}]))
def api_key_list(user: User = Depends(_mgmt_key), db: Session = Depends(get_db),
               user_id: str | None = Query(default=None)):
    return _key_list(user, db, user_id)


def _key_list(user: User, db: Session, user_id: str | None) -> list[dict]:
    ids = _target_user_ids(user, user_id)
    q = db.query(ApiKey)
    if ids is not None:
        q = q.filter(ApiKey.user_id.in_(ids))
    keys = q.order_by(ApiKey.created_at.desc()).all()
    return [
        {"id": k.id, "name": k.name, "key_prefix": k.key_prefix, "status": k.effective_status,
         "created_at": k.created_at, "expires_at": k.expires_at, "revoked_at": k.revoked_at,
         "last_used_at": k.last_used_at, "model_scopes": k.model_scopes}
        for k in keys
    ]


@app.get("/_ui/keys/{key_id}", tags=["Model Keys"])
def ui_key_detail(key_id: str, user: User = Depends(active_user), db: Session = Depends(get_db)):
    key = _owned_key(db, user, key_id)
    return {"id": key.id, "name": key.name, "key_prefix": key.key_prefix, "status": key.effective_status,
            "created_at": key.created_at, "expires_at": key.expires_at, "revoked_at": key.revoked_at,
            "last_used_at": key.last_used_at, "model_scopes": key.model_scopes}


@app.get("/api/v1/keys/{key_id}", summary="Get model key", tags=["Model Keys"], responses=_responses({"id": "c1a9f0aa-aaaa-4bbb-8ccc-dddddddddddd", "name": "work-laptop", "key_prefix": "ts-1A2b3C4d5E6f...", "status": "active", "created_at": "2026-09-20T12:00:00+00:00", "expires_at": None, "revoked_at": None, "last_used_at": "2026-09-20T13:00:00+00:00", "model_scopes": None}))
def api_key_detail(key_id: str, user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    key = _owned_key(db, user, key_id)
    return {"id": key.id, "name": key.name, "key_prefix": key.key_prefix, "status": key.effective_status,
            "created_at": key.created_at, "expires_at": key.expires_at, "revoked_at": key.revoked_at,
            "last_used_at": key.last_used_at, "model_scopes": key.model_scopes}


@app.delete("/_ui/keys/{key_id}", tags=["Model Keys"])
def ui_key_revoke(key_id: str, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    key = _owned_key(db, user, key_id)
    if key.revoked_at is None:
        key.revoked_at = datetime.now(timezone.utc)
        audit(db, "key_revoked", actor=user.id, target=user.id, detail={"key_id": key.id})
        db.commit()
    return {"id": key.id, "status": key.effective_status}


@app.delete("/api/v1/keys/{key_id}", summary="Revoke model key", tags=["Model Keys"], responses=_responses({"id": "c1a9f0aa-aaaa-4bbb-8ccc-dddddddddddd", "status": "revoked"}))
def api_key_revoke(key_id: str, user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    key = _owned_key(db, user, key_id)
    if key.revoked_at is None:
        key.revoked_at = datetime.now(timezone.utc)
        audit(db, "key_revoked", actor=user.id, target=user.id, detail={"key_id": key.id})
        db.commit()
    return {"id": key.id, "status": key.effective_status}


# --------------------------------------------------------------------------- api: usage (filled in M3)

def _parse_ts(value: str, start: bool):
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise HTTPException(422, f"bad timestamp: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _usage_conds(user: User, db: Session, from_, to, model, key_id, user_id) -> list:
    ids = _target_user_ids(user, user_id)
    conds = []
    if ids is not None:
        conds.append(Usage.user_id.in_(ids))
    if from_:
        conds.append(Usage.ts >= _parse_ts(from_, start=True))
    if to:
        conds.append(Usage.ts <= _parse_ts(to, start=False))
    if model:
        conds.append(Usage.model == model)
    if key_id:
        key = db.query(ApiKey).filter(ApiKey.id == key_id).one_or_none()
        if key is None or (key.user_id != user.id and not user.is_approver):
            raise HTTPException(403, "not your key")
        conds.append(Usage.key_id == key_id)
    return conds


def _usage_key_prefixes(db: Session, ids) -> dict:
    keyq = db.query(ApiKey)
    if ids is not None:
        keyq = keyq.filter(ApiKey.user_id.in_(ids))
    return {k.id: k.key_prefix for k in keyq.all()}


def _usage_rows(user: User, db: Session, from_, to, model, key_id, user_id, bucket, page, page_size) -> dict:
    if bucket not in ("daily", "hourly", "monthly"):
        raise HTTPException(422, "bucket must be daily, hourly, or monthly")
    conds = _usage_conds(user, db, from_, to, model, key_id, user_id)

    totals = db.execute(
        select(func.count(Usage.id),
              func.coalesce(func.sum(Usage.input_tokens), 0),
              func.coalesce(func.sum(Usage.output_tokens), 0),
              func.coalesce(func.sum(Usage.total_tokens), 0),
              func.coalesce(func.sum(Usage.cache_read_tokens), 0)).where(*conds)
    ).one()

    by_model = db.execute(
        select(Usage.model,
               func.count(Usage.id),
               func.coalesce(func.sum(Usage.total_tokens), 0)).where(*conds).group_by(Usage.model)
    ).all()

    by_key = db.execute(
        select(Usage.key_id, ApiKey.key_prefix,
               func.count(Usage.id),
               func.coalesce(func.sum(Usage.total_tokens), 0))
        .join(ApiKey, Usage.key_id == ApiKey.id, isouter=True)
        .where(*conds).group_by(Usage.key_id, ApiKey.key_prefix)
    ).all()

    bucket_sql = func.date_trunc({"daily": "day", "hourly": "hour", "monthly": "month"}[bucket], Usage.ts).label("ts")
    series = db.execute(
        select(bucket_sql,
               func.coalesce(func.sum(Usage.input_tokens), 0),
               func.coalesce(func.sum(Usage.output_tokens), 0),
               func.count(Usage.id)).where(*conds).group_by(bucket_sql).order_by(bucket_sql)
    ).all()

    recent_rows = db.query(Usage).filter(*conds).order_by(Usage.ts.desc(), Usage.id.desc()) \
        .limit(page_size).offset((page - 1) * page_size).all()
    prefix = _usage_key_prefixes(db, _target_user_ids(user, user_id))

    return {
        "totals": {"requests": totals[0], "input_tokens": int(totals[1]),
                   "output_tokens": int(totals[2]), "total_tokens": int(totals[3]),
                   "cache_read_tokens": int(totals[4])},
        "by_model": [{"model": r[0], "requests": r[1], "total_tokens": int(r[2])} for r in by_model],
        "by_key": [{"key_id": r[0], "key_prefix": r[1] or "", "requests": r[2], "total_tokens": int(r[3])} for r in by_key],
        "series": [{"ts": r[0], "input_tokens": int(r[1]), "output_tokens": int(r[2]), "requests": r[3]} for r in series],
        "recent": [{
            "ts": r.ts, "model": r.model, "key_prefix": prefix.get(r.key_id, ""),
            "input_tokens": r.input_tokens, "output_tokens": r.output_tokens,
            "total_tokens": r.total_tokens, "duration_ms": r.duration_ms, "status": r.status,
        } for r in recent_rows],
        "bucket": bucket, "page": page,
    }


def _usage_rows_raw(user: User, db: Session, from_, to, model, key_id, user_id, page, page_size) -> dict:
    conds = _usage_conds(user, db, from_, to, model, key_id, user_id)
    total_rows = db.query(func.count(Usage.id)).filter(*conds).scalar()
    rows = db.query(Usage).filter(*conds).order_by(Usage.ts.desc(), Usage.id.desc()) \
        .limit(page_size).offset((page - 1) * page_size).all()
    prefix = _usage_key_prefixes(db, _target_user_ids(user, user_id))
    return {
        "rows": [{
            "ts": r.ts, "model": r.model, "key_id": r.key_id, "key_prefix": prefix.get(r.key_id, ""),
            "user_id": r.user_id, "route": r.route,
            "input_tokens": r.input_tokens, "output_tokens": r.output_tokens,
            "total_tokens": r.total_tokens, "cache_read_tokens": r.cache_read_tokens,
            "duration_ms": r.duration_ms, "status": r.status, "request_id": r.request_id,
        } for r in rows],
        "total_rows": total_rows,
        "page": page,
    }


@app.get("/_ui/usage", tags=["Usage"])
def ui_usage_list(
    from_: str | None = Query(default=None, alias="from", description="ISO date or datetime"),
    to: str | None = Query(default=None),
    model: str | None = Query(default=None),
    key_id: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    bucket: str = Query(default="daily"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    format: str | None = Query(default=None, pattern="^(csv)?$"),
    user: User = Depends(active_user),
    db: Session = Depends(get_db),
):
    if format == "csv":
        return _usage_csv(user, db, from_, to, model, key_id, user_id)
    return _usage_rows(user, db, from_, to, model, key_id, user_id, bucket, page, page_size)


def _usage_csv(user: User, db: Session, from_, to, model, key_id, user_id) -> PlainTextResponse:
    import csv
    import io
    conds = _usage_conds(user, db, from_, to, model, key_id, user_id)
    rows = db.query(Usage).filter(*conds).order_by(Usage.ts.asc(), Usage.id.asc()).all()
    prefix = _usage_key_prefixes(db, _target_user_ids(user, user_id))
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ts", "model", "key_prefix", "key_id", "user_id", "route", "input_tokens",
                    "output_tokens", "total_tokens", "cache_read_tokens", "duration_ms", "status", "request_id"])
    for r in rows:
        writer.writerow([r.ts.isoformat() if r.ts else "", r.model, prefix.get(r.key_id, ""), r.key_id,
                        r.user_id, r.route, r.input_tokens, r.output_tokens, r.total_tokens,
                        r.cache_read_tokens, r.duration_ms, r.status, r.request_id])
    return PlainTextResponse(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="usage.csv"'},
    )


@app.get("/api/v1/usage", summary="List usage rows", tags=["Usage"], responses=_responses({"rows": [{"ts": "2026-09-20T12:00:00+00:00", "model": "deepseek-ai/DeepSeek-V4-Flash-0731", "key_id": "c1a9f0aa-aaaa-4bbb-8ccc-dddddddddddd", "key_prefix": "ts-1A2b3C4d5E6f...", "user_id": "4b57c0c0-0000-4aaa-9bbb-cccccccccccc", "route": "chat", "input_tokens": 6, "output_tokens": 2, "total_tokens": 8, "cache_read_tokens": 1, "duration_ms": 512, "status": "ok", "request_id": "req_9f8e7d6c"}], "total_rows": 3, "page": 1}))
def api_usage_list(
    from_: str | None = Query(default=None, alias="from", description="ISO date or datetime"),
    to: str | None = Query(default=None),
    model: str | None = Query(default=None),
    key_id: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(_mgmt_key),
    db: Session = Depends(get_db),
):
    return _usage_rows_raw(user, db, from_, to, model, key_id, user_id, page, page_size)


@app.get("/_ui/models", tags=["Models"])
def ui_models_list(user: User = Depends(active_user), db: Session = Depends(get_db)):
    return {"models": available_models(db, user)}


@app.get("/api/v1/models", summary="List models", tags=["Models"], responses=_responses({"models": ["deepseek-ai/DeepSeek-V4-Flash-0731", "Inferact/Qwen3.8-Flash-Next-NVFP4"]}))
def api_models_list(user: User = Depends(_mgmt_key), db: Session = Depends(get_db)):
    return {"models": available_models(db, user)}

# --------------------------------------------------------------------------- internal (gateway -> app)

class InternalValidate(BaseModel):
    key: str
    model: str | None = None


class InternalUsage(BaseModel):
    events: list[dict]


@app.post("/internal/v1/keys/validate", tags=["internal"], responses=_responses({"valid": True, "key_id": "f371e68e-d710-4807-bdfd-2ade08b0dfb3", "key_name": "ci-bot", "user_id": "4b57c0c0-0000-4aaa-9bbb-cccccccccccc", "user_name": "octocat", "model_scopes": ["deepseek-v4-flash"]}))
def internal_validate(payload: InternalValidate, request: Request, db: Session = Depends(get_db)):
    _internal_secret(request)
    try:
        key_hash = security.hash_key(payload.key)
    except ValueError:
        return {"valid": False, "reason": "invalid key format"}
    key = db.query(ApiKey).filter(ApiKey.key_hash == key_hash).one_or_none()
    if key is None:
        return {"valid": False, "reason": "key not found"}
    if key.revoked_at is not None:
        return {"valid": False, "reason": "revoked"}
    if key.expires_at is not None and key.expires_at <= datetime.now(timezone.utc):
        return {"valid": False, "reason": "expired"}
    user = db.get(User, key.user_id)
    if user is None or not user.is_active:
        return {"valid": False, "reason": "user not active"}
    if key.model_scopes and payload.model:
        if payload.model not in key.model_scopes:
            return {"valid": False, "reason": "model not in scopes"}
    key.last_used_at = datetime.now(timezone.utc)
    db.commit()
    return {"valid": True, "key_id": key.id, "key_name": key.name, "user_id": user.id,
            "user_name": user.username, "model_scopes": key.model_scopes}


@app.post("/internal/v1/usage", tags=["internal"], responses=_responses({"accepted": 3, "skipped": 1}))
def internal_usage(payload: InternalUsage, request: Request, db: Session = Depends(get_db)):
    _internal_secret(request)
    count = 0
    skipped = 0
    for ev in payload.events:
        if not isinstance(ev, dict):
            skipped += 1
            continue
        key_id = ev.get("key_id")
        user_id = ev.get("user_id")
        if not key_id and not user_id:
            skipped += 1
            continue
        key = db.get(ApiKey, key_id) if key_id else None
        usage = usage_from_event(ev, key)
        usage.user_id = user_id or (key.user_id if key else None)
        if not usage.user_id:
            skipped += 1
            continue
        db.add(usage)
        try:
            with db.begin_nested():
                db.flush()
            count += 1
        except IntegrityError:
            db.rollback()
            skipped += 1
    db.commit()
    return {"accepted": count, "skipped": skipped}


def usage_from_event(ev: dict, key: ApiKey | None):
    from .models import Usage
    return Usage(
        key_id=key.id if key else ev.get("key_id"),
        user_id=ev.get("user_id") or (key.user_id if key else None),
        model=ev.get("model"),
        route=ev.get("route"),
        input_tokens=ev.get("input_tokens", 0),
        output_tokens=ev.get("output_tokens", 0),
        total_tokens=ev.get("total_tokens", 0),
        cache_read_tokens=ev.get("cache_read_tokens", 0),
        duration_ms=ev.get("duration_ms"),
        status=ev.get("status", "ok"),
        request_id=ev.get("request_id"),
    )
