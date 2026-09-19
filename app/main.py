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
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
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
    set_session_cookie,
)
from .db import Base, engine, get_db
from .models import ApiKey, Usage, User, audit

log = logging.getLogger("turnstile")
logging.basicConfig(level=logging.INFO)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
app = FastAPI(title="Turnstile", version="0.1.0")

Base.metadata.create_all(bind=engine)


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
    url, state = login_url(request)
    resp = RedirectResponse(url)
    resp.set_cookie("ts_oauth_state", state, httponly=True, samesite="lax", max_age=600)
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
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(config.COOKIE)
    return resp


# --------------------------------------------------------------------------- pages

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    token = request.cookies.get(config.COOKIE, "")
    session = security.verify_session(token) if token else None
    user = None
    if session and session.get("uid"):
        from .db import SessionLocal
        with SessionLocal() as db:
            user = db.get(User, session["uid"])
    return templates.TemplateResponse(request, "home.html", {"user": user, "csrf": security.csrf_token(user.id) if user else ""})


@app.get("/keys", response_class=HTMLResponse)
def keys_page(request: Request, user: User = Depends(active_user)):
    return templates.TemplateResponse(request, "keys.html", {"user": user, "csrf": security.csrf_token(user.id)})


@app.get("/approvals", response_class=HTMLResponse)
def approvals_page(request: Request, user: User = Depends(approver_user)):
    return templates.TemplateResponse(request, "approvals.html", {"user": user, "csrf": security.csrf_token(user.id)})


@app.get("/usage", response_class=HTMLResponse)
def usage_page(request: Request, user: User = Depends(active_user)):
    return templates.TemplateResponse(request, "usage.html", {"user": user, "csrf": security.csrf_token(user.id)})


# --------------------------------------------------------------------------- api: me / health

@app.get("/api/v1/me")
def api_me(user: User = Depends(current_user)):
    return {
        "id": user.id,
        "provider": user.provider,
        "subject": user.subject,
        "username": user.username,
        "display_name": user.display_name,
        "status": user.status,
        "role": user.role,
    }


@app.get("/api/health")
def api_health():
    ok, msg = config.seed_state()
    return {"status": "ok" if ok else "degraded", "seed": msg, "github_oauth": bool(config.GITHUB_CLIENT_ID)}


# --------------------------------------------------------------------------- api: access workflow

@app.post("/api/v1/access/request")
def access_request(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    if user.is_active:
        return {"status": user.status, "role": user.role}
    user.status = "pending"
    user.requested_at = datetime.now(timezone.utc)
    db.commit()
    audit(db, "access_requested", actor=user.id)
    db.commit()
    return {"status": user.status}


@app.get("/api/v1/access/requests")
def access_requests_list(user: User = Depends(approver_user), db: Session = Depends(get_db)):
    pending = db.query(User).filter(User.status == "pending").order_by(User.requested_at.asc()).all()
    return [
        {"id": u.id, "username": u.username, "provider": u.provider, "requested_at": u.requested_at,
         "display_name": u.display_name}
        for u in pending
    ]


class AccessDecision(BaseModel):
    user_id: str


@app.post("/api/v1/access/requests/{user_id}/approve")
def access_approve(user_id: str, request: Request, user: User = Depends(approver_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "no such user")
    target.status = "active"
    target.approved_by = user.id
    target.approved_at = datetime.now(timezone.utc)
    audit(db, "access_approved", actor=user.id, target=target.id)
    db.commit()
    return {"id": target.id, "status": target.status}


@app.post("/api/v1/access/requests/{user_id}/reject")
def access_reject(user_id: str, request: Request, user: User = Depends(approver_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "no such user")
    target.status = "rejected"
    audit(db, "access_rejected", actor=user.id, target=target.id)
    db.commit()
    return {"id": target.id, "status": target.status}


# --------------------------------------------------------------------------- api: keys

class KeyCreate(BaseModel):
    name: str
    expires_in: str | None = None  # e.g. "30d", "12h"; empty/null = no expiry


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


@app.post("/api/v1/keys")
def key_create(payload: KeyCreate, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    name = payload.name.strip()
    if not name or len(name) > 64:
        raise HTTPException(422, "name must be 1-64 chars")
    plaintext, key_hash, prefix = security.generate_key()
    expires_at = _parse_expiry(payload.expires_in)
    key = ApiKey(user_id=user.id, name=name, key_hash=key_hash, key_prefix=prefix, expires_at=expires_at)
    db.add(key)
    audit(db, "key_created", actor=user.id, target=user.id, detail={"prefix": prefix})
    db.commit()
    return {"id": key.id, "key": plaintext, "key_prefix": prefix, "name": name,
            "expires_at": expires_at, "note": "copy it now; shown only once"}


def _owned_key(db: Session, user: User, key_id: str) -> ApiKey:
    key = db.get(ApiKey, key_id)
    if key is None or key.user_id != user.id:
        raise HTTPException(404, "no such key")
    return key


@app.get("/api/v1/keys")
def key_list(user: User = Depends(active_user), db: Session = Depends(get_db)):
    keys = db.query(ApiKey).filter(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc()).all()
    return [
        {"id": k.id, "name": k.name, "key_prefix": k.key_prefix, "status": k.effective_status,
         "created_at": k.created_at, "expires_at": k.expires_at, "revoked_at": k.revoked_at,
         "last_used_at": k.last_used_at, "model_scopes": k.model_scopes}
        for k in keys
    ]


@app.get("/api/v1/keys/{key_id}")
def key_detail(key_id: str, user: User = Depends(active_user), db: Session = Depends(get_db)):
    key = _owned_key(db, user, key_id)
    return {"id": key.id, "name": key.name, "key_prefix": key.key_prefix, "status": key.effective_status,
            "created_at": key.created_at, "expires_at": key.expires_at, "revoked_at": key.revoked_at,
            "last_used_at": key.last_used_at, "model_scopes": key.model_scopes}


@app.delete("/api/v1/keys/{key_id}")
def key_revoke(key_id: str, request: Request, user: User = Depends(active_user), db: Session = Depends(get_db)):
    _require_csrf(request, user)
    key = _owned_key(db, user, key_id)
    if key.revoked_at is None:
        key.revoked_at = datetime.now(timezone.utc)
        audit(db, "key_revoked", actor=user.id, target=user.id, detail={"key_id": key.id})
        db.commit()
    return {"id": key.id, "status": key.effective_status}


# --------------------------------------------------------------------------- api: usage (filled in M3)

@app.get("/api/v1/usage")
def usage_list(
    request: Request,
    from_: str | None = Query(default=None, alias="from", description="ISO date or datetime"),
    to: str | None = Query(default=None),
    model: str | None = Query(default=None),
    key_id: str | None = Query(default=None),
    bucket: str = Query(default="daily"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(active_user),
    db: Session = Depends(get_db),
):
    if bucket not in ("daily", "hourly", "monthly"):
        raise HTTPException(422, "bucket must be daily, hourly, or monthly")
    conds = [Usage.user_id == user.id]
    if from_:
        conds.append(Usage.ts >= _parse_ts(from_, start=True))
    if to:
        conds.append(Usage.ts <= _parse_ts(to, start=False))
    if model:
        conds.append(Usage.model == model)
    if key_id:
        if db.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.user_id == user.id).one_or_none() is None:
            raise HTTPException(403, "not your key")
        conds.append(Usage.key_id == key_id)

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

    recent_rows = db.query(Usage).filter(*conds).order_by(Usage.ts.desc()) \
        .limit(page_size).offset((page - 1) * page_size).all()
    prefix = {k.id: k.key_prefix for k in db.query(ApiKey).filter(ApiKey.user_id == user.id).all()}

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


@app.get("/api/v1/usage/models")
def usage_models(user: User = Depends(active_user), db: Session = Depends(get_db)):
    rows = db.query(Usage.model).filter(Usage.user_id == user.id, Usage.model.isnot(None)) \
        .distinct().order_by(Usage.model).all()
    return {"models": [r[0] for r in rows]}


def _parse_ts(value: str, start: bool):
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise HTTPException(422, f"bad timestamp: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# --------------------------------------------------------------------------- internal (gateway -> app)

class InternalValidate(BaseModel):
    key: str
    model: str | None = None


class InternalUsage(BaseModel):
    events: list[dict]


@app.post("/internal/v1/keys/validate")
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


@app.post("/internal/v1/usage")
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
