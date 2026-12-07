"""Identity: GitHub OAuth (phase 1) plus user/session helpers.

GitHub is authentication only ("who are you"). Authorization is Turnstile's own:
a user is active if seeded out of band or approved by an approver. The provider
abstraction keeps the door open for an OIDC provider (phase 2), where subject
will be the IdP's stable subject identifier.
"""
from __future__ import annotations

import json
import secrets
import urllib.parse

import httpx
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .config import config
from .db import get_db
from .models import User, audit
from .security import sign_session, verify_session


# --------------------------------------------------------------------------- identity

class Identity:
    """Normalized identity from any provider."""

    def __init__(self, provider: str, subject: str, username: str, email: str | None = None,
                 display_name: str | None = None):
        self.provider = provider
        self.subject = subject
        self.username = username
        self.email = email
        self.display_name = display_name


def _gh_json(url: str, token: str | None = None, method: str = "GET",
             body: dict | None = None, timeout: float = 20.0) -> dict | None:
    headers = {"Accept": "application/json", "User-Agent": "turnstile"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with httpx.Client(timeout=timeout) as client:
        resp = client.request(method, url, headers=headers, json=body)
        if resp.status_code >= 400:
            resp.raise_for_status()
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()


def github_token_exchange(code: str) -> str:
    """Exchange an authorization code for a GitHub access token."""
    resp = httpx.post(
        f"{config.GITHUB_AUTH}/login/oauth/access_token",
        data={
            "client_id": config.GITHUB_CLIENT_ID,
            "client_secret": config.GITHUB_CLIENT_SECRET,
            "code": code,
        },
        headers={"Accept": "application/json"},
        timeout=20,
    )
    resp.raise_for_status()
    data = resp.json()
    token = data.get("access_token")
    if not token:
        raise HTTPException(403, "github token exchange failed")
    return token


def github_identity(access_token: str) -> Identity:
    me = _gh_json(f"{config.GITHUB_API}/user", access_token) or {}
    login = (me.get("login") or "").lower()
    if not login:
        raise HTTPException(403, "could not read github user")
    identity = Identity(
        provider="github",
        subject=login,  # phase 1: login is the stable per-provider id
        username=login,
        email=(me.get("email") or "").lower() or None,
        display_name=me.get("name"),
    )
    if config.GITHUB_ORG:
        orgs = _gh_json(f"{config.GITHUB_API}/user/orgs", access_token) or []
        if not any((o.get("login") or "").lower() == config.GITHUB_ORG.lower() for o in orgs):
            raise HTTPException(403, f"not a member of {config.GITHUB_ORG}")
    return identity


# --------------------------------------------------------------------------- seeding

def seeded_status_and_role(provider: str, identifier: str) -> tuple[str, str] | None:
    """Return (status, role) if this identity is seeded out of band, else None."""
    entry = f"{provider}:{identifier}".lower()
    if entry in config.APPROVERS:
        return "active", "approver"
    if entry in config.SEED_ACTIVE:
        return "active", "user"
    return None


def get_or_create_user(db: Session, identity: Identity) -> User:
    user = db.query(User).filter_by(provider=identity.provider, subject=identity.subject).one_or_none()
    if user is not None:
        return user
    seeded = seeded_status_and_role(identity.provider, identity.subject)
    if seeded:
        status, role = seeded
        audit(db, "seed_materialized", target=None,
             detail={"provider": identity.provider, "subject": identity.subject, "status": status, "role": role})
    else:
        status, role = "pending", "user"
    user = User(
        provider=identity.provider,
        subject=identity.subject,
        username=identity.username,
        email=identity.email,
        display_name=identity.display_name,
        status=status,
        role=role,
        requested_at=None if status == "active" else _now(),
    )
    db.add(user)
    db.flush()
    return user


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- request/session helpers

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(config.COOKIE, "")
    session = verify_session(token) if token else None
    if not session or not session.get("uid"):
        raise HTTPException(401, "not logged in")
    user = db.get(User, session["uid"])
    if user is None:
        raise HTTPException(401, "not logged in")
    return user


def active_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = current_user(request, db)
    if not user.is_active:
        raise HTTPException(403, "access pending approval")
    return user


def approver_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = current_user(request, db)
    if not user.is_approver:
        raise HTTPException(403, "approver role required")
    return user


def page_user(request: Request, db: Session = Depends(get_db)) -> User:
    """For HTML pages: unauthenticated browsers are sent to the SSO login."""
    token = request.cookies.get(config.COOKIE, "")
    session = verify_session(token) if token else None
    if not session or not session.get("uid"):
        raise HTTPException(302, headers={"Location": "/auth/login"})
    user = db.get(User, session["uid"])
    if user is None:
        raise HTTPException(302, headers={"Location": "/auth/login"})
    return user


def page_active_user(request: Request, db: Session = Depends(get_db)) -> User:
    """For HTML pages: send unauthenticated browsers to SSO; logged-in-but-not-active
    users get a 403 (see the HTML 403 handler)."""
    user = page_user(request, db)
    if not user.is_active:
        raise HTTPException(403, "access pending approval")
    return user


def page_approver_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = page_user(request, db)
    if not user.is_approver:
        raise HTTPException(403, "approver role required")
    return user


def set_session_cookie(response, user: User) -> None:
    payload = {"uid": user.id, "exp": _now().timestamp() + config.SESSION_TTL}
    response.set_cookie(
        config.COOKIE, sign_session(payload),
        httponly=True, samesite="lax", max_age=config.SESSION_TTL,
        secure=config.PUBLIC_URL.startswith("https://"),
    )


def login_url() -> str:
    state = secrets.token_hex(12)
    params = {
        "client_id": config.GITHUB_CLIENT_ID,
        "redirect_uri": f"{config.PUBLIC_URL}/auth/callback",
        "scope": "read:user read:org",
        "state": state,
    }
    return f"{config.GITHUB_AUTH}/login/oauth/authorize?" + urllib.parse.urlencode(params), state
