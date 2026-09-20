"""Playwright UI tests against the running compose stack (make up).

No real GitHub account: users are seeded directly and "logged in" by injecting a
signed ts_session cookie. Expects the stack at http://127.0.0.1:8100 (db on
:54331) — run `make up` first, or this suite via `make test-ui`.
"""
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

BASE = os.environ.get("TURNSTILE_UI_BASE_URL", "http://127.0.0.1:8100")
GATEWAY = os.environ.get("TURNSTILE_UI_GATEWAY_URL", "http://127.0.0.1:8060")
DB_URL = os.environ.get("TURNSTILE_UI_DB_URL", "postgresql+psycopg://turnstile:turnstile@127.0.0.1:54331/turnstile")
os.environ.setdefault("DATABASE_URL", DB_URL)
os.environ.setdefault("SESSION_SECRET", "dev-only-insecure-secret")


@pytest.fixture(scope="session")
def ui():
    import time

    import httpx
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if httpx.get(BASE + "/api/health", timeout=2).status_code == 200:
                break
        except Exception:
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError("app not ready at " + BASE)

    from app.db import SessionLocal
    from app.models import User, Usage

    with SessionLocal() as db:
        for subject, role in (("ui_user", "user"), ("ui_approver", "approver")):
            u = db.query(User).filter_by(provider="github", subject=subject).one_or_none()
            if u is None:
                db.add(User(provider="github", subject=subject, username=subject, status="active", role=role))
            else:
                u.status, u.role = "active", role
        p = db.query(User).filter_by(provider="github", subject="ui_pending").one_or_none()
        if p is None:
            db.add(User(provider="github", subject="ui_pending", username="ui_pending", status="pending"))
        else:
            p.status, p.role = "pending", "user"
        db.commit()

        uu = db.query(User).filter_by(provider="github", subject="ui_usage").one_or_none()
        if uu is None:
            uu = User(provider="github", subject="ui_usage", username="ui_usage", status="active")
            db.add(uu)
            db.commit()
        for model, inp, out in (
            ("deepseek-ai/DeepSeek-V4-Flash-0731", 100, 50),
            ("Inferact/Qwen3.8-Flash-Next-NVFP4", 200, 80),
        ):
            db.add(Usage(user_id=uu.id, model=model, input_tokens=inp, output_tokens=out,
                         total_tokens=inp + out, route="chat", duration_ms=10, status="ok"))
        db.commit()
    return {"base": BASE, "gateway": GATEWAY}


@pytest.fixture()
def login(context, ui):
    from app import security
    from app.config import config
    from app.db import SessionLocal
    from app.models import User

    def do(subject):
        from datetime import datetime, timezone

        with SessionLocal() as db:
            u = db.query(User).filter_by(provider="github", subject=subject).one()
        payload = {"uid": u.id, "exp": datetime.now(timezone.utc).timestamp() + 3600}
        context.add_cookies([{"name": config.COOKIE, "value": security.sign_session(payload), "url": ui["base"]}])
        return u.id

    return do
