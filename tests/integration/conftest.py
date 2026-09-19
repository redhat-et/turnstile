import os
import socket
import subprocess
import time
import uuid

import pytest

POSTGRES_IMAGE = "docker.io/library/postgres:16-alpine"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="session")
def pg():
    """Throwaway Postgres container via podman (docker may not be running)."""
    port = _free_port()
    name = f"turnstile-pg-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["podman", "run", "-d", "--name", name,
         "-e", "POSTGRES_USER=turnstile", "-e", "POSTGRES_PASSWORD=turnstile",
         "-e", "POSTGRES_DB=turnstile", "-p", f"{port}:5432", POSTGRES_IMAGE],
        check=True, capture_output=True)
    import psycopg
    deadline = time.time() + 60
    ok = False
    while time.time() < deadline:
        try:
            psycopg.connect(f"host=127.0.0.1 port={port} user=turnstile password=turnstile dbname=turnstile",
                            connect_timeout=2).close()
            ok = True
            break
        except Exception:
            time.sleep(0.5)
    if not ok:
        subprocess.run(["podman", "logs", name], capture_output=False)
        subprocess.run(["podman", "rm", "-f", name], capture_output=True)
        pytest.skip("postgres container did not become ready")
    yield f"postgresql+psycopg://turnstile:turnstile@127.0.0.1:{port}/turnstile"
    subprocess.run(["podman", "rm", "-f", name], capture_output=True)


@pytest.fixture(scope="session")
def app_env(pg):
    os.environ["DATABASE_URL"] = pg
    os.environ["SESSION_SECRET"] = "test-session-secret"
    os.environ["GITHUB_CLIENT_ID"] = "test-client"
    os.environ["GITHUB_CLIENT_SECRET"] = "test-secret"
    os.environ["TURNSTILE_INTERNAL_SECRET"] = "test-internal-secret"
    os.environ["TURNSTILE_SEED_ACTIVE"] = ""
    os.environ["TURNSTILE_APPROVERS"] = ""
    import app.main as main_mod
    from app.db import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    return main_mod


@pytest.fixture()
def app(app_env):
    from app.db import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    return app_env


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient
    with TestClient(app.app) as c:
        yield c


@pytest.fixture()
def login(client, monkeypatch):
    """Log a user in via a fake GitHub OAuth callback."""
    from app import auth, main as main_mod

    def do(github_user: str = "modden", provider: str = "github"):
        monkeypatch.setattr(main_mod, "github_token_exchange", lambda code: "fake-token")
        monkeypatch.setattr(
            main_mod, "github_identity",
            lambda tok: auth.Identity(provider=provider, subject=github_user,
                                   username=github_user, email=None, display_name=None))
        client.cookies.set("ts_oauth_state", "s1")
        r = client.get("/auth/callback?code=c&state=s1")
        assert r.status_code in (200, 307), r.text
        return r
    return do


@pytest.fixture()
def csrf(client):
    def get():
        me = client.get("/api/v1/me").json()
        from app import security
        return security.csrf_token(me["id"])
    return get
