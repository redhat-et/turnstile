"""Full-stack e2e: Postgres + Turnstile app + mock vLLM + python gateway proxy,
all over real HTTP. mint key via manage.py, then exercise the gateway.
"""
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GATEWAY = REPO / "gateway"
GATEWAY_PY = GATEWAY / "python_proxy"
POSTGRES_IMAGE = "docker.io/library/postgres:16-alpine"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_port(port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"port {port} not up")


def _start_server(app_obj, port: int, env: dict, module: str):
    import uvicorn

    class _Server(uvicorn.Server):
        def install_signal_handlers(self):
            pass

    cfg = uvicorn.Config(app=app_obj, host="127.0.0.1", port=port, log_level="error")
    server = _Server(cfg)
    server._turnstile_env = env  # keep reference so env lives for the thread
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    _wait_port(port)
    return server, t


def _postgres() -> str:
    port = _free_port()
    name = f"turnstile-e2e-pg-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["podman", "run", "-d", "--name", name,
         "-e", "POSTGRES_USER=turnstile", "-e", "POSTGRES_PASSWORD=turnstile",
         "-e", "POSTGRES_DB=turnstile", "-p", f"{port}:5432", POSTGRES_IMAGE],
        check=True, capture_output=True)
    import psycopg
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            psycopg.connect(f"host=127.0.0.1 port={port} user=turnstile password=turnstile dbname=turnstile",
                            connect_timeout=2).close()
            break
        except Exception:
            time.sleep(0.5)
    else:
        subprocess.run(["podman", "rm", "-f", name], capture_output=True)
        pytest.skip("postgres container not ready")
    return name, f"postgresql+psycopg://turnstile:turnstile@127.0.0.1:{port}/turnstile"


@pytest.fixture(scope="session")
def e2e():
    pg_name, db_url = _postgres()
    servers: list = []
    try:
        env = {**os.environ, "DATABASE_URL": db_url}
        for cmd in (["db-init"], ["seed-user", "github:alice"], ["mint-key", "github:alice", "e2e"]):
            r = subprocess.run([sys.executable, "manage.py", *cmd], env=env, cwd=REPO,
                              capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
        key = next(l for l in r.stdout.splitlines() if l.startswith("ts-"))

        sys.path.insert(0, str(GATEWAY))
        sys.path.insert(0, str(GATEWAY_PY))

        os.environ["DATABASE_URL"] = db_url
        os.environ["SESSION_SECRET"] = "e2e-secret"
        os.environ["TURNSTILE_INTERNAL_SECRET"] = "e2e-internal"

        import app.main as app_mod
        app_port = _free_port()

        os.environ["UPSTREAM_KEY"] = "e2e-upstream"
        os.environ["MODEL"] = "qwen-flash"
        import mock_vllm
        mock_port = _free_port()

        os.environ["TURNSTILE_VALIDATE_URL"] = f"http://127.0.0.1:{app_port}/internal/v1/keys/validate"
        os.environ["TURNSTILE_USAGE_URL"] = f"http://127.0.0.1:{app_port}/internal/v1/usage"
        os.environ["TURNSTILE_INTERNAL_SECRET"] = "e2e-internal"
        os.environ["TURNSTILE_UPSTREAM_URL"] = f"http://127.0.0.1:{mock_port}/v1"
        os.environ["TURNSTILE_UPSTREAM_KEY"] = "e2e-upstream"
        import proxy as proxy_mod
        proxy_mod._cache.clear()
        proxy_port = _free_port()

        servers = [
            _start_server(app_mod.app, app_port, env, "app"),
            _start_server(mock_vllm.app, mock_port, env, "mock"),
            _start_server(proxy_mod.app, proxy_port, env, "proxy"),
        ]
        yield {
            "app": f"http://127.0.0.1:{app_port}",
            "mock": f"http://127.0.0.1:{mock_port}",
            "proxy": f"http://127.0.0.1:{proxy_port}",
            "key": key,
            "db_url": db_url,
        }
    finally:
        for s, t in servers:
            s.should_exit = True
            t.join(timeout=10)
        subprocess.run(["podman", "rm", "-f", pg_name], capture_output=True)
