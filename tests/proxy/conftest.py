import socket
import sys
import threading
import time
from pathlib import Path

import pytest

GATEWAY_DIR = Path(__file__).resolve().parents[2] / "gateway"
GATEWAY_PY_DIR = GATEWAY_DIR / "python_proxy"
sys.path.insert(0, str(GATEWAY_DIR))
sys.path.insert(0, str(GATEWAY_PY_DIR))


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_port(port: int, timeout: float = 15.0) -> None:
    import socket as s
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with s.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError("server did not start")


@pytest.fixture(scope="session")
def mock_upstream():
    import uvicorn

    port = _free_port()

    class _Server(uvicorn.Server):
        def install_signal_handlers(self):
            pass

    server = _Server(uvicorn.Config("mock_vllm:app", host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    _wait_port(port)
    yield f"http://127.0.0.1:{port}/v1"
    server.should_exit = True
    t.join(timeout=10)


@pytest.fixture()
def proxy_client(mock_upstream, monkeypatch):
    import proxy

    monkeypatch.setattr(proxy, "UPSTREAM_URL", mock_upstream)
    monkeypatch.setattr(proxy, "UPSTREAM_KEY", "upstream-secret")
    monkeypatch.setattr(proxy, "CACHE_TTL", 60)
    proxy._cache.clear()
    from fastapi.testclient import TestClient

    with TestClient(proxy.app) as c:
        yield c


@pytest.fixture()
def auth_ok():
    return {"valid": True, "key_id": "k1", "key_name": "work", "user_id": "u1", "user_name": "modden"}
