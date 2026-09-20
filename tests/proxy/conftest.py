import socket
import sys
import threading
import time
from pathlib import Path

import pytest

GATEWAY_DIR = Path(__file__).resolve().parents[2] / "gateway"
sys.path.insert(0, str(GATEWAY_DIR))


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


def _make_mock(model: str, key: str = "", max_model_len: int | None = None):
    """Inline mock vLLM: requires `key` (when set) and serves one model."""
    import json
    import time
    import uuid

    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse, StreamingResponse

    app = FastAPI()

    def check(request):
        if key and request.headers.get("Authorization") != f"Bearer {key}":
            raise HTTPException(401, "missing/invalid upstream key")

    @app.get("/v1/models")
    def models(request: Request):
        check(request)
        data = [{"id": model, "object": "model", "created": 1, "owned_by": "mock-vllm"}]
        if max_model_len:
            data[0]["max_model_len"] = max_model_len
        return JSONResponse({"object": "list", "data": data})

    @app.post("/v1/chat/completions")
    def chat(request: Request, body: dict):
        check(request)
        msg = (body.get("messages") or [{}])
        last = msg[-1].get("content", "") if msg else ""
        payload = {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [{"index": 0, "finish_reason": "stop",
                        "message": {"role": "assistant", "content": f"echo: {last[:80]}"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30,
                      "prompt_tokens_details": {"cached_tokens": 3}},
        }
        if body.get("stream"):
            def gen():
                n = payload["choices"][0]["message"]["content"]
                for tok in n.split(" "):
                    chunk = {"id": payload["id"], "object": "chat.completion.chunk",
                            "created": payload["created"], "model": model,
                            "choices": [{"index": 0, "delta": {"content": tok + " "}, "finish_reason": None}]}
                    yield f"data: {json.dumps(chunk)}\n\n"
                final = {"id": payload["id"], "object": "chat.completion.chunk",
                        "created": payload["created"], "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        "usage": payload["usage"]}
                yield f"data: {json.dumps(final)}\n\n"
                yield "data: [DONE]\n\n"
            return StreamingResponse(gen(), media_type="text/event-stream")
        return JSONResponse(payload)

    return app


def _start_server(app, port: int):
    import uvicorn

    class _Server(uvicorn.Server):
        def install_signal_handlers(self):
            pass

    server = _Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    _wait_port(port)
    return server, t


@pytest.fixture()
def mock_server():
    """Start mock vLLM backends on demand; returns base /v1 url per call."""
    servers = []

    def start(model: str, key: str = "", max_model_len: int | None = None) -> str:
        port = _free_port()
        server, t = _start_server(_make_mock(model, key, max_model_len), port)
        servers.append((server, t))
        return f"http://127.0.0.1:{port}/v1"

    yield start
    for server, t in servers:
        server.should_exit = True
        t.join(timeout=10)


@pytest.fixture()
def proxy_client(mock_server, monkeypatch):
    import ts_gateway as gw

    base = mock_server("qwen-flash", key="upstream-secret", max_model_len=4096)
    monkeypatch.setattr(gw, "_upstreams", {"qwen-flash": {"url": base, "key": "upstream-secret"}})
    monkeypatch.setattr(gw, "CACHE_TTL", 60)
    monkeypatch.setattr(gw, "MODELS_TTL", 60)
    gw._cache.clear()
    gw._models_cache.clear()
    from fastapi.testclient import TestClient

    with TestClient(gw.app) as c:
        yield c


@pytest.fixture()
def auth_ok():
    return {"valid": True, "key_id": "k1", "key_name": "work", "user_id": "u1", "user_name": "modden"}
