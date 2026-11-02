"""Mock vLLM backend for local/e2e testing of the gateway proxy.

OpenAI-compatible /v1/chat/completions (non-streaming + SSE) and /v1/models.
Optionally requires an upstream bearer key so the proxy's credential injection
can be verified (the client's ts- key must never appear here).

Run:  uvicorn mock_vllm:app --port 8050
Env:   MODEL (served model id, default "qwen-flash")
       UPSTREAM_KEY or EXPECTED_KEY (optional; validates Authorization)
       LOG_BODY, LOG_SAMPLE_RATE
       MOCK_LATENCY_MS, STREAM_DELAY_MS
       MOCK_PROMPT_TOKENS, MOCK_COMPLETION_TOKENS, MOCK_CACHED_TOKENS
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import random
import threading
import time
import uuid
from collections import deque
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

logging.basicConfig(level=os.environ.get("MOCK_LOG_LEVEL", "INFO"))
logger = logging.getLogger("mock_vllm")

app = FastAPI(title="mock-vllm")

MODEL = os.environ.get("MODEL", "qwen-flash")
EXPECTED_KEY = os.environ.get("EXPECTED_KEY") or os.environ.get("UPSTREAM_KEY", "")
LOG_BODY = os.environ.get("LOG_BODY", "").strip().lower() in {"1", "true", "yes", "on"}
LOG_SAMPLE_RATE = max(0.0, min(1.0, float(os.environ.get("LOG_SAMPLE_RATE", "1"))))
MOCK_LATENCY_MS = max(0, int(os.environ.get("MOCK_LATENCY_MS", "0")))
STREAM_DELAY_MS = max(0, int(os.environ.get("STREAM_DELAY_MS", "10")))
PROMPT_TOKENS = max(0, int(os.environ.get("MOCK_PROMPT_TOKENS", "10")))
COMPLETION_TOKENS = max(0, int(os.environ.get("MOCK_COMPLETION_TOKENS", "20")))
CACHED_TOKENS = max(0, int(os.environ.get("MOCK_CACHED_TOKENS", "3")))

_REQUESTS: deque[dict[str, Any]] = deque(maxlen=20)
_REQUESTS_LOCK = threading.Lock()


def _auth_matches(request: Request) -> bool:
    if not EXPECTED_KEY:
        return True
    return hmac.compare_digest(
        request.headers.get("Authorization", ""),
        f"Bearer {EXPECTED_KEY}",
    )


def _record(request: Request, body: dict[str, Any]) -> dict[str, Any]:
    auth = request.headers.get("Authorization", "")
    auth_hash = hashlib.sha256(auth.encode()).hexdigest()[:16] if auth else ""
    record: dict[str, Any] = {
        "method": request.method,
        "path": request.url.path,
        "host": request.headers.get("host", ""),
        "content_type": request.headers.get("content-type", ""),
        "user_agent": request.headers.get("user-agent", ""),
        "model": body.get("model", ""),
        "stream": bool(body.get("stream")),
        "auth_present": bool(auth),
        "auth_hash": auth_hash,
        "auth_ok": _auth_matches(request),
        "time": time.time(),
    }
    if LOG_BODY:
        record["body"] = body
    if random.random() <= LOG_SAMPLE_RATE:
        logger.info("mock request %s", json.dumps(record, sort_keys=True))
    with _REQUESTS_LOCK:
        _REQUESTS.append(record)
    return record


def _check_auth(request: Request) -> None:
    if not _auth_matches(request):
        logger.warning(
            "mock auth rejected auth_hash=%s auth_present=%s",
            hashlib.sha256(request.headers.get("Authorization", "").encode()).hexdigest()[:16],
            bool(request.headers.get("Authorization")),
        )
        raise HTTPException(401, "missing/invalid upstream key")


def _maybe_error(request: Request) -> JSONResponse | None:
    raw_status = request.headers.get("x-mock-status")
    if not raw_status:
        return None
    try:
        status = int(raw_status)
    except ValueError:
        return JSONResponse(
            {"error": {"message": "invalid x-mock-status", "code": "mock_bad_status"}},
            status_code=400,
        )
    if not 400 <= status <= 599:
        return JSONResponse(
            {"error": {"message": "x-mock-status must be 400..599", "code": "mock_bad_status"}},
            status_code=400,
        )
    return JSONResponse(
        {"error": {"message": f"mock error {status}", "code": "mock_error"}},
        status_code=status,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
def ready() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/debug/last")
def debug_last() -> dict[str, Any]:
    with _REQUESTS_LOCK:
        if not _REQUESTS:
            raise HTTPException(404, "no requests recorded")
        return _REQUESTS[-1]


@app.get("/v1/models")
def models(request: Request):
    _check_auth(request)
    _record(request, {})
    return {"object": "list", "data": [{"id": MODEL, "object": "model", "owned_by": "mock-vllm"}]}


def _reply(model: str, req: dict) -> dict:
    msg = (req.get("messages") or [{}])
    last = msg[-1].get("content", "") if msg else ""
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "finish_reason": "stop",
                    "message": {"role": "assistant", "content": f"echo: {last[:80]}"}}],
        "usage": {"prompt_tokens": PROMPT_TOKENS, "completion_tokens": COMPLETION_TOKENS,
                  "total_tokens": PROMPT_TOKENS + COMPLETION_TOKENS,
                  "prompt_tokens_details": {"cached_tokens": CACHED_TOKENS}},
    }


@app.post("/v1/chat/completions")
def chat(request: Request, body: dict):
    _check_auth(request)
    error = _maybe_error(request)
    if error is not None:
        return error
    _record(request, body)
    if MOCK_LATENCY_MS:
        time.sleep(MOCK_LATENCY_MS / 1000)
    model = body.get("model") or MODEL
    if body.get("stream"):
        def gen():
            payload = _reply(model, body)
            n = payload["choices"][0]["message"]["content"]
            for tok in n.split(" "):
                chunk = {"id": payload["id"], "object": "chat.completion.chunk", "created": payload["created"],
                        "model": model,
                        "choices": [{"index": 0, "delta": {"content": tok + " "}, "finish_reason": None}]}
                yield f"data: {json.dumps(chunk)}\n\n"
                if request.headers.get("x-mock-abort", "").lower() in {"1", "true", "yes", "on"}:
                    return
                if STREAM_DELAY_MS:
                    time.sleep(STREAM_DELAY_MS / 1000)
            final = {"id": payload["id"], "object": "chat.completion.chunk", "created": payload["created"],
                    "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": payload["usage"]}
            yield f"data: {json.dumps(final)}\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")
    return _reply(model, body)
