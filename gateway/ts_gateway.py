"""Turnstile gateway (ts_gateway).

A small OpenAI-compatible gateway that:
  - validates `Authorization: Bearer ts-...` against the app's
    /internal/v1/keys/validate (with the requested model, short-TTL cache)
  - routes each advertised model to its own upstream (TURNSTILE_UPSTREAMS)
  - injects the upstream key (client key never reaches upstream)
  - relays /v1/chat/completions (non-streaming + SSE)
  - builds /v1/models by merging each upstream's /v1/models (cached)

Env:
  TURNSTILE_VALIDATE_URL   http://app:8100/internal/v1/keys/validate
  TURNSTILE_USAGE_URL      http://app:8100/internal/v1/usage
  TURNSTILE_INTERNAL_SECRET shared secret for /internal/*
  TURNSTILE_UPSTREAMS     JSON {client_model: {url, key}} (the only upstream config)
  TURNSTILE_CACHE_TTL      validate cache TTL seconds (default 60)
  TURNSTILE_MODELS_TTL      /v1/models merge cache TTL seconds (default 60)

Run: uvicorn gateway.ts_gateway:app --port 8060
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import uuid

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

log = logging.getLogger("ts_gateway")
logging.basicConfig(level=logging.INFO)

VALIDATE_URL = os.environ.get("TURNSTILE_VALIDATE_URL", "http://127.0.0.1:8100/internal/v1/keys/validate")
USAGE_URL = os.environ.get("TURNSTILE_USAGE_URL", "http://127.0.0.1:8100/internal/v1/usage")
INTERNAL_SECRET = os.environ.get("TURNSTILE_INTERNAL_SECRET", "")
CACHE_TTL = int(os.environ.get("TURNSTILE_CACHE_TTL", "60"))
MODELS_TTL = int(os.environ.get("TURNSTILE_MODELS_TTL", "60"))

_upstreams: dict[str, dict[str, str]] = json.loads(os.environ.get("TURNSTILE_UPSTREAMS", "{}"))

from app.tracing import init_tracing

_tracing_on = init_tracing("turnstile-gateway")

app = FastAPI(title="turnstile-gateway", docs_url=None, redoc_url=None, openapi_url=None)

if _tracing_on:
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    FastAPIInstrumentor.instrument_app(app)
    HTTPXClientInstrumentor().instrument()

_cache: dict[str, tuple[float, dict]] = {}
_models_cache: dict[str, tuple[float, list[dict]]] = {}


def _call_validate(key: str, model: str | None) -> dict:
    if not INTERNAL_SECRET:
        return {"valid": False, "reason": "internal secret not configured"}
    with httpx.Client(timeout=10) as client:
        resp = client.post(VALIDATE_URL, json={"key": key, "model": model},
                         headers={"X-Turnstile-Internal": INTERNAL_SECRET})
        return resp.json()


def _valid_auth(request: Request, model: str | None) -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing API key")
    key = auth[len("Bearer "):].strip()
    h = hashlib.sha256(f"{key}\x00{model or ''}".encode()).hexdigest()
    now = time.time()
    hit = _cache.get(h)
    if hit and hit[0] > now:
        return hit[1]
    result = _call_validate(key, model)
    if not result.get("valid"):
        raise HTTPException(401, result.get("reason", "invalid key"))
    _cache[h] = (now + CACHE_TTL, result)
    return result


def _upstream_models(up: dict) -> list[dict] | None:
    """Fetch one upstream's /v1/models data list; None on any failure."""
    try:
        with httpx.Client(timeout=10) as client:
            resp = client.get(f"{up['url']}/models", headers={"Authorization": f"Bearer {up['key']}"})
            if resp.status_code >= 400:
                return None
            return (resp.json().get("data") or []) or None
    except Exception as exc:  # noqa: BLE001
        log.warning("upstream /v1/models failed (%s): %s", up["url"], exc)
        return None


def _advertised_models() -> list[dict]:
    now = time.time()
    hit = _models_cache.get("all")
    if hit and hit[0] > now:
        return hit[1]
    data = []
    for client_model, up in _upstreams.items():
        upstream = _upstream_models(up)
        entry = {"id": client_model, "object": "model", "owned_by": "turnstile"}
        if upstream:
            entry = {**upstream[0], "id": client_model}
        data.append(entry)
    _models_cache["all"] = (now + MODELS_TTL, data)
    return data


def _post_usage(auth: dict, model: str, req_id: str, usage: dict, duration_ms: int, status: str) -> None:
    if not INTERNAL_SECRET:
        return
    try:
        with httpx.Client(timeout=10) as client:
            client.post(USAGE_URL, json={"events": [{
                "key_id": auth.get("key_id"), "user_id": auth.get("user_id"),
                "model": model, "route": "chat",
                "input_tokens": usage.get("prompt_tokens", 0),
                "output_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens", 0),
                "cache_read_tokens": (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0),
                "duration_ms": duration_ms, "status": status,
                "request_id": req_id,
            }]}, headers={"X-Turnstile-Internal": INTERNAL_SECRET})
    except Exception as exc:  # noqa: BLE001
        log.warning("usage post failed: %s", exc)


def _not_found(model: str) -> JSONResponse:
    return JSONResponse({"error": {"message": f"model not found: {model}", "type": "invalid_request_error"}},
                      status_code=400)


@app.get("/v1/models")
def models(request: Request):
    _valid_auth(request, None)
    return JSONResponse({"object": "list", "data": _advertised_models()})


@app.post("/v1/chat/completions")
async def chat(request: Request):
    body = await request.json()
    client_model = body.get("model", "")
    up = _upstreams.get(client_model)
    if up is None:
        return _not_found(client_model)
    auth = _valid_auth(request, client_model)
    req_id = f"req_{uuid.uuid4().hex[:12]}"
    headers = {"Authorization": f"Bearer {up['key']}", "Content-Type": "application/json"}
    t0 = time.time()
    is_stream = bool(body.get("stream"))

    if is_stream:
        async def proxy_stream():
            usage: dict = {}
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    async with client.stream("POST", f"{up['url']}/chat/completions",
                                         json=body, headers=headers) as resp:
                        if resp.status_code >= 400:
                            chunk = await resp.aread()
                            yield f"data: {json.dumps({'error': {'message': chunk.decode()[:200]}})}\n\n"
                            return
                        async for line in resp.aiter_lines():
                            if line.startswith("data: "):
                                data = line[6:]
                                if data != "[DONE]":
                                    try:
                                        parsed = json.loads(data)
                                        if "usage" in parsed:
                                            usage = parsed["usage"]
                                    except json.JSONDecodeError:
                                        pass
                                yield line + "\n\n"
            finally:
                if usage:
                    _post_usage(auth, client_model, req_id, usage,
                                int((time.time() - t0) * 1000), "ok")
        return StreamingResponse(proxy_stream(), media_type="text/event-stream")

    with httpx.Client(timeout=120) as client:
        resp = client.post(f"{up['url']}/chat/completions", json=body, headers=headers)
        payload = resp.json()
    if resp.status_code >= 400:
        return JSONResponse(payload, status_code=resp.status_code)
    usage = payload.get("usage") or {}
    _post_usage(auth, client_model, req_id, usage, int((time.time() - t0) * 1000), "ok")
    return JSONResponse(payload)
