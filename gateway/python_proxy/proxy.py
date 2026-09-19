"""Turnstile gateway proxy (dev/self-hosted stand-in for the praxis gateway).

A small OpenAI-compatible gateway that mirrors what the praxis `turnstile_auth` +
`turnstile_usage` filters do:
  - validate `Authorization: Bearer ts-...` against the app's /internal/keys/validate
    (short-TTL cache)
  - inject the upstream vLLM key (client key never reaches upstream)
  - relay /v1/chat/completions (non-streaming + SSE) and /v1/models
  - post token usage to the app's /internal/usage

Env:
  TURNSTILE_VALIDATE_URL    http://app:PORT/internal/keys/validate
  TURNSTILE_USAGE_URL       http://app:PORT/internal/usage
  TURNSTILE_INTERNAL_SECRET shared secret for /internal/*
  TURNSTILE_UPSTREAM_URL   http://vllm:8000/v1
  TURNSTILE_UPSTREAM_KEY   bearer key the gateway uses upstream
  TURNSTILE_CACHE_TTL       validate cache TTL seconds (default 60)
  MODEL_MAP                 json {client_model: upstream_model} (optional)

Run: uvicorn proxy:app --port 8060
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

log = logging.getLogger("turnstile-proxy")
logging.basicConfig(level=logging.INFO)

VALIDATE_URL = os.environ.get("TURNSTILE_VALIDATE_URL", "http://127.0.0.1:8100/internal/v1/keys/validate")
USAGE_URL = os.environ.get("TURNSTILE_USAGE_URL", "http://127.0.0.1:8100/internal/v1/usage")
INTERNAL_SECRET = os.environ.get("TURNSTILE_INTERNAL_SECRET", "")
UPSTREAM_URL = os.environ.get("TURNSTILE_UPSTREAM_URL", "http://127.0.0.1:8050/v1").rstrip("/")
UPSTREAM_KEY = os.environ.get("TURNSTILE_UPSTREAM_KEY", "")
CACHE_TTL = int(os.environ.get("TURNSTILE_CACHE_TTL", "60"))

_model_map = json.loads(os.environ.get("MODEL_MAP", "{}"))

app = FastAPI(title="turnstile-gateway-proxy")

_cache: dict[str, tuple[float, dict]] = {}


def _map_model(client_model: str) -> str:
    return _model_map.get(client_model, client_model)


def _call_validate(key: str) -> dict:
    if not INTERNAL_SECRET:
        return {"valid": False, "reason": "internal secret not configured"}
    with httpx.Client(timeout=10) as client:
        resp = client.post(VALIDATE_URL, json={"key": key},
                         headers={"X-Turnstile-Internal": INTERNAL_SECRET})
        return resp.json()


def _valid_auth(request: Request) -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing API key")
    key = auth[len("Bearer "):].strip()
    h = hashlib.sha256(key.encode()).hexdigest()
    now = time.time()
    hit = _cache.get(h)
    if hit and hit[0] > now:
        return hit[1]
    result = _call_validate(key)
    if not result.get("valid"):
        raise HTTPException(401, result.get("reason", "invalid key"))
    _cache[h] = (now + CACHE_TTL, result)
    return result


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


@app.get("/v1/models")
def models(request: Request):
    auth = _valid_auth(request)
    with httpx.Client(timeout=10) as client:
        resp = client.get(f"{UPSTREAM_URL}/models", headers={"Authorization": f"Bearer {UPSTREAM_KEY}"})
        return JSONResponse(resp.json(), status_code=resp.status_code)


@app.post("/v1/chat/completions")
async def chat(request: Request):
    auth = _valid_auth(request)
    body = await request.json()
    client_model = body.get("model", "")
    upstream_model = _map_model(client_model)
    req_id = f"req_{uuid.uuid4().hex[:12]}"
    headers = {"Authorization": f"Bearer {UPSTREAM_KEY}", "Content-Type": "application/json"}
    if upstream_model != client_model:
        body = {**body, "model": upstream_model}
    t0 = time.time()
    is_stream = bool(body.get("stream"))

    if is_stream:
        async def proxy_stream():
            usage: dict = {}
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    async with client.stream("POST", f"{UPSTREAM_URL}/chat/completions",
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
        resp = client.post(f"{UPSTREAM_URL}/chat/completions", json=body, headers=headers)
        payload = resp.json()
    if resp.status_code >= 400:
        return JSONResponse(payload, status_code=resp.status_code)
    usage = payload.get("usage") or {}
    _post_usage(auth, client_model, req_id, usage, int((time.time() - t0) * 1000), "ok")
    return JSONResponse(payload)
