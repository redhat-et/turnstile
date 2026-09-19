"""Mock vLLM backend for local/e2e testing of the gateway proxy.

OpenAI-compatible /v1/chat/completions (non-streaming + SSE) and /v1/models.
Optionally requires an upstream bearer key so the proxy's credential injection
can be verified (the client's ts- key must never appear here).

Run:  uvicorn mock_vllm:app --port 8050
Env:   MODEL (served model id, default "qwen-flash"), UPSTREAM_KEY (optional)
"""
from __future__ import annotations

import json
import os
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

app = FastAPI(title="mock-vllm")

MODEL = os.environ.get("MODEL", "qwen-flash")
UPSTREAM_KEY = os.environ.get("UPSTREAM_KEY", "")


def _check_auth(request: Request):
    if not UPSTREAM_KEY:
        return
    auth = request.headers.get("Authorization", "")
    if auth != f"Bearer {UPSTREAM_KEY}":
        from fastapi import HTTPException
        raise HTTPException(401, "missing/invalid upstream key")


@app.get("/v1/models")
def models(request: Request):
    _check_auth(request)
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
        "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30,
                  "prompt_tokens_details": {"cached_tokens": 3}},
    }


@app.post("/v1/chat/completions")
def chat(request: Request, body: dict):
    _check_auth(request)
    if body.get("stream"):
        def gen():
            payload = _reply(MODEL, body)
            n = payload["choices"][0]["message"]["content"]
            for tok in n.split(" "):
                chunk = {"id": payload["id"], "object": "chat.completion.chunk", "created": payload["created"],
                        "model": MODEL,
                        "choices": [{"index": 0, "delta": {"content": tok + " "}, "finish_reason": None}]}
                yield f"data: {json.dumps(chunk)}\n\n"
                time.sleep(0.01)
            final = {"id": payload["id"], "object": "chat.completion.chunk", "created": payload["created"],
                    "model": MODEL, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": payload["usage"]}
            yield f"data: {json.dumps(final)}\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")
    return _reply(MODEL, body)
