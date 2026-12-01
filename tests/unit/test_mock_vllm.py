"""mock_vllm backend: chat/messages/responses echo + streaming."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gateway"))

import mock_vllm  # noqa: E402


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(mock_vllm, "EXPECTED_KEY", "")
    monkeypatch.setattr(mock_vllm, "STREAM_DELAY_MS", 0)
    return TestClient(mock_vllm.app)


def test_messages_non_streaming(client):
    r = client.post(
        "/v1/messages",
        json={"model": "m", "messages": [{"role": "user", "content": "hello"}], "max_tokens": 8},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["type"] == "message"
    assert body["model"] == "m"
    assert body["content"][0]["text"] == "echo: hello"
    assert body["usage"]["input_tokens"] == mock_vllm.PROMPT_TOKENS


def test_messages_streaming(client):
    r = client.post(
        "/v1/messages",
        json={"model": "m", "messages": [{"role": "user", "content": "hello"}], "stream": True},
    )
    assert r.status_code == 200, r.text
    assert "event: message_start" in r.text
    assert "event: content_block_delta" in r.text
    assert "event: message_stop" in r.text
    assert "echo:" in r.text


def test_responses_non_streaming(client):
    r = client.post(
        "/v1/responses",
        json={"model": "m", "input": "hello", "max_output_tokens": 8},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["object"] == "response"
    assert body["model"] == "m"
    assert body["output"][0]["content"][0]["text"] == "echo: hello"
    assert body["usage"]["total_tokens"] == (
        mock_vllm.PROMPT_TOKENS + mock_vllm.COMPLETION_TOKENS
    )


def test_responses_streaming(client):
    r = client.post(
        "/v1/responses",
        json={"model": "m", "input": "hello", "stream": True},
    )
    assert r.status_code == 200, r.text
    text = r.text
    order = ["response.created", "response.output_item.added", "response.content_part.added",
             "response.output_text.delta", "response.output_text.done",
             "response.content_part.done", "response.output_item.done", "response.completed"]
    positions = [text.index(f"event: {name}") for name in order]
    assert positions == sorted(positions), positions
    assert '"output"' in text.split("event: response.completed", 1)[1]


def test_x_api_key_auth(monkeypatch):
    monkeypatch.setattr(mock_vllm, "EXPECTED_KEY", "secret")
    c = TestClient(mock_vllm.app)
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    assert c.post("/v1/messages", json=body).status_code == 401
    assert c.post("/v1/messages", json=body, headers={"x-api-key": "secret"}).status_code == 200
    assert c.post("/v1/messages", json=body, headers={"Authorization": "Bearer secret"}).status_code == 200


def test_responses_bearer_auth(monkeypatch):
    monkeypatch.setattr(mock_vllm, "EXPECTED_KEY", "secret")
    c = TestClient(mock_vllm.app)
    body = {"model": "m", "input": "hi"}
    assert c.post("/v1/responses", json=body).status_code == 401
    assert c.post("/v1/responses", json=body, headers={"Authorization": "Bearer secret"}).status_code == 200


def test_debug_last_requires_auth(monkeypatch):
    monkeypatch.setattr(mock_vllm, "EXPECTED_KEY", "secret")
    c = TestClient(mock_vllm.app)
    assert c.get("/debug/last").status_code == 401
    c.post("/v1/messages", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
           headers={"x-api-key": "secret"})
    r = c.get("/debug/last", headers={"x-api-key": "secret"})
    assert r.status_code == 200
    assert r.json()["path"] == "/v1/messages"
