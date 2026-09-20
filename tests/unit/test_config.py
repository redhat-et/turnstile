"""Unit tests for environment-based configuration parsing."""
import pytest


def test_gateway_url_default():
    from app.config import Config
    c = Config()
    assert c.GATEWAY_URL == "http://127.0.0.1:8060"


def test_gateway_url_from_env(monkeypatch):
    from app.config import Config
    monkeypatch.setenv("TURNSTILE_GATEWAY_URL", "https://gw.example.com")
    assert Config().GATEWAY_URL == "https://gw.example.com"


def test_models_default_empty(monkeypatch):
    monkeypatch.delenv("TURNSTILE_MODELS", raising=False)
    from app.config import Config
    assert Config().MODELS == []


def test_models_parsed_from_json_registry(monkeypatch):
    monkeypatch.setenv("TURNSTILE_MODELS", '{"gpt-x": {"context": 1}, "qwen-flash": {"context": 2}}')
    from app.config import Config
    assert Config().MODELS == ["gpt-x", "qwen-flash"]
    assert Config().MODEL_META == {"gpt-x": {"context": 1}, "qwen-flash": {"context": 2}}


def test_model_meta_bad_json_is_empty(monkeypatch):
    monkeypatch.setenv("TURNSTILE_MODELS", "gpt-x,qwen-flash")
    from app.config import Config
    assert Config().MODELS == []
    assert Config().MODEL_META == {}


def test_gateway_url_and_models_are_lazy(monkeypatch):
    """Read lazily so tests/deployments can override via env at any time."""
    monkeypatch.setenv("TURNSTILE_MODELS", '{"a": {}}')
    monkeypatch.setenv("TURNSTILE_GATEWAY_URL", "http://x:1")
    from app.config import Config
    c = Config()
    monkeypatch.setenv("TURNSTILE_MODELS", '{"b": {}}')
    monkeypatch.setenv("TURNSTILE_GATEWAY_URL", "http://y:2")
    assert c.MODELS == ["b"]
    assert c.GATEWAY_URL == "http://y:2"
