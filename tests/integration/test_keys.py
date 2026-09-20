"""API key lifecycle + internal validation integration tests."""
from datetime import datetime, timedelta, timezone


def _active_user(client, login, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    return client


def test_create_key_returns_ts_once(client, login, csrf, monkeypatch, app, caplog):
    c = _active_user(client, login, monkeypatch)
    r = c.post("/_ui/keys", json={"name": "work-laptop"},
               headers={"X-CSRF-Token": csrf()})
    assert r.status_code == 200, r.text
    key = r.json()["key"]
    assert key.startswith("ts-")
    assert len(key.split("_")) == 2
    # full key appears exactly once (the create response) and never in the list
    listing = c.get("/_ui/keys")
    assert key not in listing.text
    # and never in server logs
    assert key not in caplog.text
    # prefix is shown instead
    rows = listing.json()
    assert rows[0]["key_prefix"].startswith("ts-")
    assert rows[0]["key_prefix"].endswith("...")
    # prefix is the real prefix of the raw key
    assert key.startswith(rows[0]["key_prefix"].rstrip("."))


def test_create_requires_csrf(client, login, monkeypatch):
    _active_user(client, login, monkeypatch)
    assert client.post("/_ui/keys", json={"name": "x"}).status_code == 400


def test_revoke_key(client, login, csrf, monkeypatch):
    c = _active_user(client, login, monkeypatch)
    created = c.post("/_ui/keys", json={"name": "k1"}, headers={"X-CSRF-Token": csrf()}).json()
    key_id = created["id"]
    raw = created["key"]
    r = c.delete(f"/_ui/keys/{key_id}", headers={"X-CSRF-Token": csrf()})
    assert r.json()["status"] == "revoked"
    # revoked key no longer validates
    body = {"key": raw}
    v = c.post("/internal/v1/keys/validate", json=body,
               headers={"X-Turnstile-Internal": "test-internal-secret"})
    assert v.json()["valid"] is False
    assert v.json()["reason"] == "revoked"


def test_internal_validate(client, login, csrf, monkeypatch):
    c = _active_user(client, login, monkeypatch)
    key = c.post("/_ui/keys", json={"name": "k"}, headers={"X-CSRF-Token": csrf()}).json()["key"]
    headers = {"X-Turnstile-Internal": "test-internal-secret"}
    ok = c.post("/internal/v1/keys/validate", json={"key": key}, headers=headers).json()
    assert ok["valid"] is True
    assert ok["user_name"] == "modden"
    bad = c.post("/internal/v1/keys/validate", json={"key": "ts-NotAKey_NotARealSecret"}, headers=headers).json()
    assert bad["valid"] is False


def test_internal_requires_secret(client, login, csrf, monkeypatch):
    c = _active_user(client, login, monkeypatch)
    key = c.post("/_ui/keys", json={"name": "k"}, headers={"X-CSRF-Token": csrf()}).json()["key"]
    assert c.post("/internal/v1/keys/validate", json={"key": key}).status_code == 401
    assert c.post("/internal/v1/keys/validate", json={"key": key},
                 headers={"X-Turnstile-Internal": "wrong"}).status_code == 401


def test_optional_expiry(client, login, csrf, monkeypatch, app):
    from app.models import ApiKey
    from app.db import SessionLocal
    c = _active_user(client, login, monkeypatch)
    created = c.post("/_ui/keys", json={"name": "exp", "expires_in": "30m"},
                    headers={"X-CSRF-Token": csrf()}).json()
    assert created["expires_at"] is not None
    # force expiry in the past, then validation must deny
    with SessionLocal() as db:
        key = db.get(ApiKey, created["id"])
        key.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    v = c.post("/internal/v1/keys/validate", json={"key": created["key"]},
               headers={"X-Turnstile-Internal": "test-internal-secret"}).json()
    assert v["valid"] is False
    assert v["reason"] == "expired"
    # no expiry by default
    k2 = c.post("/_ui/keys", json={"name": "perm"}, headers={"X-CSRF-Token": csrf()}).json()
    assert k2["expires_at"] is None


def test_raw_key_not_returned_by_detail_or_logs(client, login, csrf, monkeypatch, caplog):
    c = _active_user(client, login, monkeypatch)
    created = c.post("/_ui/keys", json={"name": "k"}, headers={"X-CSRF-Token": csrf()}).json()
    detail = c.get(f"/_ui/keys/{created['id']}")
    assert created["key"] not in detail.text
    assert created["key"] not in caplog.text


def test_create_key_with_model_scopes(client, login, csrf, monkeypatch):
    c = _active_user(client, login, monkeypatch)
    r = c.post("/_ui/keys", json={"name": "scoped", "model_scopes": ["gpt-x"]},
               headers={"X-CSRF-Token": csrf()})
    assert r.status_code == 200, r.text
    assert r.json()["model_scopes"] == ["gpt-x"]
    # validation enforces the scope
    h = {"X-Turnstile-Internal": "test-internal-secret"}
    ok = c.post("/internal/v1/keys/validate", json={"key": r.json()["key"], "model": "gpt-x"}, headers=h).json()
    assert ok["valid"] is True
    deny = c.post("/internal/v1/keys/validate", json={"key": r.json()["key"], "model": "other"}, headers=h).json()
    assert deny["valid"] is False
    # without model (scopes ignored) the key is still valid
    bare = c.post("/internal/v1/keys/validate", json={"key": r.json()["key"]}, headers=h).json()
    assert bare["valid"] is True


def test_create_key_rejects_unknown_model(client, login, csrf, monkeypatch):
    monkeypatch.setenv("TURNSTILE_MODELS", '{"gpt-x": {"context": 1}, "qwen-flash": {"context": 2}}')
    c = _active_user(client, login, monkeypatch)
    r = c.post("/_ui/keys", json={"name": "bad", "model_scopes": ["not-real"]},
               headers={"X-CSRF-Token": csrf()})
    assert r.status_code == 422


def test_models_list_merges_configured_and_used(client, login, csrf, monkeypatch):
    monkeypatch.setenv("TURNSTILE_MODELS", '{"gpt-x": {"context": 1}}')
    c = _active_user(client, login, monkeypatch)
    # one key scoped to gpt-x, and usage with a different model
    key = c.post("/_ui/keys", json={"name": "k"}, headers={"X-CSRF-Token": csrf()}).json()
    c.post("/internal/v1/usage", json={"events": [{
        "key_id": key["id"], "model": "other-model",
        "input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "request_id": "rid-1",
    }]}, headers={"X-Turnstile-Internal": "test-internal-secret"})
    models = c.get("/_ui/models").json()["models"]
    assert models == ["gpt-x", "other-model"]
