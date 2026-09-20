"""Internal (gateway -> app) API integration tests: validate + usage shapes."""

INTERNAL = {"X-Turnstile-Internal": "test-internal-secret"}


def _active(client, login, monkeypatch, user="modden"):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", f"github:{user}")
    login(user)
    return client.get("/_ui/me").json()


def _mint(client, csrf, name="k"):
    created = client.post("/_ui/keys", json={"name": name}, headers={"X-CSRF-Token": csrf()}).json()
    return created


def _validate(client, key, model=None):
    payload = {"key": key}
    if model is not None:
        payload["model"] = model
    return client.post("/internal/v1/keys/validate", json=payload, headers=INTERNAL)


def test_validate_shape(client, login, csrf, monkeypatch):
    _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    d = _validate(client, k["key"]).json()
    assert d["valid"] is True
    assert set(d) == {"valid", "key_id", "key_name", "user_id", "user_name", "model_scopes"}
    assert d["key_id"] == k["id"]
    assert "user_name" in d and d["model_scopes"] is None
    bad = _validate(client, "ts-not-a-real-key").json()
    assert bad["valid"] is False and "reason" in bad


def test_validate_bad_secret_401(client):
    r = client.post("/internal/v1/keys/validate", json={"key": "ts-x"},
                   headers={"X-Turnstile-Internal": "wrong-secret"})
    assert r.status_code == 401


def test_usage_shape(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    events = [
        {"key_id": k["id"], "user_id": user["id"], "model": "qwen-flash", "total_tokens": 10,
         "request_id": "iv1", "duration_ms": 100},
        {"key_id": k["id"], "user_id": user["id"], "model": "gpt-x", "total_tokens": 2,
         "request_id": "iv2", "duration_ms": 50},
        {},  # no key/user -> skipped
    ]
    d = client.post("/internal/v1/usage", json={"events": events}, headers=INTERNAL).json()
    assert d == {"accepted": 2, "skipped": 1}
