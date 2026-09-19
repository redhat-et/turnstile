"""/internal/v1/usage ingest integration tests (shared-secret, attribution, idempotency)."""


def _headers():
    return {"X-Turnstile-Internal": "test-internal-secret"}


def _mint(client, login, csrf, monkeypatch):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    created = client.post("/api/v1/keys", json={"name": "k"}, headers={"X-CSRF-Token": csrf()}).json()
    return created


def test_usage_requires_secret(client, login, csrf, monkeypatch):
    _mint(client, login, csrf, monkeypatch)
    body = {"events": [{"user_id": "x", "total_tokens": 1}]}
    assert client.post("/internal/v1/usage", json=body).status_code == 401
    assert client.post("/internal/v1/usage", json=body,
                    headers={"X-Turnstile-Internal": "wrong"}).status_code == 401


def test_usage_ingest_attributed(client, login, csrf, monkeypatch):
    from app.db import SessionLocal
    from app.models import Usage
    created = _mint(client, login, csrf, monkeypatch)
    me = client.get("/api/v1/me").json()
    r = client.post("/internal/v1/usage", json={
        "events": [{
            "key_id": created["id"], "user_id": me["id"], "model": "qwen",
            "route": "chat", "input_tokens": 10, "output_tokens": 20,
            "total_tokens": 30, "duration_ms": 123, "request_id": "req-1",
        }]
    }, headers=_headers())
    assert r.json()["accepted"] == 1
    with SessionLocal() as db:
        row = db.query(Usage).one()
        assert row.user_id == me["id"]
        assert row.key_id == created["id"]
        assert row.total_tokens == 30


def test_usage_duplicate_request_id_skipped(client, login, csrf, monkeypatch):
    from app.db import SessionLocal
    from app.models import Usage
    created = _mint(client, login, csrf, monkeypatch)
    me = client.get("/api/v1/me").json()
    ev = {"key_id": created["id"], "user_id": me["id"], "model": "qwen",
          "total_tokens": 5, "request_id": "dup-1"}
    r1 = client.post("/internal/v1/usage", json={"events": [ev]}, headers=_headers())
    r2 = client.post("/internal/v1/usage", json={"events": [ev]}, headers=_headers())
    assert r1.json()["accepted"] == 1
    assert r2.json()["accepted"] == 0
    assert r2.json()["skipped"] == 1
    with SessionLocal() as db:
        assert db.query(Usage).count() == 1


def test_usage_skips_events_without_identity(client, login, csrf, monkeypatch):
    _mint(client, login, csrf, monkeypatch)
    r = client.post("/internal/v1/usage", json={
        "events": [{"model": "qwen", "total_tokens": 1}, {"key_id": "nope", "user_id": "nope"}]
    }, headers=_headers())
    assert r.json()["accepted"] == 0
    assert r.json()["skipped"] == 2
