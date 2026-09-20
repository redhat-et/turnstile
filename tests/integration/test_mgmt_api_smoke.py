"""Smoke: exercise every /api/v1 management endpoint with one tm- key and check shapes."""


def _active(client, login, monkeypatch, user="modden"):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", f"github:{user}")
    login(user)
    return client.get("/_ui/me").json()


def _mint(client, csrf, name="smoke"):
    r = client.post("/_ui/mgmt/keys", json={"name": name}, headers={"X-CSRF-Token": csrf()})
    assert r.status_code == 200, r.text
    return r.json()


def test_all_mgmt_endpoints(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    from app.db import SessionLocal
    from app.models import User
    with SessionLocal() as db:
        db.query(User).filter(User.id == user["id"]).update({"role": "approver"})
        db.commit()
    mk = _mint(client, csrf)
    auth = {"Authorization": f"Bearer {mk['key']}"}

    me = client.get("/api/v1/me", headers=auth).json()
    assert {"id", "provider", "subject", "username", "status", "role"} <= set(me)
    assert me["id"] == user["id"]

    h = client.get("/api/health").json()
    assert {"status", "seed", "github_oauth"} <= set(h)

    k = client.post("/api/v1/keys", json={"name": "smoke-model"}, headers=auth).json()
    assert k["key"].startswith("ts-") and "key_prefix" in k and "note" in k
    assert client.get("/api/v1/keys", headers=auth).status_code == 200
    assert client.get(f"/api/v1/keys/{k['id']}", headers=auth).json()["status"] == "active"
    assert client.delete(f"/api/v1/keys/{k['id']}", headers=auth).json()["status"] == "revoked"
    assert client.get("/api/v1/keys", headers=auth, params={"user_id": "all"}).status_code == 200  # approver
    assert client.get("/api/v1/users", headers=auth).status_code == 200

    m2 = client.post("/api/v1/mgmt/keys", json={"name": "smoke-mgmt"}, headers=auth).json()
    assert m2["key"].startswith("tm-") and "key_prefix" in m2
    assert client.get("/api/v1/mgmt/keys", headers=auth).status_code == 200
    assert client.delete(f"/api/v1/mgmt/keys/{m2['id']}", headers=auth).json()["status"] == "revoked"

    assert client.get("/api/v1/usage", headers=auth).json()["totals"]["requests"] >= 0
    assert "models" in client.get("/api/v1/usage/models", headers=auth).json()
    assert "models" in client.get("/api/v1/models", headers=auth).json()

    from app.db import SessionLocal
    from app.models import User
    with SessionLocal() as db:
        p = User(provider="github", subject="smoke_pending", username="smoke_pending", status="pending")
        db.add(p)
        db.commit()
        pid = p.id
    assert client.get("/api/v1/access/requests", headers=auth).status_code == 200
    assert client.post(f"/api/v1/access/requests/{pid}/approve", headers=auth).json()["status"] == "active"

    client.delete(f"/_ui/mgmt/keys/{mk['id']}", headers={"X-CSRF-Token": csrf()})
