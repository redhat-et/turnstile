"""Management keys (tm-) + the /api/v1 machine API: mint (cookie), use (Bearer),
scope, revoke; _ui needs a cookie, /api/v1 needs a tm- key."""


def _active(client, login, monkeypatch, user="modden"):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", f"github:{user}")
    login(user)
    return client.get("/_ui/me").json()


def _mint(client, csrf, name="ci"):
    r = client.post("/_ui/mgmt/keys", json={"name": name}, headers={"X-CSRF-Token": csrf()})
    assert r.status_code == 200, r.text
    return r.json()


def test_mgmt_key_roundtrip(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    mk = _mint(client, csrf)
    assert mk["key"].startswith("tm-")
    auth = {"Authorization": f"Bearer {mk['key']}"}
    assert client.get("/api/v1/me", headers=auth).json()["id"] == user["id"]
    assert client.get("/api/v1/keys", headers=auth).status_code == 200
    assert client.get("/api/v1/usage", headers=auth).status_code == 200
    assert client.get("/api/v1/models", headers=auth).status_code == 200
    assert client.get("/api/v1/keys").status_code == 401  # no credential
    assert client.get("/api/v1/me", headers={"Authorization": "Bearer tm-NotAKey_x"}).status_code == 401
    client.delete(f"/_ui/mgmt/keys/{mk['id']}", headers={"X-CSRF-Token": csrf()})
    assert client.get("/api/v1/me", headers=auth).status_code == 401  # revoked


def test_mgmt_key_no_csrf_needed_on_machine_api(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    mk = _mint(client, csrf)
    r = client.post("/api/v1/keys", json={"name": "machine-created"}, headers={"Authorization": f"Bearer {mk['key']}"})
    assert r.status_code == 200, r.text
    assert r.json()["key"].startswith("ts-")
    client.delete(f"/_ui/mgmt/keys/{mk['id']}", headers={"X-CSRF-Token": csrf()})


def test_mgmt_key_machine_can_create_own_model_keys(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    mk = _mint(client, csrf)
    created = client.post("/api/v1/keys", json={"name": "bot"},
                        headers={"Authorization": f"Bearer {mk['key']}",
                               "X-CSRF-Token": csrf()}).json()
    assert created["key"].startswith("ts-")
    client.delete(f"/_ui/mgmt/keys/{mk['id']}", headers={"X-CSRF-Token": csrf()})


def test_mgmt_key_approver_scope(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    mk = _mint(client, csrf)
    auth = {"Authorization": f"Bearer {mk['key']}"}
    assert client.get("/api/v1/users", headers=auth).status_code == 403  # not approver
    assert client.get("/api/v1/usage", headers=auth, params={"user_id": "all"}).status_code == 403
    client.delete(f"/_ui/mgmt/keys/{mk['id']}", headers={"X-CSRF-Token": csrf()})
