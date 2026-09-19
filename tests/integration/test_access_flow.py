"""Access workflow integration tests: pending -> seeded/approved/rejected."""
def test_new_user_is_pending(client, login):
    from app.config import config
    login("newbie")
    me = client.get("/api/v1/me").json()
    assert me["status"] == "pending"
    assert me["role"] == "user"
    # pending users cannot reach keys
    assert client.get("/api/v1/keys").status_code == 403
    assert client.get("/keys").status_code == 403


def test_seeded_active_user(client, login, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    monkeypatch.setenv("TURNSTILE_APPROVERS", "")
    login("modden")
    me = client.get("/api/v1/me").json()
    assert me["status"] == "active"
    assert client.get("/api/v1/keys").status_code == 200


def test_seeded_approver(client, login, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "")
    monkeypatch.setenv("TURNSTILE_APPROVERS", "github:benny")
    login("benny")
    me = client.get("/api/v1/me").json()
    assert me["status"] == "active"
    assert me["role"] == "approver"
    assert client.get("/approvals").status_code == 200


def test_approval_flow(client, login, csrf, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    monkeypatch.setenv("TURNSTILE_APPROVERS", "github:benny")
    login("newbie")
    # request access
    r = client.post("/api/v1/access/request", headers={"X-CSRF-Token": csrf()})
    assert r.json()["status"] == "pending"
    # approver sees the request and approves
    login("benny")
    reqs = client.get("/api/v1/access/requests").json()
    assert any(u["username"] == "newbie" for u in reqs)
    target = next(u["id"] for u in reqs if u["username"] == "newbie")
    r = client.post(f"/api/v1/access/requests/{target}/approve", headers={"X-CSRF-Token": csrf()})
    assert r.json()["status"] == "active"
    # now newbie can create keys
    login("newbie")
    assert client.get("/api/v1/keys").status_code == 200


def test_rejected_user_blocked(client, login, csrf, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_APPROVERS", "github:benny")
    login("newbie")
    client.post("/api/v1/access/request", headers={"X-CSRF-Token": csrf()})
    login("benny")
    reqs = client.get("/api/v1/access/requests").json()
    target = next(u["id"] for u in reqs if u["username"] == "newbie")
    client.post(f"/api/v1/access/requests/{target}/reject", headers={"X-CSRF-Token": csrf()})
    login("newbie")
    me = client.get("/api/v1/me").json()
    assert me["status"] == "rejected"
    assert client.get("/api/v1/keys").status_code == 403


def test_non_approver_cannot_list_requests(client, login, csrf, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    assert client.get("/api/v1/access/requests").status_code == 403


def test_health_reports_seed_state(client):
    # seed envs are empty by default in the fixture
    body = client.get("/api/health").json()
    assert body["status"] == "degraded"
    assert "seed" in body
