"""Auth/session integration tests."""
def test_state_mismatch_rejected(client, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    client.cookies.set("ts_oauth_state", "expected")
    assert client.get("/auth/callback?code=c&state=WRONG").status_code == 403


def test_tampered_cookie_denied(client, login, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    assert client.get("/_ui/me").status_code == 200
    # flip a char in the cookie
    raw = client.cookies.get("ts_session")
    bad = ("A" if raw[0] != "A" else "B") + raw[1:]
    client.cookies.delete("ts_session")
    assert client.get("/_ui/me", headers={"Cookie": f"ts_session={bad}"}).status_code == 401


def test_not_logged_in_denied(client):
    assert client.get("/_ui/me").status_code == 401
    assert client.get("/_ui/keys").status_code == 401


def test_logout_clears_session(client, login, csrf, monkeypatch):
    from app.config import config
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    r = client.post("/auth/logout", headers={"X-CSRF-Token": csrf()}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/"
    assert client.get("/_ui/me").status_code == 401


def test_login_redirect_uri_default(client, monkeypatch):
    r = client.get("/auth/login", follow_redirects=False)
    assert r.status_code in (302, 307), r.status_code
    assert "redirect_uri=http%3A%2F%2Flocalhost%3A8100%2Fauth%2Fcallback" in r.headers["location"]


def test_login_redirect_uri_uses_public_url(client, monkeypatch):
    monkeypatch.setenv("TURNSTILE_PUBLIC_URL", "https://turnstile.example.com")
    r = client.get("/auth/login", follow_redirects=False)
    assert r.status_code in (302, 307), r.status_code
    loc = r.headers["location"]
    assert "redirect_uri=https%3A%2F%2Fturnstile.example.com%2Fauth%2Fcallback" in loc
    assert "localhost" not in loc
