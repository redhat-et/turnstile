"""Page rendering (Jinja) integration tests."""
import pytest


def test_home_anonymous_shows_signin(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "Sign in with GitHub" in r.text


def test_home_pending_shows_request(client, login):
    login("newbie")
    r = client.get("/")
    assert "Request access" in r.text


def test_keys_page_renders_for_active(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    r = client.get("/keys")
    assert r.status_code == 200
    assert "Create a model key" in r.text
    assert "ts-" in r.text


def test_approvals_page_for_approver(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_APPROVERS", "github:benny")
    login("benny")
    r = client.get("/approvals")
    assert r.status_code == 200
    assert "Access approvals" in r.text


def test_models_page_renders_for_active(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    monkeypatch.setenv("TURNSTILE_MODELS", '{"gpt-x": {"context": 1}, "qwen-flash": {"context": 2}}')
    login("modden")
    r = client.get("/")
    assert r.status_code == 200
    assert "Available models" in r.text
    assert "gpt-x" in r.text
    assert "opencode" in r.text
    assert "http://127.0.0.1:8060" in r.text


def test_openapi_docs(client):
    r = client.get("/openapi.json")
    assert r.status_code == 200
    paths = r.json()["paths"]
    for want in ("/api/v1/keys", "/api/v1/usage", "/api/v1/models", "/api/v1/mgmt/keys",
                "/internal/v1/keys/validate", "/internal/v1/usage"):
        assert want in paths, want
    for gone in ("/auth/login", "/auth/callback", "/"):
        assert gone not in paths, gone
    tags = {t["name"]: t for t in r.json().get("tags", [])}
    assert "internal" in tags and "Gateway callbacks" in tags["internal"]["description"]
    for path, ops in r.json()["paths"].items():
        if not path.startswith(("/api/", "/internal/")):
            continue
        for method, op in ops.items():
            body = op.get("responses", {}).get("200", {}).get("content", {}).get("application/json", {})
            assert "example" in body, f"missing example for {method.upper()} {path}"
    assert client.get("/docs").status_code == 200
    assert 'href="/docs"' in client.get("/", headers={"Accept": "text/html"}).text
    assert 'target="_blank"' in client.get("/", headers={"Accept": "text/html"}).text


def test_approvals_denied_for_plain_user(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    assert client.get("/approvals").status_code == 403
    r = client.get("/approvals", headers={"Accept": "text/html"})
    assert r.status_code == 403
    assert "Approver role required" in r.text


def test_guarded_pages_redirect_anon_to_login(client):
    assert client.get("/keys", follow_redirects=False).status_code in (302, 307)
    assert client.get("/usage", follow_redirects=False).status_code in (302, 307)
    assert client.get("/approvals", follow_redirects=False).status_code in (302, 307)


def test_pending_user_gets_html_403(client, login):
    login("modden")  # not seeded -> pending
    r = client.get("/keys", headers={"Accept": "text/html"})
    assert r.status_code == 403
    assert "don't have access" in r.text


def test_anonymous_landing_shows_models_and_setup(client, monkeypatch):
    monkeypatch.setenv("TURNSTILE_MODELS", '{"gpt-x": {"context": 393216}}')
    r = client.get("/", headers={"Accept": "text/html"})
    assert r.status_code == 200
    assert "Available models" in r.text
    assert "gpt-x" in r.text
    assert "Connect your tools" in r.text
    assert 'id="connect"' in r.text
    assert 'id="tool"' in r.text
    assert 'id="cmodel"' in r.text
    assert 'id="snippet"' in r.text
    assert 'value="python"' in r.text
    assert '<option value="gpt-x">gpt-x</option>' in r.text
    assert "ctx 393,216" in r.text
    assert '"output": 16384' in r.text
    assert 'href="/auth/login"' in r.text
    assert 'id="theme"' in r.text
    assert '<a href="/keys">Model Keys</a>' in r.text
