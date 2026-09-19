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
    assert "Create a key" in r.text
    assert "ts-" in r.text


def test_approvals_page_for_approver(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_APPROVERS", "github:benny")
    login("benny")
    r = client.get("/approvals")
    assert r.status_code == 200
    assert "Access approvals" in r.text


def test_approvals_denied_for_plain_user(client, login, monkeypatch):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", "github:modden")
    login("modden")
    assert client.get("/approvals").status_code == 403
