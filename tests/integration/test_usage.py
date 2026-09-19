"""Usage query API integration tests (aggregations, filters, buckets, isolation)."""
from datetime import datetime, timedelta, timezone


def _active(client, login, monkeypatch, user="modden"):
    monkeypatch.setenv("TURNSTILE_SEED_ACTIVE", f"github:{user}")
    login(user)
    return client.get("/api/v1/me").json()


def _mint(client, csrf, name="k"):
    created = client.post("/api/v1/keys", json={"name": name}, headers={"X-CSRF-Token": csrf()}).json()
    return created


def _post_usage(client, user, key_id, events):
    payload = [{"key_id": key_id, "user_id": user["id"], "model": e.get("model", "qwen-flash"),
                "total_tokens": e.get("total", 10), "input_tokens": e.get("in", 4),
                "output_tokens": e.get("out", 6), "request_id": e.get("rid"),
                "duration_ms": 100, "status": "ok", **e}
               for e in events]
    r = client.post("/internal/v1/usage", json={"events": payload},
                   headers={"X-Turnstile-Internal": "test-internal-secret"})
    assert r.json()["accepted"] == len(events)


def test_totals_and_breakdowns(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    _post_usage(client, user, k["id"], [
        {"model": "qwen-flash", "in": 10, "out": 20, "total": 30, "rid": "a1"},
        {"model": "qwen-flash", "in": 5, "out": 5, "total": 10, "rid": "a2"},
        {"model": "gpt-x", "in": 1, "out": 1, "total": 2, "rid": "a3"},
    ])
    d = client.get("/api/v1/usage").json()
    assert d["totals"]["requests"] == 3
    assert d["totals"]["total_tokens"] == 42
    assert d["totals"]["input_tokens"] == 16
    assert {b["model"]: b["total_tokens"] for b in d["by_model"]} == {"qwen-flash": 40, "gpt-x": 2}
    assert d["by_key"][0]["key_prefix"].startswith("ts-")
    assert sum(s["requests"] for s in d["series"]) == 3
    assert len(d["recent"]) == 3


def test_filters(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    _post_usage(client, user, k["id"], [
        {"model": "qwen-flash", "total": 30, "rid": "f1"},
        {"model": "gpt-x", "total": 2, "rid": "f2"},
    ])
    d = client.get("/api/v1/usage", params={"model": "qwen-flash"}).json()
    assert d["totals"]["total_tokens"] == 30
    d2 = client.get("/api/v1/usage", params={"key_id": k["id"]}).json()
    assert d2["totals"]["total_tokens"] == 32
    # date range in the future -> empty
    future = (datetime.now(timezone.utc) + timedelta(days=30)).date().isoformat()
    d3 = client.get("/api/v1/usage", params={"from": future}).json()
    assert d3["totals"]["requests"] == 0


def test_bucket_grouping(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    _post_usage(client, user, k["id"], [{"total": 5, "rid": f"b{i}"} for i in range(3)])
    for bucket in ("daily", "hourly", "monthly"):
        d = client.get("/api/v1/usage", params={"bucket": bucket}).json()
        assert sum(s["requests"] for s in d["series"]) == 3
    assert client.get("/api/v1/usage", params={"bucket": "weekly"}).status_code == 422


def test_isolation(client, login, csrf, monkeypatch):
    user_a = _active(client, login, monkeypatch, "alice")
    k = _mint(client, csrf)
    _post_usage(client, user_a, k["id"], [{"total": 99, "rid": "iso1"}])
    # bob cannot see alice's usage
    user_b = _active(client, login, monkeypatch, "bob")
    d = client.get("/api/v1/usage").json()
    assert d["totals"]["requests"] == 0
    # bob cannot query alice's key
    assert client.get("/api/v1/usage", params={"key_id": k["id"]}).status_code == 403


def test_pagination(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    _post_usage(client, user, k["id"], [{"total": 1, "rid": f"p{i}"} for i in range(5)])
    d = client.get("/api/v1/usage", params={"page_size": 2, "page": 1}).json()
    assert len(d["recent"]) == 2
    assert d["totals"]["requests"] == 5


def test_usage_models(client, login, csrf, monkeypatch):
    user = _active(client, login, monkeypatch)
    k = _mint(client, csrf)
    _post_usage(client, user, k["id"], [
        {"model": "qwen-flash", "rid": "m1"}, {"model": "gpt-x", "rid": "m2"}])
    models = client.get("/api/v1/usage/models").json()["models"]
    assert models == ["gpt-x", "qwen-flash"]


def test_usage_page_renders(client, login, monkeypatch):
    _active(client, login, monkeypatch)
    r = client.get("/usage")
    assert r.status_code == 200
    assert "Usage" in r.text
    assert "api/v1/usage" in r.text
