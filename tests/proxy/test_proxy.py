"""ts_gateway tests: auth (validate callout w/ model), per-model routing + key
injection, unknown-model rejection, /v1/models merge from upstreams, usage."""


def test_docs_disabled(proxy_client):
    assert proxy_client.get("/docs").status_code == 404
    assert proxy_client.get("/openapi.json").status_code == 404


def test_no_key_401(proxy_client):
    r = proxy_client.post("/v1/chat/completions", json={"model": "qwen-flash", "messages": []})
    assert r.status_code == 401


def test_invalid_key_401(proxy_client, monkeypatch):
    import ts_gateway as gw
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: {"valid": False, "reason": "revoked"})
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "revoked"


def test_unknown_model_400(proxy_client):
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "does-not-exist", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 400
    assert "model not found: does-not-exist" in r.json()["error"]["message"]


def test_non_streaming_success(proxy_client, auth_ok, monkeypatch):
    import ts_gateway as gw
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: auth_ok)
    posted = {}
    monkeypatch.setattr(gw, "_post_usage",
                      lambda auth, model, req_id, usage, duration_ms, status: posted.update(model=model, usage=usage) or None)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hello"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["choices"][0]["message"]["content"].startswith("echo:")
    assert body["usage"]["total_tokens"] == 30
    assert posted.get("model") == "qwen-flash"


def test_streaming_success(proxy_client, auth_ok, monkeypatch):
    import ts_gateway as gw
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: auth_ok)
    posted = {}

    def rec(auth, model, req_id, usage, duration_ms, status):
        posted.update(usage=usage, model=model, auth=auth)
    monkeypatch.setattr(gw, "_post_usage", rec)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "stream": True,
                            "messages": [{"role": "user", "content": "hello"}]})
    assert r.status_code == 200
    assert "[DONE]" in r.text
    assert posted.get("usage", {}).get("total_tokens") == 30
    assert posted.get("model") == "qwen-flash"


def test_upstream_key_injected(proxy_client, auth_ok, monkeypatch):
    """The mock 401s without its upstream key; a passing call proves injection."""
    import ts_gateway as gw
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: auth_ok)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200, r.text


def test_model_routes_to_its_upstream(proxy_client, auth_ok, monkeypatch, mock_server):
    """Each model goes to its own upstream with its own key (mocks 401 otherwise)."""
    import ts_gateway as gw
    base_a = mock_server("deepseek-x", key="key-a", max_model_len=393216)
    base_b = mock_server("qwen-flash", key="key-b", max_model_len=262144)
    monkeypatch.setattr(gw, "_upstreams", {
        "deepseek-x": {"url": base_a, "key": "key-a"},
        "qwen-flash": {"url": base_b, "key": "key-b"},
    })
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: auth_ok)
    for model in ("deepseek-x", "qwen-flash"):
        r = proxy_client.post("/v1/chat/completions",
                           headers={"Authorization": "Bearer ts-abc_def"},
                           json={"model": model, "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200, r.text
        assert r.json()["model"] == model


def test_validate_receives_model(proxy_client, auth_ok, monkeypatch):
    import ts_gateway as gw
    seen = {}
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: seen.update(key=key, model=model) or auth_ok)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200
    assert seen["key"] == "ts-abc_def"
    assert seen["model"] == "qwen-flash"


def test_validate_cache_hits(proxy_client, auth_ok, monkeypatch):
    import ts_gateway as gw
    calls = []
    monkeypatch.setattr(gw, "_call_validate", lambda key, model: calls.append(model) or auth_ok)
    for _ in range(3):
        r = proxy_client.post("/v1/chat/completions",
                           headers={"Authorization": "Bearer ts-abc_def"},
                           json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200
    assert len(calls) == 1  # cached after the first


def test_models_merges_upstream(proxy_client, monkeypatch, mock_server):
    """Advertised model entry inherits the upstream's fields (max_model_len etc.)."""
    import ts_gateway as gw
    base = mock_server("qwen-flash", key="upstream-secret", max_model_len=262144)
    monkeypatch.setattr(gw, "_upstreams", {"qwen-flash": {"url": base, "key": "upstream-secret"}})
    monkeypatch.setattr(gw, "_valid_auth", lambda request, model: {"valid": True})
    r = proxy_client.get("/v1/models")
    assert r.status_code == 200
    data = r.json()["data"]
    assert len(data) == 1
    assert data[0]["id"] == "qwen-flash"
    assert data[0]["max_model_len"] == 262144
    assert data[0]["owned_by"] == "mock-vllm"


def test_models_union_across_upstreams(proxy_client, monkeypatch, mock_server):
    import ts_gateway as gw
    base_a = mock_server("deepseek-x", key="key-a", max_model_len=393216)
    base_b = mock_server("qwen-flash", key="key-b", max_model_len=262144)
    monkeypatch.setattr(gw, "_upstreams", {
        "deepseek-x": {"url": base_a, "key": "key-a"},
        "qwen-flash": {"url": base_b, "key": "key-b"},
    })
    monkeypatch.setattr(gw, "_valid_auth", lambda request, model: {"valid": True})
    gw._models_cache.clear()
    r = proxy_client.get("/v1/models")
    assert r.status_code == 200
    by_id = {m["id"]: m for m in r.json()["data"]}
    assert set(by_id) == {"deepseek-x", "qwen-flash"}
    assert by_id["deepseek-x"]["max_model_len"] == 393216
    assert by_id["qwen-flash"]["max_model_len"] == 262144


def test_models_falls_back_when_upstream_unreachable(proxy_client, monkeypatch):
    import ts_gateway as gw
    monkeypatch.setattr(gw, "_valid_auth", lambda request, model: {"valid": True})
    monkeypatch.setattr(gw, "_upstream_models", lambda up: None)
    gw._models_cache.clear()
    r = proxy_client.get("/v1/models")
    assert r.status_code == 200
    data = r.json()["data"]
    assert data[0]["id"] == "qwen-flash"
    assert data[0].get("max_model_len") is None
    assert data[0]["owned_by"] == "turnstile"
