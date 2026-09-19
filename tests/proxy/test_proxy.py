"""Gateway proxy tests: auth (validate callout), upstream injection, streaming, usage."""


def test_no_key_401(proxy_client):
    r = proxy_client.post("/v1/chat/completions", json={"model": "qwen-flash", "messages": []})
    assert r.status_code == 401


def test_invalid_key_401(proxy_client, monkeypatch):
    import proxy
    monkeypatch.setattr(proxy, "_call_validate", lambda key: {"valid": False, "reason": "revoked"})
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "revoked"


def test_non_streaming_success(proxy_client, auth_ok, monkeypatch):
    import proxy
    monkeypatch.setattr(proxy, "_call_validate", lambda key: auth_ok)
    posted = {}
    monkeypatch.setattr(proxy, "_post_usage", lambda *a, **k: posted.update(k or {}) or None)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hello"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["choices"][0]["message"]["content"].startswith("echo:")
    assert body["usage"]["total_tokens"] == 30


def test_streaming_success(proxy_client, auth_ok, monkeypatch):
    import proxy
    monkeypatch.setattr(proxy, "_call_validate", lambda key: auth_ok)
    posted = {}
    def rec(auth, model, req_id, usage, duration_ms, status):
        posted.update(usage=usage, model=model, auth=auth)
    monkeypatch.setattr(proxy, "_post_usage", rec)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "stream": True,
                            "messages": [{"role": "user", "content": "hello"}]})
    assert r.status_code == 200
    assert "[DONE]" in r.text
    assert posted.get("usage", {}).get("total_tokens") == 30
    assert posted.get("model") == "qwen-flash"


def test_upstream_key_injected(proxy_client, auth_ok, monkeypatch):
    """The mock vLLM 401s without its upstream key; a passing call proves injection."""
    import proxy
    monkeypatch.setattr(proxy, "_call_validate", lambda key: auth_ok)
    r = proxy_client.post("/v1/chat/completions",
                       headers={"Authorization": "Bearer ts-abc_def"},
                       json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200, r.text


def test_validate_cache_hits(proxy_client, auth_ok, monkeypatch):
    import proxy
    calls = []
    monkeypatch.setattr(proxy, "_call_validate", lambda key: calls.append(key) or auth_ok)
    for _ in range(3):
        r = proxy_client.post("/v1/chat/completions",
                           headers={"Authorization": "Bearer ts-abc_def"},
                           json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200
    assert len(calls) == 1  # cached after the first
