"""End-to-end: key -> gateway proxy -> mock vLLM -> usage recorded -> DB."""


def test_chat_completion_roundtrip(e2e):
    import httpx
    r = httpx.post(
        f"{e2e['proxy']}/v1/chat/completions",
        headers={"Authorization": f"Bearer {e2e['key']}"},
        json={"model": "qwen-flash", "messages": [{"role": "user", "content": "hello e2e"}]},
        timeout=30)
    assert r.status_code == 200, r.text
    assert r.json()["choices"][0]["message"]["content"].startswith("echo:")


def test_streaming_roundtrip(e2e):
    import httpx
    with httpx.stream(
        "POST", f"{e2e['proxy']}/v1/chat/completions",
        headers={"Authorization": f"Bearer {e2e['key']}"},
        json={"model": "qwen-flash", "stream": True,
              "messages": [{"role": "user", "content": "hello"}]},
        timeout=30) as r:
        assert r.status_code == 200
        body = "".join(r.iter_text())
    assert "[DONE]" in body


def test_models_endpoint(e2e):
    import httpx
    r = httpx.get(f"{e2e['proxy']}/v1/models",
                 headers={"Authorization": f"Bearer {e2e['key']}"}, timeout=15)
    assert r.status_code == 200
    assert any(m["id"] == "qwen-flash" for m in r.json()["data"])


def test_bad_key_rejected(e2e):
    import httpx
    r = httpx.post(
        f"{e2e['proxy']}/v1/chat/completions",
        headers={"Authorization": "Bearer ts-NotAKey_NotARealSecret"},
        json={"model": "qwen-flash", "messages": []}, timeout=15)
    assert r.status_code == 401


def test_usage_recorded(e2e):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    engine = create_engine(e2e["db_url"])
    with sessionmaker(bind=engine)() as db:
        rows = db.execute(__import__("sqlalchemy").text(
            "SELECT model, input_tokens, output_tokens, total_tokens FROM usage")).fetchall()
    assert any(r[0] == "qwen-flash" for r in rows), rows
    assert any(r[3] == 30 for r in rows), rows
