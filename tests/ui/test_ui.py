"""Browser (Playwright) tests for the Turnstile web UI, driven against the running
compose stack (http://127.0.0.1:8100). Auth is cookie-injected, not GitHub.
"""

DEEPSEEK = "deepseek-ai/DeepSeek-V4-Flash-0731"
QWEN = "Inferact/Qwen3.8-Flash-Next-NVFP4"


def test_builder_snippets(ui, page):
    page.goto(ui["base"] + "/", wait_until="load")
    page.select_option("#tool", "curl")
    assert "curl " in page.text_content("#snippet")
    page.select_option("#tool", "python")
    assert 'OpenAI(base_url="' in page.text_content("#snippet")
    page.select_option("#tool", "claude-code")
    assert "ANTHROPIC_BASE_URL" in page.text_content("#snippet")
    page.select_option("#tool", "opencode")
    snip = page.text_content("#snippet")
    assert '"output": 16384' in snip
    page.select_option("#cmodel", DEEPSEEK)
    assert DEEPSEEK in page.text_content("#snippet")


def test_anon_keys_redirects_to_login(ui, page):
    page.goto(ui["base"] + "/keys")
    page.wait_for_timeout(1500)
    assert "login" in page.url  # /auth/login -> github SSO
    page.goto(ui["base"] + "/")
    assert page.locator("nav", has_text="Log in").count() >= 1


def test_pending_no_access(ui, page, login):
    login("ui_pending")
    page.goto(ui["base"] + "/keys", wait_until="load")
    assert "don't have access" in page.text_content("body")
    assert page.get_by_role("button", name="Request access").is_visible()


def test_approver_required(ui, page, login):
    login("ui_user")
    page.goto(ui["base"] + "/approvals", wait_until="load")
    assert "Approver role required" in page.text_content("body")


def test_create_key(ui, page, login):
    login("ui_user")
    page.goto(ui["base"] + "/keys", wait_until="load")
    page.fill("#name", "ui-test")
    page.select_option("#scope", DEEPSEEK)
    page.click("#add")
    page.click("#create button[type=submit]")
    page.wait_for_selector("#newkey", state="visible")
    assert page.text_content("#keytext").startswith("ts-")
    page.wait_for_selector(f"#rows tr:has-text('ui-test')", state="visible")


def test_copy_key(ui, page, context, login):
    context.grant_permissions(["clipboard-read", "clipboard-write"])
    login("ui_user")
    page.goto(ui["base"] + "/keys", wait_until="load")
    page.fill("#name", "copy-test")
    page.click("#create button[type=submit]")
    page.wait_for_selector("#newkey", state="visible")
    page.click("#copy")
    page.wait_for_function("document.getElementById('copy').textContent.includes('Copied')")
    clip = page.evaluate("navigator.clipboard.readText()")
    assert clip.startswith("ts-")


def test_use_created_key_against_gateway(ui, page, login):
    import uuid

    login("ui_user")
    page.goto(ui["base"] + "/keys", wait_until="load")
    page.fill("#name", "use-test")
    page.select_option("#scope", DEEPSEEK)
    page.click("#add")
    page.click("#create button[type=submit]")
    page.wait_for_selector("#newkey", state="visible")
    key = page.text_content("#keytext").strip()
    prompt = f"What is the cube root of {uuid.uuid4().int % 1000}? Explain briefly."
    resp = page.request.post(
        ui["gateway"] + "/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        data=f'{{"model":"{DEEPSEEK}","messages":[{{"role":"user","content":"{prompt}"}}]}}')
    assert resp.status == 200, resp.text
    page.goto(ui["base"] + "/usage", wait_until="load")
    page.wait_for_function(f"document.querySelector('#by-model').textContent.includes('{DEEPSEEK}')")


def test_revoke(ui, page, login):
    login("ui_user")
    page.goto(ui["base"] + "/keys", wait_until="load")
    page.fill("#name", "revoke-test")
    page.click("#create button[type=submit]")
    page.wait_for_selector("#rows tr:has-text('revoke-test')", state="visible")
    page.on("dialog", lambda d: d.accept())
    page.click("#rows tr:has-text('revoke-test') button.danger")
    page.wait_for_function("document.querySelector('#rows').textContent.includes('revoked')")


def test_approvals_round_trip(ui, page, login):
    login("ui_approver")
    page.goto(ui["base"] + "/approvals", wait_until="load")
    row = page.locator("#rows tr", has_text="ui_pending")
    assert row.count() >= 1
    row.get_by_text("Approve").click()
    login("ui_pending")
    page.goto(ui["base"] + "/keys", wait_until="load")
    assert "Model Keys" in page.text_content("body")


def test_logout(ui, page, login):
    login("ui_user")
    page.goto(ui["base"] + "/", wait_until="load")
    assert "ui_user" in page.text_content("nav")
    page.click('form[action="/auth/logout"] button[type=submit]')
    page.wait_for_load_state("load")
    assert "ui_user" not in page.text_content("nav")
    assert page.locator("nav", has_text="Log in").count() >= 1


def test_usage_chart(ui, page, login):
    login("ui_usage")
    page.goto(ui["base"] + "/usage", wait_until="load")
    page.wait_for_function("document.getElementById('t-total').textContent !== '—'")
    assert page.text_content("#t-total") not in ("0",)
    assert page.locator("#chart rect").count() > 0
    by = page.text_content("#by-model")
    assert DEEPSEEK in by and QWEN in by
    page.select_option("#f-model", DEEPSEEK)
    page.wait_for_function(f"!document.querySelector('#by-model').textContent.includes('{QWEN}')")


def test_approver_sees_user_filter(ui, page, login):
    login("ui_approver")
    page.goto(ui["base"] + "/usage", wait_until="load")
    page.wait_for_selector("#f-user", state="visible")
    page.select_option("#f-user", "all")
    page.wait_for_function(
        "document.querySelector('#by-model').textContent.includes('Inferact/Qwen3.8-Flash-Next-NVFP4')")


def test_plain_user_has_no_user_filter(ui, page, login):
    login("ui_user")
    page.goto(ui["base"] + "/usage", wait_until="load")
    assert page.locator("#f-user").count() == 0


def test_mgmt_keys_mint_and_revoke(ui, page, login):
    import uuid

    login("ui_user")
    page.goto(ui["base"] + "/mgmt-keys", wait_until="load")
    name = "ui-mgmt-" + uuid.uuid4().hex[:6]
    page.fill("#name", name)
    page.click("#create button[type=submit]")
    page.wait_for_selector("#newkey", state="visible")
    assert page.text_content("#keytext").startswith("tm-")
    key = page.text_content("#keytext").strip()
    assert page.request.get(ui["base"] + "/api/v1/me", headers={"Authorization": f"Bearer {key}"}).status == 200
    page.on("dialog", lambda d: d.accept())
    page.click(f"#rows tr:has-text('{name}') button.danger")
    page.wait_for_function(
        f"[...document.querySelectorAll('#rows tr')].some(r => r.textContent.includes('{name}') && r.textContent.includes('revoked'))")
    assert page.request.get(ui["base"] + "/api/v1/me", headers={"Authorization": f"Bearer {key}"}).status == 401


def test_theme_toggle(ui, page):
    page.goto(ui["base"] + "/", wait_until="load")
    before = page.get_attribute("html", "data-theme")
    page.click("#theme")
    after = page.get_attribute("html", "data-theme")
    assert after != before
    page.reload(wait_until="load")
    assert page.get_attribute("html", "data-theme") == after
