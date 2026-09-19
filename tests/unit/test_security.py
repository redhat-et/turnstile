"""Pure unit tests: key generation/hashing, session signing, CSRF."""
import pytest

from app import security


def test_generate_key_format():
    key, key_hash, prefix = security.generate_key()
    assert key.startswith("ts-")
    assert "_" in key
    assert len(key.split("_")) == 2
    assert prefix.startswith("ts-")
    assert prefix.endswith("...")


def test_hash_deterministic_and_unique():
    k1, h1, _ = security.generate_key()
    k2, h2, _ = security.generate_key()
    assert h1 != h2
    assert security.hash_key(k1) == h1
    assert security.verify_key(k1, h1)
    assert not security.verify_key(k2, h1)


def test_hash_rejects_bad_format():
    with pytest.raises(ValueError):
        security.hash_key("garbage")
    with pytest.raises(ValueError):
        security.hash_key("not-a-valid-key")


def test_verify_bad_format_false():
    assert security.verify_key("nope", "x" * 64) is False


def test_session_roundtrip():
    token = security.sign_session({"uid": "abc", "exp": 9999999999})
    assert security.verify_session(token)["uid"] == "abc"


def test_session_tamper_detected():
    token = security.sign_session({"uid": "abc", "exp": 9999999999})
    bad = ("A" if token[0] != "A" else "B") + token[1:]
    assert security.verify_session(bad) is None


def test_session_expired():
    token = security.sign_session({"uid": "abc", "exp": 1})
    assert security.verify_session(token) is None


def test_csrf_per_user():
    assert security.csrf_token("u1") != security.csrf_token("u2")
    assert security.verify_csrf("u1", security.csrf_token("u1"))
    assert not security.verify_csrf("u1", security.csrf_token("u2"))
    assert not security.verify_csrf("u1", "")
