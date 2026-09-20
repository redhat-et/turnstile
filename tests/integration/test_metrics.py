"""Prometheus /metrics endpoint integration tests."""
import re


def test_metrics_exposes_counters_and_gauges(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert "text/plain" in r.headers["content-type"]
    for name in ("turnstile_http_requests_total",
                 "turnstile_keys_active", "turnstile_keys_revoked",
                 "turnstile_users_pending", "turnstile_mgmt_keys_active"):
        assert f"# HELP {name}" in r.text, name
    assert "turnstile_keys_active " in r.text
    assert "turnstile_users_pending " in r.text


def test_metrics_counts_http_requests(client):
    client.get("/metrics")
    client.get("/openapi.json")
    r = client.get("/metrics")
    m = re.search(r'turnstile_http_requests_total\{[^}]*route="/metrics"[^}]*\} (\d+(?:\.\d+)?)', r.text)
    assert m and float(m.group(1)) >= 1
    m2 = re.search(r'turnstile_http_requests_total\{[^}]*route="/openapi.json"[^}]*status="200"[^}]*\} (\d+(?:\.\d+)?)', r.text)
    assert m2 and float(m2.group(1)) >= 1
