import importlib


def test_init_tracing_disabled(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    tracing = importlib.import_module("app.tracing")
    assert tracing.init_tracing("turnstile-app") is False


def test_init_tracing_enabled(monkeypatch):
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
    tracing = importlib.import_module("app.tracing")
    assert tracing.init_tracing("turnstile-app") is True
