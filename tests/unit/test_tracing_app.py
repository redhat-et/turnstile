from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor


def test_server_span_and_no_secret_leak():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    app = FastAPI()

    @app.get("/health")
    def health():
        return {"ok": True}

    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    client = TestClient(app)

    resp = client.get("/health", headers={"Authorization": "Bearer SECRET"})
    assert resp.status_code == 200

    spans = exporter.get_finished_spans()
    assert len(spans) >= 1
    for s in spans:
        for v in s.attributes.values():
            assert v != "Bearer SECRET"
