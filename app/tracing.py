"""OpenTelemetry bootstrap. Active only when OTEL_EXPORTER_OTLP_ENDPOINT is set;
otherwise init_tracing() is a no-op and the app behaves exactly as before."""
from __future__ import annotations

import os


def tracing_enabled() -> bool:
    return bool(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"))


def init_tracing(service_name: str) -> bool:
    """Install the global tracer provider + OTLP exporter when enabled.

    Returns True when tracing was initialized, False when disabled. Callers
    should only apply instrumentors when this returns True.
    """
    if not tracing_enabled():
        return False

    from opentelemetry import trace
    from opentelemetry.sdk.resources import SERVICE_NAME, Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    resource = Resource.create({SERVICE_NAME: service_name})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    return True
