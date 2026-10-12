"""Environment-based configuration for Turnstile.

All settings come from environment variables and are read lazily (at access time)
so the application stays deployment-agnostic and tests can override via env or by
shadowing an attribute.
"""
from __future__ import annotations

import json
import os

_DEFAULT_DB = "postgresql+psycopg://turnstile:turnstile@127.0.0.1:5432/turnstile"


class Config:
    @property
    def DATABASE_URL(self) -> str:
        return os.environ.get("DATABASE_URL", _DEFAULT_DB)

    # Secret used to sign session cookies. MUST be a strong value outside dev.
    @property
    def SESSION_SECRET(self) -> str:
        return os.environ.get("SESSION_SECRET", "dev-only-insecure-secret")

    @property
    def SESSION_TTL(self) -> int:
        return int(os.environ.get("SESSION_TTL", str(30 * 24 * 3600)))  # 30 days

    @property
    def COOKIE(self) -> str:
        return os.environ.get("SESSION_COOKIE", "ts_session")

    # GitHub OAuth (phase 1 identity provider). GitHub is authentication only;
    # authorization is entirely Turnstile's (seeding + approval workflow).
    @property
    def GITHUB_CLIENT_ID(self) -> str:
        return os.environ.get("GITHUB_CLIENT_ID", "")

    @property
    def GITHUB_CLIENT_SECRET(self) -> str:
        return os.environ.get("GITHUB_CLIENT_SECRET", "")

    @property
    def GITHUB_ORG(self) -> str:
        # Optional: restrict who may even log in / request access. Empty = anyone.
        return os.environ.get("GITHUB_ORG", "").strip()

    @property
    def GITHUB_API(self) -> str:
        return os.environ.get("GITHUB_API_BASE", "https://api.github.com")

    @property
    def GITHUB_AUTH(self) -> str:
        return os.environ.get("GITHUB_AUTH_BASE", "https://github.com")

    # Out-of-band seeding: bootstrap cohort + approvers, as "provider:identifier".
    #   github:<login>   (phase 1)
    #   oidc:<email|sub> (phase 2)
    @property
    def SEED_ACTIVE(self) -> set[str]:
        return {e.strip().lower() for e in os.environ.get("TURNSTILE_SEED_ACTIVE", "").split(",") if e.strip()}

    @property
    def APPROVERS(self) -> set[str]:
        return {e.strip().lower() for e in os.environ.get("TURNSTILE_APPROVERS", "").split(",") if e.strip()}

    # Shared secret guarding /internal/* endpoints (called by the gateway).
    @property
    def INTERNAL_SHARED_SECRET(self) -> str:
        return os.environ.get("TURNSTILE_INTERNAL_SECRET", "")

    @property
    def OTEL_EXPORTER_OTLP_ENDPOINT(self) -> str:
        return os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")

    # Gateway base URL shown in onboarding snippets (the ts_gateway proxy that
    # fronts the upstream providers).
    @property
    def GATEWAY_URL(self) -> str:
        return os.environ.get("TURNSTILE_GATEWAY_URL", "http://127.0.0.1:8060")

    # Public base URL of this app, used to build the GitHub OAuth callback.
    # Set to the hosted FQDN (e.g. https://turnstile.example.com) in production;
    # keep the callback URL registered in the GitHub app in sync.
    @property
    def PUBLIC_URL(self) -> str:
        return os.environ.get("TURNSTILE_PUBLIC_URL", "http://localhost:8100").rstrip("/")

    # Canonical list of models the gateway can serve, as JSON keyed by model:
    #   {"<model>": {"context": 131072}}
    # When empty, the app falls back to models seen in usage.
    @property
    def MODEL_REGISTRY(self) -> dict[str, dict]:
        try:
            raw = json.loads(os.environ.get("TURNSTILE_MODELS", "{}") or "{}")
        except (ValueError, TypeError):
            return {}
        return {m: dict(v) for m, v in raw.items() if isinstance(v, dict)}

    @property
    def MODELS(self) -> list[str]:
        return list(self.MODEL_REGISTRY)

    # Per-model metadata advertised on the UI (context length, etc.). The app
    # never sees upstream urls/keys (those stay gateway-side in TURNSTILE_UPSTREAMS).
    @property
    def MODEL_META(self) -> dict[str, dict]:
        return self.MODEL_REGISTRY

    def seed_state(self) -> tuple[bool, str]:
        """Describe the seeding config for health/logging. Returns (ok, message)."""
        if not self.SEED_ACTIVE and not self.APPROVERS:
            return False, "no TURNSTILE_SEED_ACTIVE/TURNSTILE_APPROVERS configured: nobody can self-bootstrap"
        if not self.GITHUB_CLIENT_ID:
            return False, "GITHUB_CLIENT_ID not configured: login disabled"
        return True, "ok"


config = Config()
