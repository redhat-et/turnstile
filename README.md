# Turnstile

Internal tool (private repo): keys and usage for your model gateway. A web UI +
HTTP API for access and API key management, fronted by `gateway/ts_gateway` (a
multimodel proxy that validates `ts-` keys and routes to the model backends).

```
turnstile/
  app/            # FastAPI + Jinja2 (server-rendered) + Postgres: webui + API
  gateway/        # ts_gateway (proxy) + mock_vllm (local test upstream)
  tests/          # unit/ (pure) + integration/ (real Postgres via podman)
  manage.py       # operator CLI: db-init, seed-user, approve/reject/revoke, list-users
```

## Identity + access

- **GitHub OAuth (phase 1)** is authentication only. Authorization is Turnstile's:
  a user is `active` if seeded out of band or approved by an approver.
  **Internal SSO via OIDC is the planned phase 2 (subject = rhatUUID) and is still
  pending.**
- **Access workflow**: unseeded users land on "Request access"; approvers approve/reject.
- **Out-of-band seeding** (env): `TURNSTILE_SEED_ACTIVE=github:mrodden`, `TURNSTILE_APPROVERS=github:benny`
- Operator CLI: `python3 manage.py seed-user github:mrodden --approver`, `approve/reject/revoke/promote`, `list-users`.

## API keys

- Format `ts-<keyid>_<secret>` — `keyid` = 96-bit random (embedded per-key salt),
  `secret` = 256-bit random, base62.
- Stored: `SHA-256("ts-:" + keyid + "\x00" + secret)` only. Full key shown once at
  creation; UI/list/detail/logs show only the prefix. Optional per-key `expires_in`.
- Validation (from the gateway): `POST /internal/v1/keys/validate` (shared secret).

## Retained mock image

For EnMaaS stage/load tests, the load-capable mock is published temporarily as:

```text
quay.io/modden/enmaas-api:turnstile-mock
quay.io/modden/enmaas-api:turnstile-mock-1021617
```

The mock image contains no provider key. `EXPECTED_KEY` is supplied at runtime.
Useful load-test env: `MOCK_LATENCY_MS`, `STREAM_DELAY_MS`,
`MOCK_PROMPT_TOKENS`, `MOCK_COMPLETION_TOKENS`, `MOCK_CACHED_TOKENS`,
`LOG_SAMPLE_RATE`, and `LOG_BODY` (off by default).

## Gateway (pluggable)

The gateway is a **component**, not part of the app; any proxy can front the model
backends if it follows the contract. The reference implementation is
`gateway/ts_gateway.py` (python). A **Rust (praxis-ai) prototype existed but is
currently abandoned** (kept in git history).

**Contract** — integrate via the app's internal APIs (header `X-Turnstile-Internal`):

1. **Auth check** — validate `Authorization: Bearer ts-...` via
   `POST /internal/v1/keys/validate`, passing the requested model so the app
   enforces the key's `model_scopes` (TTL-cached); 401 across `/v1` without a valid key.
2. **Credential swap (token pop/push)** — replace the client's `ts-` key with the
   upstream's key (`TURNSTILE_UPSTREAMS`); the client key never reaches the backend,
   the upstream key never reaches the client.
3. **Usage tracking** — at end of stream, post the upstream's `usage`
   (`prompt`/`completion`/`total`/`cached`) + `duration_ms` + unique `request_id` to
   `POST /internal/v1/usage` (idempotent ingest).

**Optional** — the client-facing surface is a deployment choice: an OpenAI-compatible
`/v1/chat/completions` relay (non-stream + SSE), model → upstream routing (unknown →
400), and a `/v1/models` catalog that may be **static from `TURNSTILE_UPSTREAMS`,
merged from each upstream's `/v1/models`, or omitted**.

(Both internal endpoints carry OpenAPI examples; `ts_gateway` is the reference.)

## Run

```sh
make setup          # create .venv + deps
make up            # quickest: full stack via podman-compose (db + app + gateway)
make test         # unit tests (fast)
make itest       # integration tests (spins a throwaway Postgres via podman)
```

See [docs/scaling.md](docs/scaling.md) for gateway choice and scaling notes.
See [docs/deploy.md](docs/deploy.md) for the hosting/deployment plan.

### Env

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL` | SQLAlchemy URL (postgresql+psycopg://...) |
| `SESSION_SECRET` | sign session cookies (required outside dev) |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth app (phase 1) |
| `TURNSTILE_SEED_ACTIVE` / `TURNSTILE_APPROVERS` | bootstrap cohort + approvers (`provider:identifier`) |
| `TURNSTILE_INTERNAL_SECRET` | shared secret for `/internal/*` |
| `TURNSTILE_GATEWAY_URL` | gateway base URL shown in onboarding snippets (default `http://127.0.0.1:8060`) |
| `TURNSTILE_PUBLIC_URL` | app public base URL used for the GitHub OAuth callback (default `http://localhost:8100`; set to `https://<fqdn>` when hosted) |
| `TURNSTILE_MODELS` | canonical gateway model list (`model1,model2`); keys may be scoped to these |

## Compose (podman)

Run the full stack locally with podman + `podman-compose` (into `.venv`):

```sh
cp .env.example .env   # set TURNSTILE_UPSTREAMS (models -> upstreams), OAuth, etc.
make compose-install   # pip install podman-compose
make up              # db + app + ts_gateway (python)  -> App :8100, Gateway :8060
make up-proxy        # alias of `up`
make down           # stop + remove containers (keeps the db volume)
make down-clean   # also delete the db volume
make test-ui      # Playwright UI tests (separate suite; needs `make up` first)
```

## Hosted (public FQDN, TLS via Caddy)

`make up-hosted` runs the same stack plus a Caddy front on 80/443 that
path-routes `/v1/*` to the gateway and everything else (UI, `/api`, `/auth`) to
the app, obtaining a Let's Encrypt certificate automatically.

```sh
make up-hosted TURNSTILE_HOST=turnstile.example.com
```

Before that:

- Set `TURNSTILE_PUBLIC_URL=https://<fqdn>` (drives the GitHub OAuth callback)
  and `TURNSTILE_GATEWAY_URL=https://<fqdn>` (onboarding snippets) in `.env`.
- Register `<fqdn>/auth/callback` in the GitHub OAuth app (alongside the local
  `http://localhost:8100/auth/callback` entry — both can coexist).
- Point `<fqdn>` at this host and open 80/443. Automatic HTTPS (Let's Encrypt) is
  on by default; for a local test without a public FQDN, use `tls internal` in
  `deploy/Caddyfile`.

## Roadmap

- **M1 (done):** scaffold, GitHub OAuth, sessions, seeding, request/approve flow,
  key CRUD + UI, internal validate. Integration gate green (real Postgres).
- **M2 (done):** `/internal/usage` ingest (idempotent), `manage.py mint-key`,
  `gateway/ts_gateway` (auth+cache w/ model scoping, per-model upstream routing +
  key injection, streaming, usage posting), `gateway/mock_vllm`.
  E2E gate green: key -> gateway -> vLLM -> usage.
- **M3 (done):** versioned paths (`/api/v1/*`, `/internal/v1/*`), usage query API
  (`GET /api/v1/usage`: raw rows with filters + pagination), `/usage` page with
  SVG chart, CSV export, `/metrics`, Caddy `up-hosted`. Gate green.
- **M5 (pending):** internal SSO via OIDC (subject = rhatUUID) — awaiting the
  internal IdP's client_id/secret; GitHub OAuth remains the active identity provider.
