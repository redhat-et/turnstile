# Turnstile

Keys and usage for your model gateway. A web UI + HTTP API for access and API
key management, designed to sit in front of a Praxis (+ Praxis AI) gateway.

```
turnstile/
  app/            # FastAPI + Jinja2 (server-rendered) + Postgres: webui + API
  gateway/        # (M2) praxis-ai config + custom filters (key validation, usage)
  tests/          # unit/ (pure) + integration/ (real Postgres via podman)
  manage.py       # operator CLI: db-init, seed-user, approve/reject/revoke, list-users
```

## Identity + access

- **GitHub OAuth (phase 1)** is authentication only. Authorization is Turnstile's:
  a user is `active` if seeded out of band or approved by an approver.
- **Access workflow**: unseeded users land on "Request access"; approvers approve/reject.
- **Out-of-band seeding** (env): `TURNSTILE_SEED_ACTIVE=github:mrodden`, `TURNSTILE_APPROVERS=github:benny`
- Operator CLI: `python3 manage.py seed-user github:mrodden --approver`, `approve/reject/revoke/promote`, `list-users`.

## API keys

- Format `ts-<keyid>_<secret>` — `keyid` = 96-bit random (embedded per-key salt),
  `secret` = 256-bit random, base62.
- Stored: `SHA-256("ts-:" + keyid + "\x00" + secret)` only. Full key shown once at
  creation; UI/list/detail/logs show only the prefix. Optional per-key `expires_in`.
- Validation (from the gateway): `POST /internal/keys/validate` (shared secret).

## Run

```sh
make setup          # create .venv + deps
make run           # uvicorn on :8100 (needs DATABASE_URL)
make test         # unit tests (fast)
make itest       # integration tests (spins a throwaway Postgres via podman)
```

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

## Praxis gateway

Production gateway = praxis-ai + the `turnstile_auth` / `turnstile_usage` filters in
`gateway/praxis/turnstile-filters/`. The crate is an out-of-tree path dependency of the
`praxis-ai-proxy` server (auto-registered via `[package.metadata.praxis-filters]`) and is
built in the praxis-ai checkout at `../.scratch/praxis/ai`.

```sh
make build-gateway    # cargo build -p praxis-ai-proxy (needs cmake on PATH + openssl-devel)
make validate-gateway  # praxis-ai -t -c gateway/praxis/gateway.yaml
TURNSTILE_UPSTREAM_KEY=<provider key> ../.scratch/praxis/ai/target/debug/praxis-ai -c gateway/praxis/gateway.yaml
```

Pipeline: `turnstile_auth` validates the `ts-` key (with model scoping) →
`credential_injection` swaps in the provider upstream key → `turnstile_usage` +
`token_count` record usage at end of stream. The dev gateway is `gateway/ts_gateway`.

## Compose (podman)

Run the full stack locally with podman + `podman-compose` (into `.venv`):

```sh
cp .env.example .env   # set TURNSTILE_UPSTREAMS (models -> upstreams), OAuth, etc.
make compose-install   # pip install podman-compose
make up              # db + app + ts_gateway (python)  -> App :8100, Gateway :8060
make up-proxy        # alias of `up`
make up-praxis      # same stack but the praxis-ai gateway (Rust; builds it first)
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
- Point `<fqdn>` at this host and open 80/443. For a local test without a
  public FQDN, switch the `tls` line in `deploy/Caddyfile` to `tls internal`.

## Roadmap

- **M1 (done):** scaffold, GitHub OAuth, sessions, seeding, request/approve flow,
  key CRUD + UI, internal validate. Integration gate green (real Postgres).
- **M2 (done):** `/internal/usage` ingest (idempotent), `manage.py mint-key`,
  `gateway/ts_gateway` (dev gateway: auth+cache w/ model scoping, per-model
  upstream routing + key injection, streaming, usage posting), `gateway/mock_vllm`,
  `gateway/praxis` config + filter source.
  E2E gate green: key -> gateway -> vLLM -> usage.
- **M3 (done):** versioned paths (`/api/v1/*`, `/internal/v1/*`), usage query API
  (`GET /api/v1/usage`: totals/by_model/by_key/series/recent, filters, buckets,
  pagination, self-only isolation; `GET /api/v1/usage/models`), `/usage` page
  with SVG chart + filters. Gate green.
- **M5:** internal OIDC provider (subject = rhatUUID).
