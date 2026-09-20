PY := .venv/bin/python
PIP := .venv/bin/pip
COMPOSE := .venv/bin/podman-compose

.PHONY: setup run test itest unit app-down compose-install up up-proxy up-hosted down down-clean test-ui all-test

setup:
	python3 -m venv .venv
	$(PIP) install -r requirements.txt

run:
	DATABASE_URL=$${DATABASE_URL:-postgresql+psycopg://turnstile:turnstile@127.0.0.1:5432/turnstile} \
	$(PY) -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8100

# unit (pure, no I/O)
test:
	$(PY) -m pytest tests/unit

# integration (unit + real Postgres + gateway proxy against a mock vLLM)
itest:
	$(PY) -m pytest tests/unit tests/integration tests/proxy -v

# full-stack e2e over real HTTP (Postgres + app + mock vLLM + proxy)
e2e:
	$(PY) -m pytest tests/e2e -v

# browser UI tests via Playwright against the running compose stack (`make up` first)
test-ui:
	$(PIP) install -r requirements-ui.txt
	$(PY) -m playwright install chromium
	$(PY) -m pytest tests/ui

# compose (podman) helpers -- full stack: db + app + ts_gateway on :8060
compose-install:
	$(PIP) install podman-compose

up:
	$(COMPOSE) --profile proxy build app
	$(COMPOSE) --profile proxy up -d
	@echo "App: http://127.0.0.1:8100  Gateway (ts_gateway): http://127.0.0.1:8060"

up-proxy:
	$(MAKE) up

# up-hosted: db + app + ts_gateway + Caddy for a public FQDN with automatic
# TLS (Let's Encrypt). Requires TURNSTILE_HOST=<fqdn> resolving to this host.
up-hosted:
	@test -n "$${TURNSTILE_HOST}" || (echo "TURNSTILE_HOST=<fqdn> is required (e.g. TURNSTILE_HOST=turnstile.example.com)" && exit 1)
	$(COMPOSE) --profile proxy --profile hosted build app
	$(COMPOSE) --profile proxy --profile hosted up -d
	@echo "Hosted: https://$${TURNSTILE_HOST}  (UI+API via Caddy; /v1 -> gateway)"

# down keeps the db volume; down-clean also removes it
down:
	$(COMPOSE) down 2>/dev/null || true
	-podman pod rm -f pod_turnstile 2>/dev/null || true
	@echo "stopped (db volume kept)"

down-clean:
	$(COMPOSE) down -v 2>/dev/null || true
	-podman pod rm -f pod_turnstile 2>/dev/null || true
	-podman volume rm turnstile_db-data 2>/dev/null || true
	@echo "stopped and db volume removed"

all-test:
	$(PY) -m pytest tests/unit tests/integration tests/proxy
	$(PY) -m pytest tests/e2e
