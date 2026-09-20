PY := .venv/bin/python
PIP := .venv/bin/pip
COMPOSE := .venv/bin/podman-compose

# praxis-ai checkout used to build the gateway (holds the praxis-ai-proxy binary).
# turnstile-filters is referenced from gateway/praxis/turnstile-filters as an
# out-of-tree path dependency; the praxis build auto-registers its filters.
PRAXIS_AI := $(CURDIR)/../.scratch/praxis/ai

.PHONY: setup run test itest unit app-down build-gateway validate-gateway compose-install up up-proxy up-hosted up-praxis down down-clean test-ui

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

# build the praxis-ai gateway (needs cmake on PATH + openssl-devel on the host)
build-gateway:
	PATH=$(PWD)/.venv/bin:$$PATH cargo +1.96.0 build --manifest-path $(PRAXIS_AI)/Cargo.toml -p praxis-ai-proxy

# validate the praxis gateway config (set TURNSTILE_UPSTREAM_KEY when credential_injection is enabled)
validate-gateway:
	TURNSTILE_UPSTREAM_KEY=$${TURNSTILE_UPSTREAM_KEY:-x} $(PRAXIS_AI)/target/debug/praxis-ai -t -c gateway/praxis/gateway.yaml

# run the turnstile-filters unit tests (out-of-tree crate; build into the shared scratch target dir)
test-filters:
	PATH=$(PWD)/.venv/bin:$$PATH CARGO_TARGET_DIR=$(CURDIR)/../.scratch/praxis/ai/target cargo +1.96.0 test --manifest-path gateway/praxis/turnstile-filters/Cargo.toml

# compose (podman) helpers -- full stack: db + app + one gateway on :8060
compose-install:
	$(PIP) install podman-compose

# up:       ts_gateway (python) gateway on :8060 -- no Rust build required
# up-proxy:  alias of `up`
# up-praxis: praxis-ai gateway (Rust binary; builds it first) -- exclusive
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

up-praxis: build-gateway
	$(COMPOSE) --profile praxis build app
	$(COMPOSE) --profile praxis up -d
	@echo "App: http://127.0.0.1:8100  Gateway (praxis): http://127.0.0.1:8060"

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
