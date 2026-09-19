PY := .venv/bin/python
PIP := .venv/bin/pip

# praxis-ai checkout used to build the gateway (holds the praxis-ai-proxy binary).
# turnstile-filters is referenced from gateway/praxis/turnstile-filters as an
# out-of-tree path dependency; the praxis build auto-registers its filters.
PRAXIS_AI := $(CURDIR)/../.scratch/praxis/ai

.PHONY: setup run test itest unit app-down build-gateway validate-gateway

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

# build the praxis-ai gateway (needs cmake on PATH + openssl-devel on the host)
build-gateway:
	PATH=$(PWD)/.venv/bin:$$PATH cargo build --manifest-path $(PRAXIS_AI)/Cargo.toml -p praxis-ai-proxy

# validate the praxis gateway config (set TURNSTILE_UPSTREAM_KEY when credential_injection is enabled)
validate-gateway:
	TURNSTILE_UPSTREAM_KEY=$${TURNSTILE_UPSTREAM_KEY:-x} $(PRAXIS_AI)/target/debug/praxis-ai -t -c gateway/praxis/gateway.yaml

# run the turnstile-filters unit tests (out-of-tree crate; build into the shared scratch target dir)
test-filters:
	PATH=$(PWD)/.venv/bin:$$PATH CARGO_TARGET_DIR=$(CURDIR)/../.scratch/praxis/ai/target cargo +1.96.0 test --manifest-path gateway/praxis/turnstile-filters/Cargo.toml

all-test:
	$(PY) -m pytest tests/unit tests/integration tests/proxy
	$(PY) -m pytest tests/e2e
