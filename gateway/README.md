# Turnstile gateway

Two ways to front the model backends. Both validate `ts-` keys against the
Turnstile app (`POST /internal/v1/keys/validate`) and record usage
(`POST /internal/v1/usage`); the client key never reaches the model backend.

| Artifact | Use | Notes |
|----------|-----|-------|
| `ts_gateway.py` | local dev / e2e / self-hosted | lightweight FastAPI, streaming, per-model upstream routing (`TURNSTILE_UPSTREAMS`) |
| `mock_vllm.py` | e2e + local testing | fake vLLM (streaming + usage), requires the gateway's upstream key |
| `praxis/` | production (OpenShift/k8s) | praxis-ai config + custom Rust filters (`turnstile_auth`, `turnstile_usage`) |

## ts_gateway (Python proxy)

```sh
TURNSTILE_VALIDATE_URL=http://app:8100/internal/v1/keys/validate \
TURNSTILE_USAGE_URL=http://app:8100/internal/v1/usage \
TURNSTILE_INTERNAL_SECRET=... \
TURNSTILE_UPSTREAMS='{"my-model":{"url":"http://vllm:8000/v1","key":"..."}}' \
uvicorn gateway.ts_gateway:app --host 0.0.0.0 --port 8060
```

`TURNSTILE_UPSTREAMS` maps each advertised model to its upstream (`{url, key}`);
requests for a model not listed get a `400 model not found`. `/v1/models` is built
by merging each upstream's own `/v1/models` (cached), so `max_model_len` and
other fields pass through.

Clients point at the proxy's `/v1` with `Authorization: Bearer ts-...`.

## Mock vLLM

```sh
MODEL=qwen-flash UPSTREAM_KEY=... uvicorn mock_vllm:app --port 8050
```

It 401s unless the request carries `Authorization: Bearer <UPSTREAM_KEY>`, so you
can verify the proxy injects its own key (and not the client's).

## Praxis (production)

`praxis/` holds the example `gateway.yaml` and the two custom Rust filters. The
filters are authored as skeletons against the Praxis `HttpFilter` trait and have **not
been compiled** here — adapt them to the praxis / praxis-ai versions pinned in the
cluster, then wire into the gateway deployment. The proxy's behavior is the reference:
validate + cache, upstream credential injection, token_count -> usage post.
