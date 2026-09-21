# Gateway choice and scaling

Design notes on the Turnstile gateway (currently `gateway/ts_gateway`) and how it
would scale if used as a company-/team-wide internal proxy in front of both external
model providers (Anthropic, OpenAI) and self-hosted models.

## Why ts_gateway (and why praxis is not required)

LLM proxying is I/O-bound, long-lived streaming. The binding constraint is the
**upstreams** (provider rate limits, vLLM concurrency), not the proxy. A
uvicorn/FastAPI gateway like `ts_gateway` holds thousands of async connections per
worker, so a few replicas behind a load balancer handle an org-wide fan-in without a
Rust gateway.

The praxis-ai gateway path (custom Rust filters, kept in git history) is the
optional scale-up/enterprise path — higher per-box connection ceiling, HTTP/2
multiplexing, lower per-connection overhead. It is not needed at the load described
below.

## How the praxis filters were wired (for context)

The `turnstile_filters` crate implements the praxis `HttpFilter` trait and is a
compile-time dependency of the `praxis-ai-proxy` server, auto-registered via a
`[package.metadata.praxis-filters]` build marker. Consequences:

- Any **filter code** change requires a full `praxis-ai-proxy` rebuild.
- The **pipeline** (which filters, order, config) is runtime `gateway.yaml`.
- There is no dlopen/hot-reload for custom filter code.
- Keep filters thin and config-driven so behavior changes land in the Python app
  (no Rust recompile).

## Scaling model

- **Stateless gateway** (key validation cached, usage fire-and-forget) → scale by
  adding replicas behind a load balancer. No durable per-instance state.
- **Tens of thousands of connections**: incoming (fan-in) consumes FDs + memory,
  not ephemeral ports — raise `nofile`/`somaxconn`. Token traffic is KB/s per
  request, so bandwidth is negligible.
- **Ephemeral ports** (outbound fan-out) are per `(src IP -> dst IP:port)`. A
  load-balancer VIP is still "one upstream" for that leg; churn (short-lived,
  connection-per-request), not volume, is what exhausts ports. Mitigations: HTTP/2
  multiplexing to upstreams (many streams per connection) and more replicas. The
  number of *concurrent active* streams to one upstream is upstream-bound and far below
  the ~28k budget anyway.

## Sizing / topology (if used company-wide)

- ~20k users with multiple apps ≈ a few thousand concurrent active streams at peak, not
  one per user.
- N+1 design: 3 gateway replicas on separate boxes running at ~2/3 utilization so
  any 2 can carry the full peak without a cascade.
- Per box: 4–8 vCPU / 8–16 GB, ~10G NIC, small disk.
- Cost: ~$400–1,500/mo for 3 modest cloud VMs, or near-zero marginal as small
  replicas on existing k8s/OpenShift nodes. The proxy fleet is a rounding error
  versus upstream API/GPU spend.

## Current status

- Default gateway: `gateway/ts_gateway` (python, ts- key validation + model
  scoping, per-model upstream routing + key injection, streaming, usage posting).
- praxis-ai gateway + `turnstile_filters` are in git history if the scale-up path
  is ever needed.
</content>
