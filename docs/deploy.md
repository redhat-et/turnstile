# Deployment

How Turnstile is hosted: a small always-on box runs the app + Postgres +
`ts_gateway` + Caddy in front of a public FQDN, with the self-hosted model kept
on a separately-billed GPU host that can be torn down when not in use. All URLs and
IPs below are placeholders — substitute your real values.

## Topology

- **Always-on box (the only 24/7 infra)**: `app` + Postgres + `ts_gateway` +
  Caddy (compose `hosted` profile, `make up-hosted`) at `https://<fqdn>`.
  Caddy terminates TLS (Let's Encrypt) and path-routes `/v1/*` to the gateway,
  everything else (UI + `/api` + `/auth`) to the app.
- **Self-hosted model**: served from the GPU host (physically in Chicago, nearest
  AWS region used for the always-on box). It is only reachable while that host is up;
  when it is torn down, requests for the model fail with an upstream error (accepted
  behavior). Tear it down when idle — the hourly reservation cost stops only on teardown
  (running and shutdown both bill the same hourly rate).
- **External providers** (e.g. Anthropic/OpenAI) as additional upstreams: not yet
  wired; the gateway supports multiple upstreams via `TURNSTILE_UPSTREAMS`.

## Sizing / cost

| Item | Cost |
|------|------|
| Always-on box: `t4g.small` (2 vCPU / 2 GB), nearest region to the GPU host | ~$12/mo |
| Persistent disk (EBS gp3 ~20 GB) | ~$1–2/mo |
| Egress (LLM token traffic is small) | ~$0–9/mo |
| **Always-on fixed total** | **~$15–23/mo** |
| GPU host (self-hosted model) | per-hour reservation, only while up (teardown to stop) |
| External provider API usage | not yet used |

Resize the box up (e.g. `t4g.medium`, 8 GB) later if it grows; the same
checklist applies.

## Setup checklist

1. Provision the always-on box (`t4g.small`) in the nearest AWS region; attach an
   Elastic IP (free while attached to a running instance). Use persistent storage for the
   root disk and ensure compose volumes `db-data`, `caddy-data`, `caddy-config`
   live there so data/logs survive restarts.
2. Point `<fqdn>` at the Elastic IP; open ports 80/443.
3. `.env`:
   - `TURNSTILE_PUBLIC_URL=https://<fqdn>` (drives the OAuth callback)
   - `TURNSTILE_GATEWAY_URL=https://<fqdn>` (onboarding snippets)
   - `TURNSTILE_UPSTREAMS` = `{"<client-model>":{"url":"<upstream-url>/v1","key":"<upstream-key>"}}`
     for the self-hosted model (and any others)
   - strong `SESSION_SECRET` and `TURNSTILE_INTERNAL_SECRET`
4. Register `https://<fqdn>/auth/callback` in the OAuth app (coexists with the
   local `http://localhost:8100/auth/callback` entry).
5. Deploy: `make up-hosted TURNSTILE_HOST=<fqdn>`.

## Notes

- The gateway and app have no durable per-instance state (key validation cached,
  usage fire-and-forget), so the always-on box can later be scaled horizontally behind a
  load balancer. See `docs/scaling.md`.
</content>
