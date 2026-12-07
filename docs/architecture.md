# Architecture

How Turnstile fits between users and its model backends.

```mermaid
flowchart TB
  B["Browser"] -->|"GitHub OAuth"| CADDY
  T["Tools<br/>opencode · claude-code · curl"] -->|"ts- key (Bearer)"| CADDY

  CADDY["CADDY<br/>TLS (Let's Encrypt)"]

  CADDY -->|"UI · /api/v1 · /auth"| APP
  CADDY -->|"/v1"| GW

  APP["TURNSTILE APP<br/>FastAPI · web UI · /api/v1"]
  DB[("POSTGRES<br/>users · ts- keys · tm- keys · usage")]

  GW["GATEWAY<br/>ts_gateway (python) /v1"]

  GW -->|"validate /internal/v1/keys/validate (cached)"| APP
  GW -.->|"usage /internal/v1/usage"| APP
  APP --> DB

  GW -->|"/v1"| SELF["SELF-HOSTED<br/>vLLM on GPU (on-demand)"]
  GW -->|"/v1"| API["API PROVIDERS<br/>Anthropic / OpenAI"]
  GW -->|"/v1"| MaaS["MaaS / OpenShift<br/>OpenAI-compatible"]
```

- **Keys**: tools call the gateway with a `ts-` key; the gateway validates it against the app
  (`/internal/v1/keys/validate`, cached) and posts usage back (`/internal/v1/usage`).
- **Identity**: browsers sign in via GitHub OAuth; access is active/approver (seeded or approved).
- **Backends**: the gateway routes `/v1` to whichever upstream a model maps to — a
  self-hosted vLLM, an API provider, or a MaaS/OpenShift endpoint.
</content>
