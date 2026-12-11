# Incident War Room

**Always-on SRE incident war room on B3IQ with persistent SQLite memory, 5-stage automated triage, and zero external API keys.**

Monitor endpoints with latency sparklines and 24h SLO tracking. When an outage fires (or on manual triage), War Room scrapes the endpoint via Vision, captures a forensic `1280×800` PNG via Render, runs isolated Firecracker payload diagnostics, checks Hacker News for wider cloud outages, and synthesizes a `SEV1`–`SEV4` RCA + runbook with `b3os/default`.

<a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-incident-warroom">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-light.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-dark.svg">
    <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="36">
  </picture>
</a>

---

### Architecture

![Incident War Room B3IQ Architecture](./assets/architecture.svg)

| B3IQ Primitive | Role in Incident War Room | Keys Needed |
| :--- | :--- | :--- |
| **Vision Scrape** | `POST /v1/vision/scrape` checks live HTTP status, redirects, latency, and response content under `egress: deny` | None |
| **Render Capture** | `POST /v1/render/screenshots` (`1280×800`, `dpr: 1`, PNG) stores visual outage evidence via `artifacts[0].url` | None |
| **`sandbox/probe`** | Ephemeral `base` microVM (`1 vCPU`, `512 MiB`, `egress: deny`) extracts fingerprints &amp; trace IDs and deletes in `finally` | None |
| **`io.b3os/hacker-news`** | `POST /v1/actions/call` (`search-recent@1`) scores wider provider/cloud outage correlation | None |
| **Platform Inference** | `b3os/default` synthesizes severity, probable root cause, reproduction commands, and remediation steps | None |
| **Routine + Volume** | `routines/health-probe.yaml` runs every 15m; `2 GiB` SQLite WAL volume at `/data/warroom.db` persists all history | None |

---

### Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero secrets required)
npx b3iq deploy https://github.com/b3-fun/b3-incident-warroom

# Run tests & typecheck locally
npm install && npm test && npx tsc --noEmit

# Local UI preview
DEMO_MODE=1 npm start   # http://localhost:8000
```

<details>
<summary><strong>API, Lifecycle &amp; Evals</strong></summary>

- **Incident workflow:** Deduplicated fingerprinting (`host + path`), `open → acknowledged → resolved` transitions, operator notes, and downloadable Markdown postmortems (`GET /api/incidents/:id/postmortem.md`).
- **Endpoints:** `GET /healthz`, `GET /api/overview`, `GET/POST/DELETE /api/monitors`, `POST /api/monitors/:id/check`, `POST /api/incidents/triage`, `GET /api/incidents/:id/stream` (SSE), `PATCH /api/incidents/:id`, `POST /api/eval`.
- **Evals:** `b3iq.yaml` wires `evals/cases.jsonl` to `POST /api/eval` (`rca-triage`).

</details>

Apache-2.0 · Built with [B3IQ](https://b3iq.org)
