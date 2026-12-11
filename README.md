# b3-incident-warroom

[![Deploy on B3IQ](https://b3iq.org/button.svg)](https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-incident-warroom)

An always-on SRE incident command center running on B3IQ with zero external API keys. It watches HTTP endpoints, deduplicates flapping alerts in SQLite on a mounted B3IQ Volume, captures outage screenshots, runs isolated microVM diagnostics, checks Hacker News for wider cloud outages, and drafts a remediation runbook and Markdown postmortem.

Deploy from your terminal in one command:

```bash
npx b3iq deploy https://github.com/b3-fun/b3-incident-warroom
```

## What runs on B3IQ (zero external keys)

Inside a B3IQ sandbox, `warroom` calls the local control plane at `http://127.0.0.1:7700` using its service grant (`b3iq.yaml`). Outbound internet egress on the service itself is denied (`egress: { mode: deny }`); every external probe runs through B3IQ primitives instead.

| Capability | B3IQ Primitive | Endpoint / Resource | External Keys |
| --- | --- | --- | --- |
| Live endpoint check & error scrape | Vision | `POST /v1/vision/scrape` | None |
| Visual outage evidence (1280x800 PNG) | Render | `POST /v1/render/screenshots` | None |
| Deterministic forensic probe | Ephemeral Sandbox (`probe`) | `POST /v1/sandboxes` -> `exec` -> `DELETE` | None |
| Broader cloud outage signal | Action Pack (`io.b3os/hacker-news`) | `POST /v1/actions/call` (`search-recent@1`) | None |
| Scheduled 15-minute synthetic probes | Routine (`health-probe`) | `routines/health-probe.yaml` | None |
| Severity rating, RCA & runbook | Inference (`b3iq/default`) | `POST /v1/infer/chat/completions` | None |
| Durable monitors, checks & postmortems | Volume (`warroom`, 2 GiB) | SQLite WAL at `/data/warroom.db` | None |

If you want outbound pager alerts, set `ALERT_ACTION_REF` (for a Vault-connected Slack, Discord, or Resend action pack) or local webhook variables from `.env.example`. Without them, the app runs standalone and keeps every record in SQLite.

## How triage works

Monitoring checks hit `POST /api/monitors/:id/check`, which scrapes the target via B3IQ Vision and checks HTTP status, optional expected body text, and SLA latency budget. When a target degrades or returns 5xx, the store computes a host-and-path fingerprint (`api.example.com/v1/checkout`). If an open or acknowledged incident already exists for that fingerprint, the recurrence counter increments instead of opening a duplicate ticket. When the target turns green again, the monitor appends a recovery signal event to the active incident timeline so an operator can confirm stability before resolving.

Triggering `POST /api/incidents/triage` (from the UI or API) opens a Server-Sent Events stream at `/api/incidents/:id/stream` and runs five stages in order.

1. **Vision scrape** captures HTTP status, final redirected URL, response latency, and the error page body.
2. **Render capture** takes a 1280x800 PNG screenshot and attaches the signed artifact URL to the incident.
3. **Sandbox probe** boots a 1 vCPU / 512 MiB `base` Firecracker microVM, pipes captured telemetry over stdin to a zero-dependency Node script, extracts trace IDs (`cf-ray`, `x-request-id`), validates JSON payloads, classifies edge vs. origin failures, and prints exact `curl`, `openssl`, and `dig` commands. The `finally` block deletes the microVM even when `exec` errors.
4. **Hacker News check** queries `io.b3os/hacker-news/search-recent@1` for recent threads matching the detected provider or root domain and scores outage velocity with word-boundary keyword matching.
5. **RCA synthesis** sends all collected evidence to `b3iq/default` for a `SEV1`-`SEV4` rating, probable root cause, numbered remediation steps, and prevention tasks. Every step persists to `incident_events` in SQLite so reloading the browser replays the full timeline.

If a B3IQ gateway call fails in live mode, the service records and returns the real upstream error code. It never fakes healthy telemetry unless you explicitly start with `DEMO_MODE=1`.

## Local development

Requires Node 24+ (uses built-in `node:sqlite` and native TypeScript stripping, with only `hono` and `@hono/node-server` in production dependencies).

```bash
npm ci
```

Run with an offline simulated gateway for local UI previews:

```bash
npm run demo
# Open http://localhost:8000
```

Run against a live B3IQ gateway:

```bash
cp .env.example .env
# Edit B3IQ_API_URL and B3IQ_API_KEY
B3IQ_API_URL=https://control-plane.b3iq.org B3IQ_API_KEY=... npm run dev
```

Typecheck and run the full unit + HTTP + SSE + SQLite persistence test suite:

```bash
npm run typecheck
npm test
```

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness and SQLite readiness check (`200 OK`) |
| `GET` | `/api/overview` | Healthy monitor counts, active incidents, 24h uptime %, MTTR |
| `GET` | `/api/monitors` | List monitors with last 20 latency checks for sparklines |
| `POST` | `/api/monitors` | Add target `{ name, url, expected_status?, expected_text?, sla_ms? }` |
| `DELETE` | `/api/monitors/:id` | Remove a monitor and its check history |
| `POST` | `/api/monitors/:id/check` | Run Vision probe, record latency/status, open or deduplicate incident |
| `POST` | `/api/monitors/:id/routine` | Dispatch `routines/health-probe.yaml` via `/v1/routines/health-probe/runs` |
| `POST` | `/api/incidents/triage` | Start 5-stage automated triage (`202` async + SSE, or `?sync=1`) |
| `GET` | `/api/incidents` | List incidents (optional `?status=active\|open\|acknowledged\|resolved`) |
| `GET` | `/api/incidents/:id` | Fetch full incident evidence, RCA, and timeline events |
| `GET` | `/api/incidents/:id/stream` | SSE stream replaying persisted timeline and streaming live stage updates |
| `PATCH` | `/api/incidents/:id` | Acknowledge, resolve, reopen, change severity, or append an operator note |
| `GET` | `/api/incidents/:id/postmortem.md` | Download full incident postmortem as Markdown |
| `POST` | `/api/eval` | Deterministic evaluation endpoint backing `evals/cases.jsonl` |

## Evals and CI

`b3iq.yaml` declares the `rca-triage` eval suite pointing at `evals/cases.jsonl` (6 deterministic cases covering SLA degradation grading, HTTP 502 classification, URL deduplication fingerprints, Hacker News word-boundary signal scoring, Cloudflare edge payload forensics, and Markdown postmortem rendering).

`.github/workflows/b3iq.yml` runs `npm run typecheck` and `npm test` on Node 24 before deploying `main` via `npx --yes b3iq apply --yes`.

## License

Apache-2.0. See [LICENSE](./LICENSE).
