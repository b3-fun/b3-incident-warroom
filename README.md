# Incident War Room

**Always-on durable SRE agent and live triage console on B3IQ.** Monitors target URLs via scheduled B3IQ Routines + SQLite incident deduplication, runs a 5-stage SSE triage pipeline (Browsers + Render visual evidence + `egress: deny` Firecracker diagnostic probe + Hacker News outage correlation + `b3os/default` root-cause postmortems), and persists full incident timelines to SQLite.

<p>
<a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-incident-warroom">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-light.svg">
    <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="38">
  </picture>
</a>
&nbsp;
<a href="https://incident-warroom.b3iq.app">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/try-live-demo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/try-live-demo-light.svg">
    <img alt="Try Live Demo" src="./assets/try-live-demo-dark.svg" height="38">
  </picture>
</a>
</p>

> **Try it live:** [incident-warroom.b3iq.app](https://incident-warroom.b3iq.app) · **Browse all templates:** [b3iq.org/platform/templates](https://b3iq.org/platform/templates)

<br/>

![Incident War Room live on B3IQ](./assets/preview.png)

### Live Walkthrough (Captured with B3IQ Render)

![Incident War Room animated demo on incident-warroom.b3iq.app](./assets/demo.gif)

---

### Architecture

![Incident War Room B3IQ Architecture](./assets/architecture.svg)

| B3IQ Primitive | Role in Incident War Room | Keys Needed |
| :--- | :--- | :--- |
| **Browsers + Render** | Captures live failure state, HTTP metadata, and visual screenshots of degraded pages | None |
| **Isolated `base` Sandbox** | Warm Firecracker microVM (`512 MiB`, `egress: deny`) runs deterministic TLS/header/payload diagnostics | None |
| **`io.b3os/hacker-news`** | Correlates incidents against live Hacker News outage discussions | None |
| **Platform Inference** | `b3os/default` writes severity verdicts, remediation steps, and blameless Markdown postmortems | None |
| **Routine + SQLite Volume** | `health-probe` routine + `2 GiB` `/data` SQLite monitors, alerts & deduped incident timelines | None |

---

## B3IQ vs. DIY Stack

![B3IQ vs. DIY Stack — Incident War Room](./assets/stack-comparison.svg)

| Stack | Vendors | External Keys | Solo (100/mo) | Team (1,000/mo · 4 devs) | Scale (10,000/mo · 5 devs) |
| :--- | :---: | :---: | ---: | ---: | ---: |
| **B3IQ Platform** (`512 MiB` service · `b3iq.yaml`) | **1** | **0** | `$6.16` | **`$10.74`** | **`$56.47`** |
| **Vercel** + Turso + Browserless + OpenRouter | 4 | 3 | `$0.14` | `$135.40` | `$283.00` |
| **Railway** + E2B + Browserless + OpenRouter | 4 | 3 | `$5.14` | `$196.56` | `$325.62` |

<sub>Right-sized 512 MiB B3IQ service; Qwen 3.5 9B FP8 token parity across stacks; Dec 2026 list prices. Solo reflects hobby free tiers. Full methodology, raw latency JSON, and reproducible harnesses in [b3-fun/b3-platform-benchmarks](https://github.com/b3-fun/b3-platform-benchmarks).</sub>

---

### Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero secrets required)
npx b3iq deploy https://github.com/b3-fun/b3-incident-warroom

# Or run locally with tests
npm install && npm test
DEMO_MODE=1 npm start   # http://localhost:8000
```

<details>
<summary><strong>API, Triage Pipeline & Evals</strong></summary>

- **5-Stage Triage:** Browser scrape → Render screenshot → Firecracker probe sandbox → Hacker News outage check → Postmortem synthesis.
- **Endpoints:** `GET /healthz`, `GET/POST /api/monitors`, `POST /api/incidents/triage`, `GET /api/incidents/:id/stream` (SSE), `POST /api/eval`.
- **CI Evals:** `b3iq.yaml` runs `evals/cases.jsonl` verifying severity classification and postmortem completeness.

</details>

Apache-2.0 · Built with [B3IQ](https://b3iq.org)
