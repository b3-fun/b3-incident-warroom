<p align="center">
  <img src="./assets/hero-banner.png" alt="Incident War Room on B3IQ" width="880" />
</p>

<p align="center">
  <a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-incident-warroom">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-light.svg">
      <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="38">
    </picture>
  </a>&nbsp;&nbsp;
  <a href="https://incident-warroom.b3iq.app">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/try-live-demo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/try-live-demo-light.svg">
      <img alt="Try Live Demo" src="./assets/try-live-demo-dark.svg" height="38">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://incident-warroom.b3iq.app"><b>Live App</b></a> &middot;
  <a href="#live-walkthrough">Demo</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#b3iq-vs-diy-stack">B3IQ vs. DIY</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="https://b3iq.org/platform/templates">All Templates</a>
</p>

Monitors target URLs on scheduled B3IQ Routines and deduplicates incidents in SQLite. When a target degrades, a five-stage SSE pipeline captures live browser evidence, runs an `egress: deny` Firecracker diagnostic probe, checks Hacker News for outage threads, and drafts a blameless postmortem.

<p align="center">
  <img src="./assets/preview.png" alt="Incident War Room live on B3IQ" width="880" />
</p>

## Live Walkthrough

<p align="center">
  <img src="./assets/demo.gif" alt="Incident War Room animated walkthrough on incident-warroom.b3iq.app" width="880" />
</p>

<p align="center"><em>Running a live 5-stage SRE triage and postmortem pipeline on incident-warroom.b3iq.app.</em></p>

## Architecture

<p align="center">
  <img src="./assets/architecture.png" alt="Incident War Room B3IQ architecture" width="880" />
</p>

<p align="center"><em>Scheduled B3IQ Routines, Managed Browsers, Render captures, Firecracker probes, and SQLite run from one b3iq.yaml.</em></p>

## B3IQ vs. DIY Stack

<p align="center">
  <img src="./assets/stack-comparison.png" alt="B3IQ vs. DIY Stack — Incident War Room" width="880" />
</p>

<p align="center"><em>Right-sized 512 MiB B3IQ service with Qwen 3.5 9B FP8 token parity (Dec 2026 list prices; solo hobby free tiers differ). Methodology and raw JSON in <a href="https://github.com/b3-fun/b3-platform-benchmarks">b3-fun/b3-platform-benchmarks</a>.</em></p>

<details>
<summary><strong>View full 3-tier cost breakdown (Solo / Team / Scale)</strong></summary>

<br/>

| Stack | Vendors | External Keys | Solo (100/mo) | Team (1,000/mo · 4 devs) | Scale (10,000/mo · 5 devs) |
| :--- | :---: | :---: | ---: | ---: | ---: |
| **B3IQ Platform** (`512 MiB` · `b3iq.yaml`) | **1** | **0** | `$6.16` | **`$10.74`** | `$56.47` |
| **Vercel + Turso + Browserless + OpenRouter** | 4 | 3 | `$0.14` | `$135.40` | `$283.00` |
| **Railway + E2B + Browserless + OpenRouter** | 4 | 3 | `$5.14` | `$196.56` | `$325.62` |

</details>

## Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero secrets required)
npx b3iq deploy https://github.com/b3-fun/b3-incident-warroom

# Local tests & offline demo
npm install && npm test
DEMO_MODE=1 npm start   # http://localhost:8000
```

<details>
<summary><strong>Triage stages, API & CI evals</strong></summary>

<br/>

- **5-stage pipeline:** Browser scrape -> Render screenshot -> Firecracker TLS/header probe -> `io.b3os/hacker-news` outage correlation -> postmortem synthesis.
- **Endpoints:** `GET /healthz`, `GET/POST /api/monitors`, `POST /api/incidents/triage`, `GET /api/incidents/:id/stream` (SSE), `POST /api/eval`.
- **Routine & storage:** `health-probe` routine plus a `2 GiB` `/data` SQLite volume for monitors and deduped timelines.
- **CI evals:** `b3iq.yaml` runs `evals/cases.jsonl` checking severity classification and postmortem completeness.

</details>

---

Apache-2.0 · Built on [B3IQ](https://b3iq.org) · [Browse all templates](https://b3iq.org/platform/templates)
