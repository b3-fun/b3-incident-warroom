# Incident War Room

Watch a service, investigate a failed check and verify recovery before closing the incident.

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
  <a href="https://incident-warroom.b3iq.app"><img src="./assets/preview.png" alt="Simulated checkout recovery with a failed HTTP 502 check and two healthy responses" width="1040" /></a>
</p>

## Watch a service

1. Choose **Watch service** and enter a public URL you have permission to check. **Name and expected response** lets you change the defaults of HTTP 200 and 2,500 ms.
2. Select **Check once**, or opt into **Repeat** and choose **Start watching** if scheduling is available. The first check runs immediately. The dashboard shows the last result and the next scheduled check.
3. Open **View active incident** to inspect evidence. **Run triage** gathers additional diagnostics. The first healthy response records recovery and leaves the incident open for review.
4. Resolve the incident and **Export postmortem** or **Export JSON**. **Stop watching** cancels future checks and keeps the history.

## Run locally

From the repository root with Node.js 24 or newer, run

```bash
npm ci
npm test
npm run typecheck
HOST=127.0.0.1 DATA_DIR=./data/demo npm run demo
```

Open [localhost:8000](http://127.0.0.1:8000). Select **Watch service → Try an outage and recovery → Start watching**. Demo mode simulates an HTTP 502 followed by HTTP 200 without contacting the endpoint. Use **Check** for the next response or wait 30 seconds. The screenshot uses a five-second demo interval.

## Enable live monitoring

Deploy [b3iq.yaml](./b3iq.yaml). A new live deployment starts empty with manual checks available. The manifest mounts persistent SQLite storage at `/data`.

- Set `MONITOR_TOKEN` as a service secret with at least 24 random characters. Set `AUTO_POLL_INTERVAL_S` to a whole number from 60 to 86,400. Restart the service. Missing or invalid settings disable recurring live checks.
- Enter the token over HTTPS to start or stop a watch. Choose **Schedule** for a previously saved service. Existing unscheduled services require an explicit opt-in.
- Each active watch checks while the service runs. A 900-second interval means about 96 checks per day per URL. Live checks and triage use credits.

The operator token protects scheduling and deletion of scheduled services. The dashboard, manual checks, triage and history remain shared. The app opens with a link you share: run `b3iq app link` for one. To let anyone in, set `access: public` in the manifest, which needs credit on your account. Keep secrets out of monitored URLs and responses.

For a local live run, unset `DEMO_MODE` and set `B3IQ_API_KEY` to a key from [b3iq.org/dashboard/keys](https://b3iq.org/dashboard/keys). Use `HOST=127.0.0.1 DATA_DIR=./data/live npm start` to keep live history separate.

## API and upgrades

`POST /api/monitors` saves a URL. Add `"watch": true` and the operator bearer token to start a live watch. Use `POST /api/monitors/:id/check` for a single check or `POST /api/monitors/:id/schedule` with `{"enabled":false}` and the token to stop.

The bundled [health probe](./routines/health-probe.yaml) runs on demand with an explicit URL. If an older deployment registered the sample Cloudflare cron separately, disable it there.

---

[Apache 2.0](./LICENSE) · [B3IQ](https://b3iq.org) · [Browse templates](https://b3iq.org/platform/templates)
