import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import type { ClientOptions } from "@b3iq/sdk";
import { serve } from "@hono/node-server";
import { buildSandboxProbeScript } from "../src/analyzer.ts";
import { createApp } from "../src/app.ts";
import { B3iqApiError, B3iqClient } from "../src/b3iq.ts";
import { loadConfig, type WarRoomConfig } from "../src/config.ts";
import { WarRoomStore } from "../src/db.ts";
import { WarRoomEngine } from "../src/warroom.ts";

/** SDK options that send every call to a mock API, as the SDK does from inside a deployed service: no key. */
function onNode(url: string, extra: ClientOptions = {}): ClientOptions {
  return { nodeUrl: url, apiKey: null, ...extra };
}

/** Answers with an RFC 9457 problem, the API's error body. A busy answer asks for an immediate retry. */
function sendProblem(res: http.ServerResponse, status: number, code: string, detail: string): void {
  const busy = status === 429 || status === 503;
  res.writeHead(status, { "Content-Type": "application/problem+json", ...(busy ? { "Retry-After": "0" } : {}) });
  res.end(JSON.stringify({ type: `https://docs.b3iq.org/errors#${code}`, title: code, status, code, detail }));
}

interface MockB3iqState {
  scrapeMode: "healthy" | "outage_502" | "cached_fast";
  /** Pages the pretend page cache holds a good copy of. */
  cachedUrls: Set<string>;
  failSandboxExec: boolean;
  calls: Array<{ method: string; path: string; auth: string | undefined; body: unknown }>;
  createdSandboxes: string[];
  deletedSandboxes: string[];
}

function startMockB3iqServer(): Promise<{
  url: string;
  state: MockB3iqState;
  close: () => Promise<void>;
}> {
  const state: MockB3iqState = {
    scrapeMode: "healthy",
    cachedUrls: new Set(),
    failSandboxExec: false,
    calls: [],
    createdSandboxes: [],
    deletedSandboxes: [],
  };

  let sbxSeq = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body: Record<string, unknown> = {};
      if (raw.trim()) {
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }

      const method = req.method || "GET";
      const reqPath = req.url || "/";
      state.calls.push({
        method,
        path: reqPath,
        auth: req.headers.authorization,
        body,
      });

      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(payload));
      };

      if (method === "POST" && reqPath === "/v1/vision/scrape") {
        const targetUrl = String(body.url || "https://example.com/");
        // Vision answers from its page cache unless the call sets `max_age_ms: 0`. Only pages that loaded are kept.
        if (state.scrapeMode === "outage_502" && body.max_age_ms !== 0 && state.cachedUrls.has(targetUrl)) {
          return send(200, {
            object: "scrape",
            url: targetUrl,
            final_url: targetUrl,
            status_code: 200,
            content_type: "text/html; charset=utf-8",
            tier: "fetch",
            cache: { state: "hit", age_s: 60 },
            metadata: { title: "Payments API — Operational" },
            markdown: "# Payments API\nAll systems operational",
            text: "Payments API All systems operational",
            html: "<html><body>All systems operational</body></html>",
            warnings: [],
            timing: { total_ms: 1 },
          });
        }
        if (state.scrapeMode === "healthy") state.cachedUrls.add(targetUrl);
        if (state.scrapeMode === "cached_fast") {
          setTimeout(() => {
            send(200, {
              object: "scrape",
              url: targetUrl,
              final_url: targetUrl,
              status_code: 200,
              content_type: "text/html; charset=utf-8",
              tier: "fetch",
              cache: { state: "hit", age_s: 12 },
              metadata: { title: "B3IQ Portal" },
              markdown: "# B3IQ\nPortal operational",
              text: "B3IQ Portal operational",
              html: "<html><body>B3IQ Portal</body></html>",
              warnings: [],
              timing: { total_ms: 1 },
            });
          }, 25);
          return;
        }
        if (state.scrapeMode === "outage_502") {
          return send(200, {
            object: "scrape",
            url: targetUrl,
            final_url: targetUrl,
            status_code: 502,
            content_type: "text/html; charset=utf-8",
            tier: "browser",
            cache: { state: "miss", age_s: 0 },
            metadata: { title: "502 Bad Gateway | Cloudflare" },
            markdown: "# 502 Bad Gateway\nCloudflare Ray ID: 9a8b7c6d5e4f3210-SJC",
            text: "502 Bad Gateway Cloudflare Ray ID: 9a8b7c6d5e4f3210-SJC",
            html: "<html><head><title>502 Bad Gateway</title></head><body>Cloudflare Ray ID: 9a8b7c6d5e4f3210-SJC</body></html>",
            warnings: [],
            timing: { total_ms: 480 },
          });
        }
        return send(200, {
          object: "scrape",
          url: targetUrl,
          final_url: targetUrl,
          status_code: 200,
          content_type: "text/html; charset=utf-8",
          tier: "fetch",
          cache: { state: "miss", age_s: 0 },
          metadata: { title: "Payments API — Operational" },
          markdown: "# Payments API\nAll systems operational",
          text: "Payments API All systems operational",
          html: "<html><body>All systems operational</body></html>",
          warnings: [],
          timing: { total_ms: 145 },
        });
      }

      if (method === "POST" && reqPath === "/v1/render/screenshots") {
        assert.equal("device_scale_factor" in body, false, "must use dpr, not device_scale_factor");
        assert.equal(body.dpr, 1);
        const targetUrl = String(body.url || "https://example.com/");
        return send(200, {
          id: "shot_01test00000000000000000001",
          object: "screenshot",
          status: "succeeded",
          source: { url: targetUrl },
          status_code: state.scrapeMode === "outage_502" ? 502 : 200,
          final_url: targetUrl,
          width: 1280,
          height: 800,
          format: "png",
          artifacts: [
            {
              id: "art_01test00000000000000000001",
              object: "artifact",
              kind: "image",
              content_type: "image/png",
              width: 1280,
              height: 800,
              url: "https://usercontent.b3os.org/a/art_01test/outage.png?sig=mock",
            },
          ],
          created_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 86400000).toISOString(),
          timing: { total_ms: 310 },
          metadata: {},
        });
      }

      if (method === "POST" && reqPath === "/v1/sandboxes") {
        assert.equal(body.template, "base");
        assert.equal(body.vcpu, 1);
        assert.equal(body.memory_mib, 512);
        assert.deepEqual(body.egress, { mode: "deny" });
        sbxSeq++;
        const id = `sbx_01test0000000000000000000${sbxSeq}`;
        state.createdSandboxes.push(id);
        return send(201, {
          id,
          object: "sandbox",
          status: "running",
          template: body.template || "base",
        });
      }

      if (method === "POST" && /^\/v1\/sandboxes\/[^/]+\/exec$/.test(reqPath)) {
        if (state.failSandboxExec) {
          return sendProblem(res, 502, "sandbox_unreachable", "Simulated sandbox exec crash");
        }
        return send(200, {
          object: "exec_result",
          exit_code: 0,
          signal: null,
          timed_out: false,
          duration_ms: 165,
          stdout_truncated: false,
          stderr_truncated: false,
          stderr: "",
          stdout: JSON.stringify({
            fingerprint: "provider_edge",
            classification: "Edge proxy failure between Cloudflare and origin (HTTP 502)",
            http_status: 502,
            sla_breach_ratio: 0.24,
            json_valid: null,
            json_error_keys: [],
            trace_ids: ["cf-ray:9a8b7c6d5e4f3210-SJC"],
            detected_clues: ["Cloudflare edge error signature found"],
            reproduction_commands: [
              "curl -iSsv --max-time 15 'https://payments.example.com/health'",
              "dig +short A payments.example.com",
            ],
          }),
        });
      }

      if (method === "DELETE" && /^\/v1\/sandboxes\/([^/]+)$/.test(reqPath)) {
        const match = reqPath.match(/^\/v1\/sandboxes\/([^/]+)$/);
        if (match?.[1]) {
          state.deletedSandboxes.push(decodeURIComponent(match[1]));
        }
        return send(200, { deleted: true });
      }

      if (method === "POST" && reqPath === "/v1/actions/call") {
        if (body.ref !== "io.b3os/hacker-news/search-recent@1") {
          return sendProblem(res, 404, "action_not_found", `Unexpected ref ${String(body.ref)}`);
        }
        return send(200, {
          object: "action_result",
          ref: "io.b3os/hacker-news/search-recent@1.0.1",
          output: {
            total: 2,
            page: 0,
            pages: 1,
            stories: [
              {
                id: "43990011",
                title: "Cloudflare experiencing widespread 502 Bad Gateway outage",
                url: "https://www.cloudflarestatus.com/",
                hn_url: "https://news.ycombinator.com/item?id=43990011",
                author: "netops",
                points: 340,
                comments: 195,
                created_at: new Date(Date.now() - 15 * 60 * 1000).toISOString(),
                created_at_i: Math.floor((Date.now() - 15 * 60 * 1000) / 1000),
              },
            ],
          },
          timing: { total_ms: 92 },
        });
      }

      if (method === "POST" && reqPath === "/v1/infer/chat/completions") {
        return send(200, {
          id: "chatcmpl_mock_01",
          model: String(body.model || "b3os/default"),
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content: JSON.stringify({
                  severity: "SEV1",
                  summary: "Payments API is returning HTTP 502 behind Cloudflare edge with active broader outage corroboration on Hacker News.",
                  probable_root_cause: "Cloudflare edge proxy failing to reach origin (cf-ray 9a8b7c6d5e4f3210-SJC) during wider edge outage.",
                  impact: "All external checkout and health requests to payments.example.com are failing with HTTP 502.",
                  timeline: [
                    "Vision scrape detected HTTP 502 in 480ms.",
                    "Render captured visual 502 error page artifact.",
                    "Sandbox microVM classified failure as provider_edge and extracted cf-ray.",
                    "Hacker News showed a high-velocity Cloudflare 502 outage thread.",
                  ],
                  remediation_steps: [
                    {
                      title: "Verify direct origin health bypassing edge proxy",
                      detail: "Confirm origin pods are healthy before initiating DNS failover.",
                      command: "curl -iSsv --max-time 15 'https://payments.example.com/health'",
                    },
                    {
                      title: "Activate secondary edge failover route",
                      detail: "Shift traffic off impacted edge zone until Cloudflare clears incident.",
                    },
                  ],
                  reproduction_commands: [
                    "curl -iSsv --max-time 15 'https://payments.example.com/health'",
                  ],
                  prevention_actions: [
                    "Maintain multi-CDN failover DNS record for critical checkout API.",
                  ],
                }),
              },
            },
          ],
        });
      }

      if (method === "POST" && reqPath === "/v1/routines/health-probe/runs") {
        return send(202, {
          id: "run_01test00000000000000000001",
          object: "routine_run",
          status: "queued",
          created_at: new Date().toISOString(),
        });
      }

      return sendProblem(res, 404, "route_not_found", `Unhandled mock path ${method} ${reqPath}`);
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        url: `http://127.0.0.1:${port}`,
        state,
        close: () =>
          new Promise<void>((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

describe("b3-incident-warroom integration & unit tests", () => {
  let tmpDir: string;
  let dbPath: string;
  let mockB3iq: Awaited<ReturnType<typeof startMockB3iqServer>>;
  let store: WarRoomStore;
  let engine: WarRoomEngine;
  let httpServer: ReturnType<typeof serve>;
  let appUrl: string;
  let config: WarRoomConfig;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "b3-warroom-test-"));
    dbPath = path.join(tmpDir, "warroom.db");
    mockB3iq = await startMockB3iqServer();

    config = loadConfig({
      PORT: "0",
      DATA_DIR: tmpDir,
      B3IQ_MODEL: "b3os/default",
      DEMO_MODE: "0",
      SEED_DEFAULT_MONITORS: "0",
    });

    store = new WarRoomStore(dbPath, { seedDefaults: false });
    engine = new WarRoomEngine(store, new B3iqClient(config, onNode(mockB3iq.url)), config);
    const app = createApp(engine);

    await new Promise<void>((resolve) => {
      httpServer = serve(
        {
          fetch: app.fetch,
          hostname: "127.0.0.1",
          port: 0,
        },
        (info) => {
          appUrl = `http://127.0.0.1:${info.port}`;
          resolve();
        },
      );
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await engine.shutdown();
    await mockB3iq.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("serves /healthz and static assets with relative paths, zero CDNs, and private no-cache", async () => {
    const healthRes = await fetch(`${appUrl}/healthz`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get("cache-control"), "private, no-cache");
    const health = (await healthRes.json()) as Record<string, unknown>;
    assert.equal(health.ok, true);
    assert.equal(health.app, "b3-incident-warroom");
    assert.equal(health.db, "ok");

    const htmlRes = await fetch(`${appUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get("cache-control"), "private, no-cache");
    const html = await htmlRes.text();
    assert.match(html, /href="\.\/styles\.css"/);
    assert.match(html, /src="\.\/app\.js"/);
    assert.doesNotMatch(html, /https?:\/\/.*(?:cdn|googleapis|unpkg|jsdelivr)/i);

    assert.match(html, /href="\/b3iq-controls\.css"/);
    assert.match(html, /src="\/b3iq-controls\.js"[\s\S]*src="\/b3iq-activity\.js"[\s\S]*src="\.\/app\.js"/);
    for (const asset of ["/b3iq-controls.css", "/b3iq-controls.js"]) {
      const response = await fetch(`${appUrl}${asset}`);
      assert.equal(response.status, 200);
      assert.match(response.headers.get("content-type") ?? "", asset.endsWith(".js") ? /javascript/ : /text\/css/);
      await response.arrayBuffer();
    }

    const cssRes = await fetch(`${appUrl}/styles.css`);
    assert.equal(cssRes.status, 200);
    assert.equal(cssRes.headers.get("cache-control"), "private, no-cache");

    const kitRes = await fetch(`${appUrl}/b3iq-ui.css`);
    assert.equal(kitRes.status, 200);
    assert.match(kitRes.headers.get("content-type") || "", /text\/css/);

    const manropeRes = await fetch(`${appUrl}/manrope.woff2`);
    assert.equal(manropeRes.status, 200);
    assert.equal(manropeRes.headers.get("content-type"), "font/woff2");
    assert.ok((await manropeRes.arrayBuffer()).byteLength > 1000);

    const geistRes = await fetch(`${appUrl}/geist-mono.woff2`);
    assert.equal(geistRes.status, 200);
    assert.equal(geistRes.headers.get("content-type"), "font/woff2");
    assert.ok((await geistRes.arrayBuffer()).byteLength > 1000);

    const jsRes = await fetch(`${appUrl}/app.js`);
    assert.equal(jsRes.status, 200);
    assert.equal(jsRes.headers.get("cache-control"), "private, no-cache");
    const js = await jsRes.text();
    assert.match(js, /\.\/api\/overview/);
  });

  it("manages monitor CRUD, healthy/outage checks, incident deduplication, and routine dispatch", async () => {
    // Create monitor
    const createRes = await fetch(`${appUrl}/api/monitors`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Payments API",
        url: "https://payments.example.com/health",
        expected_status: 200,
        expected_text: "operational",
        sla_ms: 2000,
      }),
    });
    assert.equal(createRes.status, 201);
    const { monitor } = (await createRes.json()) as { monitor: { id: string; name: string } };
    assert.equal(monitor.name, "Payments API");

    // 1. Healthy check -> no incident
    mockB3iq.state.scrapeMode = "healthy";
    const okCheckRes = await fetch(`${appUrl}/api/monitors/${monitor.id}/check`, { method: "POST" });
    assert.equal(okCheckRes.status, 200);
    const okCheck = (await okCheckRes.json()) as {
      check: { status: string; http_status: number };
      incident: unknown;
    };
    assert.equal(okCheck.check.status, "healthy");
    assert.equal(okCheck.check.http_status, 200);
    assert.equal(okCheck.incident, null);

    // Inside the service the SDK sends no key: the service's grant decides what it may call.
    const scrapeCall = mockB3iq.state.calls.find((c) => c.path === "/v1/vision/scrape");
    assert.equal(scrapeCall?.auth, undefined);

    const favRes = await fetch(`${appUrl}/favicon.ico`);
    assert.equal(favRes.status, 204);

    // 2. Degrade to 502 -> opens SEV1 incident
    mockB3iq.state.scrapeMode = "outage_502";
    const downCheck1Res = await fetch(`${appUrl}/api/monitors/${monitor.id}/check`, { method: "POST" });
    assert.equal(downCheck1Res.status, 200);
    const downCheck1 = (await downCheck1Res.json()) as {
      check: { status: string };
      incident: { id: string; severity: string; occurrence_count: number };
      deduplicated: boolean;
    };
    assert.equal(downCheck1.check.status, "down");
    assert.equal(downCheck1.deduplicated, false);
    assert.equal(downCheck1.incident.severity, "SEV1");
    assert.equal(downCheck1.incident.occurrence_count, 1);

    // 3. Flapping check (still 502) -> deduplicates into SAME incident!
    const downCheck2Res = await fetch(`${appUrl}/api/monitors/${monitor.id}/check`, { method: "POST" });
    assert.equal(downCheck2Res.status, 200);
    const downCheck2 = (await downCheck2Res.json()) as {
      incident: { id: string; occurrence_count: number };
      deduplicated: boolean;
    };
    assert.equal(downCheck2.deduplicated, true);
    assert.equal(downCheck2.incident.id, downCheck1.incident.id);
    assert.equal(downCheck2.incident.occurrence_count, 2);

    // 4. Recovery signal appends event to active incident
    mockB3iq.state.scrapeMode = "healthy";
    const recoverRes = await fetch(`${appUrl}/api/monitors/${monitor.id}/check`, { method: "POST" });
    assert.equal(recoverRes.status, 200);
    const incAfterRecover = (await (
      await fetch(`${appUrl}/api/incidents/${downCheck1.incident.id}`)
    ).json()) as { incident: { events: Array<{ title: string }> } };
    assert.ok(
      incAfterRecover.incident.events.some((e) => e.title.includes("Recovery signal observed")),
      "expected recovery signal event on active incident",
    );

    // 5. Routine dispatch calls /v1/routines/health-probe/runs
    const routineRes = await fetch(`${appUrl}/api/monitors/${monitor.id}/routine`, { method: "POST" });
    assert.equal(routineRes.status, 202);
    const routineJson = (await routineRes.json()) as { run: { run_id: string; routine: string } };
    assert.equal(routineJson.run.routine, "health-probe");
    assert.equal(routineJson.run.run_id, "run_01test00000000000000000001");

    // 6. Delete monitor cleanly
    const delRes = await fetch(`${appUrl}/api/monitors/${monitor.id}`, { method: "DELETE" });
    assert.equal(delRes.status, 200);
  });

  it("sees an outage on an endpoint whose healthy page is still in the page cache", async () => {
    const url = "https://goes-down.example.com/health";
    const created = await fetch(`${appUrl}/api/monitors`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Goes down", url, sla_ms: 1500 }),
    });
    assert.equal(created.status, 201);
    const { monitor } = (await created.json()) as { monitor: { id: string } };
    const check = async () => {
      const res = await fetch(`${appUrl}/api/monitors/${monitor.id}/check`, { method: "POST" });
      return ((await res.json()) as { check: { status: string; http_status: number } }).check;
    };

    try {
      mockB3iq.state.scrapeMode = "healthy";
      assert.equal((await check()).http_status, 200);
      mockB3iq.state.scrapeMode = "outage_502";
      const down = await check();
      assert.equal(down.http_status, 502);
      assert.equal(down.status, "down");
    } finally {
      mockB3iq.state.scrapeMode = "healthy";
      await fetch(`${appUrl}/api/monitors/${monitor.id}`, { method: "DELETE" });
    }
  });

  it("runs full multi-primitive triage, streams live SSE events, cleans up sandbox, and exports postmortem", async () => {
    mockB3iq.state.scrapeMode = "outage_502";
    mockB3iq.state.failSandboxExec = false;

    const triageRes = await fetch(`${appUrl}/api/incidents/triage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://payments.example.com/health",
        title: "Payments 502 Outage",
        symptom: "Elevated 502 responses behind edge",
        force_new: true,
      }),
    });
    assert.equal(triageRes.status, 202);
    const started = (await triageRes.json()) as {
      incident: { id: string };
      stream_url: string;
    };
    assert.match(started.stream_url, /^\.\/api\/incidents\/inc_/);

    // Consume live SSE stream until `done` event
    const sseRes = await fetch(`${appUrl}/api/incidents/${started.incident.id}/stream`);
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get("content-type") || "", /text\/event-stream/);
    const sseBody = await sseRes.text();
    assert.match(sseBody, /event: snapshot/);
    assert.match(sseBody, /event: done/);

    // Verify full persisted incident detail
    const detailRes = await fetch(`${appUrl}/api/incidents/${started.incident.id}`);
    assert.equal(detailRes.status, 200);
    const { incident } = (await detailRes.json()) as {
      incident: {
        id: string;
        severity: string;
        triage_state: string;
        vision: { status_code: number };
        screenshot: { artifact_url: string };
        sandbox: { sandbox_id: string; cleaned_up: boolean; fingerprint: string; trace_ids: string[] };
        hn: { level: string; matched_count: number };
        rca: { severity: string; remediation_steps: unknown[] };
        events: unknown[];
      };
    };

    assert.equal(incident.triage_state, "completed");
    assert.equal(incident.severity, "SEV1");
    assert.equal(incident.vision.status_code, 502);
    assert.match(incident.screenshot.artifact_url, /usercontent\.b3os\.org/);
    assert.equal(incident.sandbox.cleaned_up, true);
    assert.equal(incident.sandbox.fingerprint, "provider_edge");
    assert.ok(incident.sandbox.trace_ids.includes("cf-ray:9a8b7c6d5e4f3210-SJC"));
    assert.equal(incident.hn.level, "high");
    assert.equal(incident.hn.matched_count, 1);
    assert.ok(incident.rca.remediation_steps.length >= 2);
    assert.ok(mockB3iq.state.deletedSandboxes.includes(incident.sandbox.sandbox_id));

    // Verify sandbox creation tagged b3iq.item = "sandbox/probe", and that no call carries a key
    const createSbxCall = mockB3iq.state.calls.find((c) => c.method === "POST" && c.path === "/v1/sandboxes");
    const sbxMeta = (createSbxCall?.body as { metadata?: Record<string, string> })?.metadata;
    assert.equal(sbxMeta?.["b3iq.item"], "sandbox/probe");
    assert.equal(createSbxCall?.auth, undefined);
    const inferCall = mockB3iq.state.calls.find((c) => c.path === "/v1/infer/chat/completions");
    assert.equal(inferCall?.auth, undefined);

    // Lifecycle transitions + operator note
    const ackRes = await fetch(`${appUrl}/api/incidents/${incident.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "acknowledge", author: "sre-alice" }),
    });
    assert.equal(ackRes.status, 200);

    const noteRes = await fetch(`${appUrl}/api/incidents/${incident.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ note: "Switched DNS to backup edge PoP", author: "sre-alice" }),
    });
    assert.equal(noteRes.status, 200);

    const resolveRes = await fetch(`${appUrl}/api/incidents/${incident.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "resolve", author: "sre-alice" }),
    });
    assert.equal(resolveRes.status, 200);
    const resolvedJson = (await resolveRes.json()) as {
      incident: { status: string; resolved_at: string | null };
    };
    assert.equal(resolvedJson.incident.status, "resolved");
    assert.ok(resolvedJson.incident.resolved_at);

    // Postmortem Markdown export
    const mdRes = await fetch(`${appUrl}/api/incidents/${incident.id}/postmortem.md`);
    assert.equal(mdRes.status, 200);
    assert.match(mdRes.headers.get("content-type") || "", /text\/markdown/);
    assert.match(mdRes.headers.get("content-disposition") || "", /postmortem-inc_/);
    const md = await mdRes.text();
    assert.match(md, /# Incident Postmortem: Payments 502 Outage/);
    assert.match(md, /## Root Cause Analysis/);
    assert.match(md, /Switched DNS to backup edge PoP/);
    assert.match(md, /usercontent\.b3os\.org/);
    assert.match(md, /Cloudflare experiencing widespread 502 Bad Gateway outage/);
  });

  it("always deletes ephemeral probe sandbox even when sandbox exec fails", async () => {
    const beforeCreated = mockB3iq.state.createdSandboxes.length;
    const beforeDeleted = mockB3iq.state.deletedSandboxes.length;
    mockB3iq.state.failSandboxExec = true;

    const res = await fetch(`${appUrl}/api/incidents/triage?sync=1`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://exec-crash.example.com/",
        force_new: true,
      }),
    });
    assert.equal(res.status, 200);
    const payload = (await res.json()) as { incident: { sandbox: { error?: string } } };
    assert.match(payload.incident.sandbox.error || "", /^sandbox_unreachable \(HTTP 502\) on \/v1\/sandboxes\/sbx_\w+\/exec: /);
    assert.equal(mockB3iq.state.createdSandboxes.length, beforeCreated + 1);
    assert.equal(mockB3iq.state.deletedSandboxes.length, beforeDeleted + 1);
    mockB3iq.state.failSandboxExec = false;
  });

  it("persists monitors, incidents, and timeline events in SQLite across store restarts", () => {
    const reopen = new WarRoomStore(dbPath, { seedDefaults: false });
    try {
      const incidents = reopen.listIncidents();
      assert.ok(incidents.length >= 2, "expected persisted incidents after reopening SQLite");
      const detail = reopen.getIncidentDetail(incidents[0].id);
      assert.ok(detail);
      assert.ok(detail.events.length >= 2);
      const overview = reopen.getOverviewMetrics({
        mode: "live",
        model: "b3os/default",
        alertsConfigured: false,
      });
      assert.ok(overview.resolved_incidents >= 1);
      assert.notEqual(overview.mttr_seconds, null);
    } finally {
      reopen.close();
    }
  });

  it("returns honest upstream errors instead of faking data when B3IQ gateway is unreachable", async () => {
    const offlineDir = fs.mkdtempSync(path.join(os.tmpdir(), "b3-warroom-offline-"));
    const offlineCfg = loadConfig({
      DATA_DIR: offlineDir,
      DEMO_MODE: "0",
      PROBE_TIMEOUT_MS: "2000",
      SEED_DEFAULT_MONITORS: "0",
    });
    const offlineStore = new WarRoomStore(offlineCfg.dbPath, { seedDefaults: false });
    const offlineClient = new B3iqClient(offlineCfg, onNode("http://127.0.0.1:1", { maxRetries: 0 }));
    const offlineEngine = new WarRoomEngine(offlineStore, offlineClient, offlineCfg);
    const offlineApp = createApp(offlineEngine);

    try {
      const mon = offlineStore.createMonitor({ name: "Offline Check", url: "https://example.com/" });
      const checkRes = await offlineApp.request(`/api/monitors/${mon.id}/check`, { method: "POST" });
      assert.equal(checkRes.status, 502);
      const checkErr = (await checkRes.json()) as { error: { code: string; endpoint: string } };
      assert.equal(checkErr.error.code, "upstream_unreachable");
      assert.equal(checkErr.error.endpoint, "/v1/vision/scrape");

      const triageRes = await offlineApp.request("/api/incidents/triage?sync=1", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://example.com/down" }),
      });
      assert.equal(triageRes.status, 200);
      const triageData = (await triageRes.json()) as {
        incident: { triage_state: string; rca: unknown };
      };
      assert.equal(triageData.incident.triage_state, "failed");
      assert.equal(triageData.incident.rca, null);
    } finally {
      await offlineEngine.shutdown();
      fs.rmSync(offlineDir, { recursive: true, force: true });
    }
  });

  it("passes every eval case in evals/cases.jsonl against POST /api/eval", async () => {
    const casesPath = path.resolve(process.cwd(), "evals/cases.jsonl");
    const lines = fs
      .readFileSync(casesPath, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    assert.ok(lines.length >= 5, "expected at least 5 eval cases");

    for (const line of lines) {
      const testCase = JSON.parse(line) as {
        id: string;
        input: Record<string, unknown>;
        expected: { contains: string };
      };
      const res = await fetch(`${appUrl}/api/eval`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input: testCase.input }),
      });
      assert.equal(res.status, 200, `eval case ${testCase.id} failed HTTP status`);
      const body = (await res.json()) as { ok: boolean; summary: string };
      assert.equal(body.ok, true, `eval case ${testCase.id} returned ok=false`);
      assert.ok(
        body.summary.includes(testCase.expected.contains),
        `eval case ${testCase.id}: expected "${body.summary}" to contain "${testCase.expected.contains}"`,
      );
    }
  });

  it("executes the exact sandbox probe script cleanly inside Node with zero dependencies", () => {
    const script = buildSandboxProbeScript();
    const run = spawnSync(process.execPath, ["-e", script], {
      input: JSON.stringify({
        url: "https://api.example.com/v1/orders",
        status_code: 502,
        content_type: "text/html",
        latency_ms: 3100,
        sla_ms: 1000,
        body: "502 Bad Gateway Cloudflare Ray ID: aabbccddeeff1122-SJC",
        html: "<html><title>502 Bad Gateway</title><body>Cloudflare Ray ID: aabbccddeeff1122-SJC</body></html>",
      }),
      encoding: "utf8",
    });
    assert.equal(run.status, 0, `sandbox script failed: ${run.stderr}`);
    const parsed = JSON.parse(run.stdout) as {
      fingerprint: string;
      sla_breach_ratio: number;
      trace_ids: string[];
      reproduction_commands: string[];
    };
    assert.equal(parsed.fingerprint, "provider_edge");
    assert.equal(parsed.sla_breach_ratio, 3.1);
    assert.ok(parsed.trace_ids.includes("cf-ray:aabbccddeeff1122-SJC"));
    assert.ok(parsed.reproduction_commands.some((cmd) => cmd.startsWith("curl ")));
  });

  it("seeds B3IQ Docs by default and keeps monitor health coherent with active incidents", () => {
    const seedDir = fs.mkdtempSync(path.join(os.tmpdir(), "b3-warroom-seed-"));
    const seededStore = new WarRoomStore(path.join(seedDir, "warroom.db"), { seedDefaults: true });
    try {
      const monitors = seededStore.listMonitorsWithChecks(5);
      const urls = monitors.map((m) => m.url);
      assert.ok(urls.includes("https://www.cloudflarestatus.com/"));
      assert.ok(urls.includes("https://www.githubstatus.com/"));
      assert.ok(urls.includes("https://b3iq.org/"));
      assert.ok(urls.includes("https://docs.b3iq.org/"), "expected B3IQ Docs default monitor");

      // Record healthy probes on all 4 monitors
      for (const m of monitors) {
        seededStore.recordCheck({
          monitor_id: m.id,
          status: "healthy",
          http_status: 200,
          latency_ms: 120,
          final_url: m.url,
          title: m.name,
          error_summary: null,
          tier: "fetch",
          raw_excerpt: "ok",
        });
      }

      const healthyOverview = seededStore.getOverviewMetrics({
        mode: "live",
        model: "b3os/default",
        alertsConfigured: false,
      });
      assert.equal(healthyOverview.monitors_total, 4);
      assert.equal(healthyOverview.monitors_healthy, 4);
      assert.equal(healthyOverview.monitors_degraded, 0);

      // Opening an active SEV2 incident on docs.b3iq.org must mark B3IQ Docs degraded coherently
      const opened = seededStore.openOrDeduplicateIncident({
        url: "https://docs.b3iq.org/",
        title: "Elevated 503 latency spike on docs gateway",
        symptom: "Intermittent 503 errors",
        severity: "SEV2",
      });
      const monitorsDuringIncident = seededStore.listMonitorsWithChecks(5);
      const docsMon = monitorsDuringIncident.find((m) => m.url === "https://docs.b3iq.org/");
      assert.equal(docsMon?.last_status, "degraded");

      const degradedOverview = seededStore.getOverviewMetrics({
        mode: "live",
        model: "b3os/default",
        alertsConfigured: false,
      });
      assert.equal(degradedOverview.active_incidents, 1);
      assert.equal(degradedOverview.monitors_healthy, 3);
      assert.equal(degradedOverview.monitors_degraded, 1);

      // Resolving the incident returns B3IQ Docs cleanly to healthy
      seededStore.patchIncidentLifecycle(opened.incident.id, { action: "resolve", author: "on-call" });
      const recoveredOverview = seededStore.getOverviewMetrics({
        mode: "live",
        model: "b3os/default",
        alertsConfigured: false,
      });
      assert.equal(recoveredOverview.active_incidents, 0);
      assert.equal(recoveredOverview.monitors_healthy, 4);
      assert.equal(recoveredOverview.monitors_degraded, 0);
    } finally {
      seededStore.close();
      fs.rmSync(seedDir, { recursive: true, force: true });
    }
  });

  it("uses full round-trip latency when Vision returns a 1ms cache-hit timing", async () => {
    mockB3iq.state.scrapeMode = "cached_fast";
    try {
      const client = new B3iqClient(config, onNode(mockB3iq.url));
      const scrape = await client.visionScrape("https://b3iq.org/");
      assert.equal(scrape.status_code, 200);
      assert.equal(scrape.cache_state, "hit");
      assert.ok(
        scrape.latency_ms >= 20,
        `expected full round-trip latency >= 20ms instead of 1ms cache lookup, got ${scrape.latency_ms}ms`,
      );
    } finally {
      mockB3iq.state.scrapeMode = "healthy";
    }
  });

  it("retries a busy API, reports a 404 without a retry, and sets cleaned_up=false when sandbox creation fails", async () => {
    let visionAttempts = 0;
    let sandboxAttempts = 0;
    let notFoundAttempts = 0;
    const retryServer = http.createServer((req, res) => {
      res.setHeader("Connection", "close");
      if (req.url === "/v1/vision/scrape") {
        visionAttempts += 1;
        if (visionAttempts === 1) return sendProblem(res, 503, "node_unavailable", "warming");
        if (visionAttempts === 2) return sendProblem(res, 429, "concurrency_limited", "busy");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          object: "scrape",
          url: "https://example.com/",
          final_url: "https://example.com/",
          status_code: 200,
          tier: "fetch",
          cache: { state: "miss", age_s: 0 },
          warnings: [],
          timing: { total_ms: 42 },
        }));
        return;
      }
      if (req.url === "/v1/sandboxes") {
        sandboxAttempts += 1;
        return sendProblem(res, 429, "concurrency_limited", "max active sandboxes");
      }
      notFoundAttempts += 1;
      sendProblem(res, 404, "routine_not_found", "missing");
    });

    await new Promise<void>((resolve) => retryServer.listen(0, "127.0.0.1", () => resolve()));
    const addr = retryServer.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    const tmpRetryDir = fs.mkdtempSync(path.join(os.tmpdir(), "b3-warroom-retry-"));
    try {
      const retryCfg = loadConfig({
        DATA_DIR: tmpRetryDir,
        DEMO_MODE: "0",
        SEED_DEFAULT_MONITORS: "0",
      });
      const retryClient = new B3iqClient(retryCfg, onNode(`http://127.0.0.1:${port}`));

      const scrape = await retryClient.visionScrape("https://example.com/");
      assert.equal(scrape.status_code, 200);
      assert.equal(visionAttempts, 3);

      // A 404 is not retried, and reaches the app with the API's status, code and detail and the route called.
      await assert.rejects(
        () => retryClient.triggerHealthProbeRoutine("https://example.com/"),
        (err: unknown) =>
          err instanceof B3iqApiError &&
          err.status === 404 &&
          err.code === "routine_not_found" &&
          err.detail === "missing" &&
          err.endpoint === "/v1/routines/health-probe/runs",
      );
      assert.equal(notFoundAttempts, 1);

      // Sandbox creation failing with 429 reports cleaned_up=false (NOT true!) and clear concurrency_limited message
      const retryStore = new WarRoomStore(retryCfg.dbPath, { seedDefaults: false });
      const retryEngine = new WarRoomEngine(retryStore, retryClient, retryCfg);
      try {
        const started = retryEngine.startTriage({ url: "https://example.com/", forceNew: true });
        const detail = await started.done;
        assert.equal(detail.sandbox?.sandbox_id, null);
        assert.equal(detail.sandbox?.cleaned_up, false);
        assert.match(detail.sandbox?.error || "", /concurrency limit/i);
        assert.equal(sandboxAttempts, 4, "a busy sandbox create is sent again three times");

        // Verify boot does NOT fabricate fake 746ms/503 checks for incidents lacking real vision_json
        const mon = retryStore.createMonitor({ name: "No Fake Check", url: "https://nofake.example.com/" });
        retryStore.openOrDeduplicateIncident({ monitor_id: mon.id, url: mon.url, title: "Manual inc" });
        retryStore.close();
        const reopened = new WarRoomStore(retryCfg.dbPath, { seedDefaults: false });
        try {
          const loaded = reopened.listMonitorsWithChecks(5).find((m) => m.id === mon.id);
          assert.equal(loaded?.recent_checks.length, 0);
        } finally {
          reopened.close();
        }
      } finally {
        await retryEngine.shutdown();
      }
    } finally {
      await new Promise<void>((resolve) => retryServer.close(() => resolve()));
      fs.rmSync(tmpRetryDir, { recursive: true, force: true });
    }
  });
});

describe("per-service opt-in watches", () => {
  const token = "operator-test-key-for-local-fixture";
  const authorized = { Authorization: `Bearer ${token}` };
  const post = (body: object, headers = {}) => ({
    method: "POST", headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

  it("starts with no live schedules or sample cron, even when an interval alone is set", () => {
    assert.equal(loadConfig({}).seedDefaults, false);
    assert.equal(loadConfig({ AUTO_POLL_INTERVAL_S: "300" }).autoPollIntervalS, 0);
    assert.equal(loadConfig({ AUTO_POLL_INTERVAL_S: "59", MONITOR_TOKEN: token }).autoPollIntervalS, 0);
    assert.equal(loadConfig({ AUTO_POLL_INTERVAL_S: "300s", MONITOR_TOKEN: token }).autoPollIntervalS, 0);
    const probe = fs.readFileSync("routines/health-probe.yaml", "utf8");
    assert.doesNotMatch(probe, /cron:|cloudflarestatus/);
    assert.match(probe, /max_age_ms: 0/);
  });

  it("requires operator approval for live enrollment and deletion, coalesces checks and keeps failures visible", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "warroom-watch-"));
    const cfg = loadConfig({ DATA_DIR: dir, AUTO_POLL_INTERVAL_S: "900", MONITOR_TOKEN: token });
    const store = new WarRoomStore(cfg.dbPath, { seedDefaults: true });
    const client = new B3iqClient(cfg);
    const probes: string[] = [];
    client.visionScrape = async (url) => {
      probes.push(url);
      await Promise.resolve();
      throw new Error("do not expose private provider output");
    };
    const engine = new WarRoomEngine(store, client, cfg);
    const app = createApp(engine);
    try {
      const service = { name: "Billing", url: "https://billing.example/health" };
      const id = store.createMonitor(service).id;
      const path = `/api/monitors/${id}`;
      assert.equal((await app.request("/api/monitors", post({ ...service, watch: true }))).status, 403);
      assert.equal((await app.request(path + "/schedule", post({ enabled: true }, { Authorization: "Bearer bad" }))).status, 403);
      assert.equal((await app.request("/api/monitors", post({ ...service, url: "https://user:pass@billing.example" }))).status, 400);
      await engine.pollDue();
      assert.equal(probes.length, 0);
      assert.equal((await app.request(path + "/schedule", post({ enabled: true }, authorized))).status, 200);
      assert.deepEqual(probes, [service.url]);
      const duplicate = await app.request("/api/monitors", post({ ...service, watch: true }, authorized));
      assert.equal(duplicate.status, 409);
      const saved = store.getSchedule(id)!;
      assert.match(saved.last_error || "", /failed before a response/);
      const listing = await (await app.request("/api/monitors")).text();
      assert.ok(!listing.includes(token) && !listing.includes("private provider"));
      assert.equal(store.getMonitor(id)!.last_status, "unknown");
      assert.equal((await app.request(path, { method: "DELETE" })).status, 403);
      assert.equal((await app.request(path + "/schedule", post({ enabled: false }))).status, 403);
      await engine.watch(id);
      assert.equal(probes.length, 1);
      const due = new Date(saved.next_check_at);
      await Promise.allSettled([engine.pollDue(due), engine.pollDue(due), engine.checkMonitor(id)]);
      assert.equal(probes.length, 2);
      assert.equal((await app.request(path + "/schedule", post({ enabled: false }, authorized))).status, 200);
      assert.equal(store.getSchedule(id), null);
    } finally {
      await engine.shutdown();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("survives restart, skips missed slots, logs recovery once and stops without erasing history", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "warroom-watch-demo-"));
    const cfg = loadConfig({ DATA_DIR: dir, DEMO_MODE: "1", AUTO_POLL_INTERVAL_S: "30" });
    let engine = new WarRoomEngine(new WarRoomStore(cfg.dbPath), new B3iqClient(cfg), cfg);
    try {
      const app = createApp(engine);
      const res = await app.request("/api/monitors", post({ url: "https://recovery.example/health", watch: true }));
      assert.equal(res.status, 201);
      const { monitor } = await res.json() as { monitor: { id: string; last_http_status: number } };
      assert.equal(monitor.last_http_status, 502);
      const { id } = monitor;
      const first = engine.store.getSchedule(id)!;
      assert.equal(Date.parse(first.next_check_at) - Date.parse(first.last_attempt_at!), 30_000);
      await engine.shutdown();
      engine = new WarRoomEngine(new WarRoomStore(cfg.dbPath), new B3iqClient(cfg), cfg);
      const due = Date.parse(first.next_check_at);
      await engine.pollDue(new Date(due - 1));
      assert.equal(engine.listServices()[0].recent_checks.length, 1);
      await engine.pollDue(new Date(due + 120_000));
      assert.deepEqual(engine.listServices()[0].recent_checks.map(c => c.http_status), [502, 200]);
      await engine.pollDue(new Date(due + 150_000));
      const incident = engine.store.listIncidents()[0];
      assert.equal(incident.status, "open");
      const events = engine.store.getIncidentDetail(incident.id)!.events;
      assert.equal(events.filter(e => e.title.includes("Recovery signal observed")).length, 1);
      const probe = events.find(e => e.stage === "incident")?.data?.probe;
      assert.equal((probe as {http_status:number}).http_status,502);
      assert.ok(!JSON.stringify(probe).includes("raw_excerpt"));
      const recoveredApp = createApp(engine);
      const url = "/api/incidents/" + incident.id;
      const note = "Confirmed checkout after two healthy checks";
      assert.equal((await recoveredApp.request(url, {...post({action:"resolve",note}),method:"PATCH"})).status,200);
      const closed = engine.store.getIncidentDetail(incident.id)!;
      assert.equal(closed.status,"resolved");
      assert.equal(closed.events.at(-1)?.detail,note);
      assert.match(await (await recoveredApp.request(url+"/postmortem.md")).text(), /Confirmed checkout after two healthy checks/);
      engine.store.pause(id);
      await engine.pollDue(new Date(due + 240_000));
      assert.equal(engine.listServices()[0].recent_checks.length, 3);
    } finally {
      await engine.shutdown();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("the app reaches B3IQ only through @b3iq/sdk", () => {
  const src = new URL("../src/", import.meta.url);
  for (const file of fs.readdirSync(src)) {
    const code = fs.readFileSync(new URL(file, src), "utf8");
    assert.doesNotMatch(code, /\/v1\/[a-z]/, `${file} names an API path: call it through @b3iq/sdk`);
    // webhooks.ts posts alerts to the operator's own Slack and Discord webhook URLs, which are not B3IQ.
    if (file === "webhooks.ts") continue;
    assert.doesNotMatch(code, /\bfetch\(/, `${file} calls fetch: call B3IQ through @b3iq/sdk`);
  }
});
