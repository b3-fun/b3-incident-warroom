import { timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import {
  analyzeCapturedPayload,
  buildIncidentFingerprint,
  evaluateCheckHealth,
  renderPostmortemMarkdown,
  scoreHnOutageCorrelation,
  type RawHnStory,
} from "./analyzer.ts";
import { B3iqApiError } from "./b3iq.ts";
import { hasAlertsConfigured } from "./config.ts";
import type { IncidentRecord, IncidentSeverity } from "./types.ts";
import type { WarRoomEngine } from "./warroom.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function readStaticFile(filename: string): string {
  return fs.readFileSync(path.join(PUBLIC_DIR, filename), "utf8");
}

function readStaticBinary(filename: string): ArrayBuffer {
  const buf = fs.readFileSync(path.join(PUBLIC_DIR, filename));
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function isValidSeverity(val: unknown): val is IncidentSeverity {
  return val === "SEV1" || val === "SEV2" || val === "SEV3" || val === "SEV4";
}

export function createApp(engine: WarRoomEngine): Hono {
  const app = new Hono();

  app.use("*", async (c, next) => {
    await next();
    if (!c.res.headers.has("Cache-Control")) {
      c.header("Cache-Control", "private, no-cache");
    }
  });

  app.onError((err, c) => {
    if (err instanceof B3iqApiError) {
      const status = err.status >= 400 && err.status < 600 ? err.status : 502;
      return c.json(
        {
          error: {
            code: err.code,
            endpoint: err.endpoint,
            message: err.message,
            detail: err.detail,
          },
        },
        status as 400 | 401 | 403 | 404 | 422 | 429 | 500 | 502 | 503 | 504,
      );
    }
    const message = err instanceof Error ? err.message : "Internal server error";
    const isClientError =
      /invalid url|required|only http:\/\/ and https:\/\//i.test(message);
    return c.json(
      {
        error: {
          code: isClientError ? "invalid_request" : "internal_error",
          message,
        },
      },
      isClientError ? 400 : 500,
    );
  });

  // Health probe
  app.get("/healthz", (c) => {
    const dbOk = engine.store.ping();
    if (!dbOk) {
      return c.json({ ok: false, app: "b3-incident-warroom", db: "error" }, 503);
    }
    const overview = engine.store.getOverviewMetrics({
      mode: engine.config.demoMode ? "demo" : "live",
      model: engine.config.b3iqModel,
      alertsConfigured: hasAlertsConfigured(engine.config),
    });
    return c.json({
      ok: true,
      app: "b3-incident-warroom",
      db: "ok",
      mode: overview.mode,
      model: overview.model,
      monitors: overview.monitors_total,
      active_incidents: overview.active_incidents,
    });
  });

  // Dashboard overview KPIs
  app.get("/api/overview", (c) => {
    const overview = engine.store.getOverviewMetrics({
      mode: engine.config.demoMode ? "demo" : "live",
      model: engine.config.b3iqModel,
      alertsConfigured: hasAlertsConfigured(engine.config),
    });
    return c.json(overview);
  });

  function canSchedule(auth: string | undefined, mode = engine.mode): boolean {
    if (mode === "demo" && engine.mode === "demo") return true;
    const secret = engine.config.monitorToken;
    if (!secret || !auth?.startsWith("Bearer ")) return false;
    const supplied = Buffer.from(auth.slice(7));
    const expected = Buffer.from(secret);
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
  }

  const forbidden = { error: { code: "forbidden", message: "A valid operator token is required." } };
  const duplicate = { error: { code: "already_watching", message: "This URL is already on a schedule." } };
  const disabled = { error: { code: "disabled", message: "Scheduled checks are disabled on this deployment." } };

  // Monitors CRUD + Check + Routine trigger
  app.get("/api/monitors", (c) => {
    return c.json({
      monitors: engine.listServices(),
      interval_seconds: engine.intervalSeconds,
      mode: engine.mode,
    });
  });

  app.post("/api/monitors", async (c) => {
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body.url !== "string" || !body.url.trim()) {
      return c.json(
        { error: { code: "invalid_request", message: "Field `url` is required." } },
        400,
      );
    }
    if (body.watch === true) {
      if (!engine.intervalSeconds) return c.json(disabled, 403);
      if (!canSchedule(c.req.header("Authorization"))) return c.json(forbidden, 403);
    }
    let target;
    try {
      target = new URL(body.url);
    } catch {
      return c.json({ error: { code: "invalid_request", message: "Enter a valid HTTP or HTTPS URL." } }, 400);
    }
    if (target.username || target.password) {
      return c.json({ error: { code: "invalid_request", message: "Remove credentials from the URL." } }, 400);
    }
    if (body.watch === true && engine.store.watchingUrl(target.href, engine.mode)) {
      return c.json(duplicate, 409);
    }
    const monitor = engine.store.createMonitor({
      name: typeof body.name === "string" ? body.name : "",
      url: body.url,
      expected_status:
        typeof body.expected_status === "number" ? body.expected_status : undefined,
      expected_text:
        typeof body.expected_text === "string" ? body.expected_text : undefined,
      sla_ms: typeof body.sla_ms === "number" ? body.sla_ms : undefined,
    });
    if (body.watch === true) {
      await engine.watch(monitor.id);
      return c.json({ monitor: engine.store.getMonitor(monitor.id) }, 201);
    }
    return c.json({ monitor }, 201);
  });

  app.post("/api/monitors/:id/schedule", async (c) => {
    const id = c.req.param("id");
    const body = await c.req.json().catch(() => null);
    if (typeof body?.enabled !== "boolean") {
      return c.json({ error: { code: "invalid_request", message: "Supply enabled as true or false." } }, 400);
    }
    const saved = engine.store.getSchedule(id);
    if (!canSchedule(c.req.header("Authorization"), saved?.mode)) return c.json(forbidden, 403);
    const monitor = engine.store.getMonitor(id);
    if (!monitor) {
      return c.json({ error: { code: "not_found", message: "Service not found." } }, 404);
    }
    if (body.enabled) {
      if (!engine.intervalSeconds) return c.json(disabled, 403);
      if (engine.store.watchingUrl(monitor.url, engine.mode, id)) return c.json(duplicate, 409);
      if (saved && saved.mode !== engine.mode) {
        return c.json({ error: { code: "mode_changed", message: "Remove the previous schedule first." } }, 409);
      }
      await engine.watch(id);
    } else {
      engine.store.pause(id);
    }
    return c.json({ monitor: engine.store.getMonitor(id), enabled: body.enabled });
  });

  app.delete("/api/monitors/:id", (c) => {
    const id = c.req.param("id");
    const saved = engine.store.getSchedule(id);
    if (saved && !canSchedule(c.req.header("Authorization"), saved.mode)) return c.json(forbidden, 403);
    const deleted = engine.store.deleteMonitor(id);
    if (!deleted) {
      return c.json(
        { error: { code: "not_found", message: `Monitor ${id} not found.` } },
        404,
      );
    }
    return c.json({ ok: true, id });
  });

  app.post("/api/monitors/:id/check", async (c) => {
    const id = c.req.param("id");
    const exists = engine.store.getMonitor(id);
    if (!exists) {
      return c.json(
        { error: { code: "not_found", message: `Monitor ${id} not found.` } },
        404,
      );
    }
    const outcome = await engine.checkMonitor(id);
    return c.json(outcome);
  });

  app.post("/api/monitors/:id/routine", async (c) => {
    const id = c.req.param("id");
    const exists = engine.store.getMonitor(id);
    if (!exists) {
      return c.json(
        { error: { code: "not_found", message: `Monitor ${id} not found.` } },
        404,
      );
    }
    const run = await engine.triggerRoutine(id);
    return c.json({ run }, 202);
  });

  // Incident Triage + Lifecycle + SSE + Postmortem Export
  app.post("/api/incidents/triage", async (c) => {
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body.url !== "string" || !body.url.trim()) {
      return c.json(
        { error: { code: "invalid_request", message: "Field `url` is required." } },
        400,
      );
    }

    const syncQuery = c.req.query("sync") === "1" || c.req.query("sync") === "true";
    const syncBody = body.sync === true;

    const started = engine.startTriage({
      url: body.url,
      title: typeof body.title === "string" ? body.title : undefined,
      symptom: typeof body.symptom === "string" ? body.symptom : undefined,
      monitor_id: typeof body.monitor_id === "string" ? body.monitor_id : null,
      incident_id: typeof body.incident_id === "string" ? body.incident_id : null,
      forceNew: body.force_new === true,
    });

    if (syncQuery || syncBody) {
      const detail = await started.done;
      return c.json(
        {
          incident: detail,
          deduplicated: started.deduplicated,
          stream_url: `./api/incidents/${detail.id}/stream`,
        },
        200,
      );
    }

    return c.json(
      {
        incident: started.incident,
        deduplicated: started.deduplicated,
        stream_url: `./api/incidents/${started.incident.id}/stream`,
      },
      202,
    );
  });

  app.get("/api/incidents", (c) => {
    const status = c.req.query("status") || undefined;
    const incidents = engine.store.listIncidents(status, 100);
    return c.json({ incidents });
  });

  app.get("/api/incidents/:id", (c) => {
    const id = c.req.param("id");
    const incident = engine.store.getIncidentDetail(id);
    if (!incident) {
      return c.json(
        { error: { code: "not_found", message: `Incident ${id} not found.` } },
        404,
      );
    }
    return c.json({ incident });
  });

  app.patch("/api/incidents/:id", async (c) => {
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body) {
      return c.json(
        { error: { code: "invalid_request", message: "JSON body is required." } },
        400,
      );
    }

    let action: "acknowledge" | "resolve" | "reopen" | undefined;
    if (body.action !== undefined) {
      if (body.action === "acknowledge" || body.action === "resolve" || body.action === "reopen") {
        action = body.action;
      } else {
        return c.json(
          {
            error: {
              code: "invalid_request",
              message: "Field `action` must be one of: acknowledge, resolve, reopen.",
            },
          },
          400,
        );
      }
    }

    let severity: IncidentSeverity | undefined;
    if (body.severity !== undefined) {
      if (isValidSeverity(body.severity)) {
        severity = body.severity;
      } else {
        return c.json(
          {
            error: {
              code: "invalid_request",
              message: "Field `severity` must be one of: SEV1, SEV2, SEV3, SEV4.",
            },
          },
          400,
        );
      }
    }

    const note = typeof body.note === "string" ? body.note.trim() : undefined;
    const author = typeof body.author === "string" ? body.author.trim() : undefined;

    if (!action && !severity && !note) {
      return c.json(
        {
          error: {
            code: "invalid_request",
            message: "Provide at least one of: action, severity, or note.",
          },
        },
        400,
      );
    }

    const updated = engine.store.patchIncidentLifecycle(id, {
      action,
      severity,
      note,
      author,
    });
    if (!updated) {
      return c.json(
        { error: { code: "not_found", message: `Incident ${id} not found.` } },
        404,
      );
    }
    return c.json({ incident: updated });
  });

  app.get("/api/incidents/:id/postmortem.md", (c) => {
    const id = c.req.param("id");
    const detail = engine.store.getIncidentDetail(id);
    if (!detail) {
      return c.json(
        { error: { code: "not_found", message: `Incident ${id} not found.` } },
        404,
      );
    }
    const markdown = renderPostmortemMarkdown(detail, detail.events);
    c.header("Content-Type", "text/markdown; charset=utf-8");
    c.header("Content-Disposition", `attachment; filename="postmortem-${detail.id}.md"`);
    c.header("Cache-Control", "private, no-cache");
    return c.body(markdown);
  });

  app.get("/api/incidents/:id/stream", (c) => {
    const id = c.req.param("id");
    const detail = engine.store.getIncidentDetail(id);
    if (!detail) {
      return c.json(
        { error: { code: "not_found", message: `Incident ${id} not found.` } },
        404,
      );
    }

    c.header("Cache-Control", "private, no-cache, no-transform");
    c.header("X-Accel-Buffering", "no");

    return streamSSE(c, async (stream) => {
      // Replay current snapshot and persisted timeline first so late joiners never miss events
      await stream.writeSSE({
        event: "snapshot",
        data: JSON.stringify(detail),
      });

      if (!engine.isTriageRunning(id) && detail.triage_state !== "running") {
        await stream.writeSSE({
          event: "done",
          data: JSON.stringify({
            incident_id: id,
            triage_state: detail.triage_state,
            severity: detail.severity,
          }),
        });
        return;
      }

      await new Promise<void>((resolve) => {
        let finished = false;
        const finish = () => {
          if (finished) return;
          finished = true;
          clearInterval(heartbeat);
          unsubscribe();
          resolve();
        };

        const unsubscribe = engine.subscribe(id, (msg) => {
          void stream
            .writeSSE({
              event: msg.event,
              data: JSON.stringify(msg.data),
            })
            .then(() => {
              if (msg.event === "done") {
                finish();
              }
            })
            .catch(() => {
              finish();
            });
        });

        const heartbeat = setInterval(() => {
          void stream.writeSSE({ event: "ping", data: "{}" }).catch(() => finish());
        }, 15000);

        stream.onAbort(() => {
          finish();
        });

        // Re-check race: if triage finished right before subscribing
        const current = engine.store.getIncidentDetail(id);
        if (current && !engine.isTriageRunning(id) && current.triage_state !== "running") {
          void stream
            .writeSSE({ event: "snapshot", data: JSON.stringify(current) })
            .then(() =>
              stream.writeSSE({
                event: "done",
                data: JSON.stringify({
                  incident_id: id,
                  triage_state: current.triage_state,
                  severity: current.severity,
                }),
              }),
            )
            .finally(() => finish());
        }
      });
    });
  });

  // Deterministic evaluation suite endpoint for b3iq.yaml `evals`
  app.post("/api/eval", async (c) => {
    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const payload =
      raw && typeof raw.input === "object" && raw.input !== null
        ? (raw.input as Record<string, unknown>)
        : raw;

    const action = typeof payload.action === "string" ? payload.action : "";

    if (action === "classify_health") {
      const result = evaluateCheckHealth({
        status_code: Number(payload.status_code ?? 0),
        expected_status: Number(payload.expected_status ?? 200),
        expected_text:
          typeof payload.expected_text === "string" ? payload.expected_text : null,
        latency_ms: Number(payload.latency_ms ?? 0),
        sla_ms: Number(payload.sla_ms ?? 2000),
        body: typeof payload.body === "string" ? payload.body : "",
      });
      return c.json({
        ok: true,
        summary: `status=${result.status} severity=${result.severityHint} reasons=${result.reasons.length}`,
        result,
      });
    }

    if (action === "fingerprint") {
      const fp = buildIncidentFingerprint(String(payload.url ?? ""));
      return c.json({
        ok: true,
        summary: `fingerprint=${fp}`,
        fingerprint: fp,
      });
    }

    if (action === "score_hn") {
      const stories = Array.isArray(payload.stories)
        ? (payload.stories as RawHnStory[])
        : [];
      const scored = scoreHnOutageCorrelation("eval query", stories, Date.now(), 0);
      return c.json({
        ok: true,
        summary: `level=${scored.level} matched=${scored.matched_count} scanned=${scored.total_scanned}`,
        result: scored,
      });
    }

    if (action === "analyze_payload") {
      const analyzed = analyzeCapturedPayload({
        url: String(payload.url ?? "https://example.com/"),
        status_code: typeof payload.status_code === "number" ? payload.status_code : null,
        content_type: typeof payload.content_type === "string" ? payload.content_type : null,
        latency_ms: typeof payload.latency_ms === "number" ? payload.latency_ms : null,
        sla_ms: typeof payload.sla_ms === "number" ? payload.sla_ms : null,
        body: typeof payload.body === "string" ? payload.body : "",
        html: typeof payload.body === "string" ? payload.body : "",
      });
      return c.json({
        ok: true,
        summary: `fingerprint=${analyzed.fingerprint} traces=${analyzed.trace_ids.length}`,
        result: analyzed,
      });
    }

    if (action === "render_postmortem") {
      const now = new Date().toISOString();
      const syntheticIncident: IncidentRecord = {
        id: "inc_eval_001",
        monitor_id: null,
        fingerprint: buildIncidentFingerprint(String(payload.url ?? "https://example.com/")),
        url: String(payload.url ?? "https://example.com/"),
        title: String(payload.title ?? "Eval Incident"),
        symptom: "Eval synthetic trigger",
        severity: isValidSeverity(payload.severity) ? payload.severity : "SEV2",
        status: "open",
        triage_state: "completed",
        occurrence_count: 1,
        first_seen_at: now,
        last_seen_at: now,
        acknowledged_at: null,
        resolved_at: null,
        vision: null,
        screenshot: null,
        sandbox: null,
        hn: null,
        rca: {
          severity: isValidSeverity(payload.severity) ? payload.severity : "SEV2",
          summary: "Eval summary",
          probable_root_cause: String(payload.probable_root_cause ?? "Upstream error"),
          impact: "API calls failing",
          timeline: ["Detected"],
          remediation_steps: [{ title: "Verify origin", detail: "Check origin health" }],
          reproduction_commands: ["curl -i https://example.com/"],
          prevention_actions: ["Add synthetic probe"],
          model: "b3os/default",
          generated_at: now,
        },
        alert: null,
        created_at: now,
        updated_at: now,
      };
      const md = renderPostmortemMarkdown(syntheticIncident, []);
      return c.json({
        ok: true,
        summary: md,
      });
    }

    return c.json(
      {
        ok: false,
        summary: `unknown eval action: ${action}`,
      },
      400,
    );
  });

  app.get("/favicon.ico", (c) => c.body(null, 204));

  // Static UI routes with relative paths & strict Cache-Control: private, no-cache
  app.get("/", (c) => {
    c.header("Content-Type", "text/html; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("index.html"));
  });

  app.get("/b3iq-ui.css", (c) => {
    c.header("Content-Type", "text/css; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("b3iq-ui.css"));
  });

  app.get("/b3iq-controls.css", (c) => {
    c.header("Content-Type", "text/css; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("b3iq-controls.css"));
  });

  app.get("/manrope.woff2", (c) => {
    c.header("Content-Type", "font/woff2");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticBinary("manrope.woff2"));
  });

  app.get("/geist-mono.woff2", (c) => {
    c.header("Content-Type", "font/woff2");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticBinary("geist-mono.woff2"));
  });

  app.get("/styles.css", (c) => {
    c.header("Content-Type", "text/css; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("styles.css"));
  });

  app.get("/b3iq-activity.js", (c) => {
    c.header("Content-Type", "application/javascript; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("b3iq-activity.js"));
  });

  app.get("/b3iq-controls.js", (c) => {
    c.header("Content-Type", "application/javascript; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("b3iq-controls.js"));
  });

  app.get("/app.js", (c) => {
    c.header("Content-Type", "application/javascript; charset=utf-8");
    c.header("Cache-Control", "private, no-cache");
    return c.body(readStaticFile("app.js"));
  });

  return app;
}
