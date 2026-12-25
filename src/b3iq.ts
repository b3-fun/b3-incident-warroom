import {
  actionsOps,
  B3IQ,
  B3IQError,
  type ClientOptions,
  inferOps,
  renderOps,
  routinesOps,
  sandboxesOps,
  visionOps,
} from "@b3iq/sdk";
import {
  analyzeCapturedPayload,
  buildSandboxProbeScript,
  parseRcaResponse,
  scoreHnOutageCorrelation,
  type RawHnStory,
} from "./analyzer.ts";
import type { WarRoomConfig } from "./config.ts";
import type {
  AlertDispatchResult,
  HnCorrelationEvidence,
  IncidentRecord,
  IncidentSeverity,
  RcaSynthesis,
  RenderScreenshotEvidence,
  RoutineRunResult,
  SandboxDiagnosticEvidence,
  VisionScrapeEvidence,
} from "./types.ts";
import { postWebhook } from "./webhooks.ts";

/** How often the SDK sends a call again when B3IQ is busy (429 or 503), after the wait the API asks for. */
const MAX_RETRIES = 3;

function formatErrorMessage(status: number, code: string, message: string): string {
  const lowCode = code.toLowerCase();
  const lowMsg = message.toLowerCase();
  if (status === 429 && (lowCode.includes("concurrency") || lowMsg.includes("concurrency"))) {
    return `Sandbox concurrency limit reached (${message}). Wait for an active run to finish and retry.`;
  }
  if (status === 429 && (lowCode.includes("rate") || lowMsg.includes("rate"))) {
    return `B3IQ rate limit reached (${message}). Retry in a few seconds.`;
  }
  if (status === 503 && (lowCode.includes("node_unavailable") || lowCode.includes("unavailable"))) {
    return `B3IQ compute node temporarily unavailable (${message}). Please retry shortly.`;
  }
  return message;
}

export class B3iqApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly endpoint: string;
  readonly detail: string;
  sandboxId?: string | null;
  cleanedUp?: boolean;

  constructor(options: {
    status: number;
    code: string;
    endpoint: string;
    message: string;
    detail?: string;
    sandboxId?: string | null;
    cleanedUp?: boolean;
  }) {
    super(options.message);
    this.name = "B3iqApiError";
    this.status = options.status;
    this.code = options.code;
    this.endpoint = options.endpoint;
    this.detail = options.detail ?? options.message;
    this.sandboxId = options.sandboxId;
    this.cleanedUp = options.cleanedUp;
  }
}

/** A failed SDK call as the app reports it: the route, the API's status and code, and a message for the operator. */
function toApiError(err: B3IQError, endpoint: string): B3iqApiError {
  const [status, code] =
    err.code === "timeout"
      ? [504, "upstream_timeout"]
      : err.code === "connection_error"
        ? [502, "upstream_unreachable"]
        : [err.status ?? 502, err.code];
  return new B3iqApiError({
    status,
    code,
    endpoint,
    message: formatErrorMessage(status, code, err.detail),
    detail: err.detail,
  });
}

/** What the war room needs from B3IQ, called through `@b3iq/sdk`. */
export class B3iqClient {
  private readonly config: WarRoomConfig;
  private readonly sdk: B3IQ;

  /**
   * With no options the SDK finds its own way: the node's in-sandbox API when this runs as a deployed service
   * (no key; the service's `uses:` grant in b3iq.yaml decides what it may call), else https://api.b3iq.org with
   * `B3IQ_API_KEY`.
   */
  constructor(config: WarRoomConfig, options: ClientOptions = {}) {
    this.config = config;
    this.sdk = new B3IQ({ maxRetries: MAX_RETRIES, ...options });
  }

  /** Awaits one SDK call and reports a failure as the app's own `B3iqApiError`, naming the route it called. */
  private async call<T>(endpoint: string, request: PromiseLike<T>): Promise<T> {
    try {
      return await request;
    } catch (err) {
      throw err instanceof B3IQError ? toApiError(err, endpoint) : err;
    }
  }

  async visionScrape(url: string): Promise<VisionScrapeEvidence> {
    const { data: page, response } = await this.call(
      visionOps.scrape.path,
      this.sdk.vision
        .scrape(
          {
            url,
            formats: ["markdown", "text", "html"],
            only_main_content: false,
            // A health check must read the endpoint itself. Vision otherwise answers from a copy up to two days old,
            // so a page that was up at the first check would look up after it went down.
            max_age_ms: 0,
            timeout_ms: Math.min(this.config.probeTimeoutMs, 25000),
          },
          { timeoutMs: this.config.probeTimeoutMs + 5000 },
        )
        .withResponse(),
    );

    const isCacheHit = page.cache.state === "hit";
    const serverTimingMs = page.timing.total_ms > 0 ? Math.round(page.timing.total_ms) : 0;
    // Vision cache hits often report 1-2ms server lookup time; prefer the full HTTP round-trip
    // latency whenever Vision served a cache hit or reported implausibly tiny sub-10ms timing.
    const latencyMs =
      isCacheHit || serverTimingMs < 10
        ? Math.max(serverTimingMs, Math.round(response.elapsedMs))
        : serverTimingMs;

    return {
      url: page.url,
      final_url: page.final_url,
      status_code: page.status_code,
      content_type: page.content_type ?? null,
      tier: page.tier,
      cache_state: page.cache.state,
      title: page.metadata?.title ?? null,
      latency_ms: latencyMs,
      markdown_excerpt: (page.markdown ?? "").slice(0, 4000),
      text_excerpt: (page.text ?? "").slice(0, 4000),
      html_excerpt: (page.html ?? "").slice(0, 6000),
      warnings: page.warnings.slice(0, 8),
    };
  }

  async renderScreenshot(url: string): Promise<RenderScreenshotEvidence> {
    const { data: shot, response } = await this.call(
      renderOps.createScreenshot.path,
      this.sdk.render
        .createScreenshot(
          {
            url,
            viewport: { width: 1280, height: 800 },
            dpr: 1,
            format: "png",
            timeout_ms: Math.min(this.config.probeTimeoutMs, 25000),
          },
          { timeoutMs: this.config.probeTimeoutMs + 5000 },
        )
        .withResponse(),
    );

    const primary = shot.artifacts[0];
    return {
      screenshot_id: shot.id,
      url,
      final_url: shot.final_url ?? url,
      status_code: shot.status_code ?? null,
      width: shot.width,
      height: shot.height,
      format: shot.format,
      artifact_id: primary?.id ?? null,
      artifact_url: primary?.url ?? null,
      expires_at: shot.expires_at,
      timing_ms:
        shot.timing && shot.timing.total_ms > 0 ? Math.round(shot.timing.total_ms) : Math.round(response.elapsedMs),
    };
  }

  async runSandboxProbe(payload: {
    url: string;
    status_code: number | null;
    content_type: string | null;
    latency_ms: number | null;
    sla_ms: number | null;
    body: string;
    html: string;
  }): Promise<SandboxDiagnosticEvidence> {
    let sandboxId: string | null = null;
    let cleanedUp = false;
    const started = performance.now();
    let result: SandboxDiagnosticEvidence | null = null;
    let thrown: unknown = null;

    try {
      const created = await this.call(
        sandboxesOps.createSandbox.path,
        this.sdk.sandboxes.createSandbox(
          {
            template: "base",
            vcpu: 1,
            memory_mib: 512,
            timeout_s: 120,
            egress: { mode: "deny" },
            metadata: {
              "b3iq.item": "sandbox/probe",
              "b3iq.app": "b3-incident-warroom",
              app: "incident-warroom",
              role: "probe",
            },
          },
          { timeoutMs: 20000 },
        ),
      );
      sandboxId = created.id;

      const exec = await this.call(
        sandboxesOps.exec.path.replace("{sandbox_id}", sandboxId),
        this.sdk.sandboxes.exec(
          sandboxId,
          {
            cmd: ["node", "-e", buildSandboxProbeScript()],
            stdin: JSON.stringify(payload),
            timeout_ms: 20000,
          },
          { timeoutMs: 25000 },
        ),
      );
      const { stdout, stderr } = exec;

      let parsed: ReturnType<typeof analyzeCapturedPayload>;
      try {
        parsed = JSON.parse(stdout) as ReturnType<typeof analyzeCapturedPayload>;
      } catch {
        parsed = analyzeCapturedPayload(payload);
      }

      result = {
        sandbox_id: sandboxId,
        template: "base",
        exit_code: exec.exit_code,
        duration_ms: Math.round(exec.duration_ms || performance.now() - started),
        cleaned_up: false,
        fingerprint: parsed.fingerprint,
        classification: parsed.classification,
        http_status: parsed.http_status,
        sla_breach_ratio: parsed.sla_breach_ratio,
        json_valid: parsed.json_valid,
        json_error_keys: parsed.json_error_keys,
        trace_ids: parsed.trace_ids,
        detected_clues: parsed.detected_clues,
        reproduction_commands: parsed.reproduction_commands,
        stdout_excerpt: stdout.slice(0, 2000),
        stderr_excerpt: stderr.slice(0, 1000),
      };
    } catch (err) {
      thrown = err;
    } finally {
      if (sandboxId) {
        try {
          await this.sdk.sandboxes.deleteSandbox(sandboxId, { timeoutMs: 10000 });
          cleanedUp = true;
          if (result) result.cleaned_up = true;
        } catch {
          cleanedUp = false;
          if (result) result.cleaned_up = false;
        }
      }
    }

    if (thrown) {
      if (thrown instanceof B3iqApiError) {
        thrown.sandboxId = sandboxId;
        thrown.cleanedUp = cleanedUp;
      }
      throw thrown;
    }
    return result!;
  }

  async searchHackerNewsOutage(query: string): Promise<HnCorrelationEvidence> {
    const { data, response } = await this.call(
      actionsOps.call.path,
      this.sdk.actions
        .call(
          {
            ref: "io.b3os/hacker-news/search-recent@1",
            input: {
              query,
              type: "story",
              hits_per_page: 8,
            },
          },
          { timeoutMs: 15000 },
        )
        .withResponse(),
    );

    const output = data.output as { stories?: RawHnStory[] } | null;
    const stories = Array.isArray(output?.stories) ? output.stories : [];
    const timingMs = data.timing.total_ms > 0 ? Math.round(data.timing.total_ms) : Math.round(response.elapsedMs);

    return scoreHnOutageCorrelation(query, stories, Date.now(), timingMs);
  }

  async synthesizeRca(context: {
    url: string;
    title: string;
    symptom: string;
    severityHint: IncidentSeverity;
    vision: VisionScrapeEvidence | null;
    screenshot: RenderScreenshotEvidence | null;
    sandbox: SandboxDiagnosticEvidence | null;
    hn: HnCorrelationEvidence | null;
  }): Promise<RcaSynthesis> {
    const systemPrompt = [
      "You are a principal SRE incident commander synthesizing forensic telemetry collected by B3IQ primitives.",
      "Respond with strict JSON only (no markdown wrapper) matching this schema:",
      "{",
      '  "severity": "SEV1" | "SEV2" | "SEV3" | "SEV4",',
      '  "summary": "2 concise sentences summarizing status, cause, and blast radius",',
      '  "probable_root_cause": "direct technical hypothesis grounded in the evidence",',
      '  "impact": "concrete user/API impact",',
      '  "timeline": ["chronological bullet 1", "bullet 2"],',
      '  "remediation_steps": [{"title": "action", "detail": "why and what to verify", "command": "optional exact CLI command"}],',
      '  "reproduction_commands": ["curl ..."],',
      '  "prevention_actions": ["concrete reliability follow-up"]',
      "}",
      "Ground every claim strictly in the provided telemetry. Never invent metrics, trace IDs, or outages that are not present.",
    ].join("\n");

    const evidencePacket = {
      target_url: context.url,
      incident_title: context.title,
      reported_symptom: context.symptom,
      severity_hint: context.severityHint,
      vision_scrape: context.vision
        ? {
            status_code: context.vision.status_code,
            final_url: context.vision.final_url,
            content_type: context.vision.content_type,
            tier: context.vision.tier,
            latency_ms: context.vision.latency_ms,
            title: context.vision.title,
            text_excerpt: context.vision.text_excerpt.slice(0, 1500),
            warnings: context.vision.warnings,
            error: context.vision.error,
          }
        : null,
      render_screenshot: context.screenshot
        ? {
            screenshot_id: context.screenshot.screenshot_id,
            status_code: context.screenshot.status_code,
            artifact_url: context.screenshot.artifact_url,
            error: context.screenshot.error,
          }
        : null,
      sandbox_probe: context.sandbox
        ? {
            sandbox_id: context.sandbox.sandbox_id,
            fingerprint: context.sandbox.fingerprint,
            classification: context.sandbox.classification,
            sla_breach_ratio: context.sandbox.sla_breach_ratio,
            json_valid: context.sandbox.json_valid,
            json_error_keys: context.sandbox.json_error_keys,
            trace_ids: context.sandbox.trace_ids,
            detected_clues: context.sandbox.detected_clues,
            reproduction_commands: context.sandbox.reproduction_commands,
            error: context.sandbox.error,
          }
        : null,
      hacker_news_correlation: context.hn
        ? {
            query: context.hn.query,
            level: context.hn.level,
            matched_count: context.hn.matched_count,
            summary: context.hn.summary,
            stories: context.hn.stories.slice(0, 4).map((s) => ({
              title: s.title,
              points: s.points,
              comments: s.comments,
              age_minutes: s.age_minutes,
            })),
            error: context.hn.error,
          }
        : null,
    };

    const completion = await this.call(
      inferOps.createChatCompletion.path,
      this.sdk.infer.createChatCompletion(
        {
          model: this.config.b3iqModel,
          temperature: 0.2,
          max_tokens: 1400,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: JSON.stringify(evidencePacket, null, 2) },
          ],
        },
        { timeoutMs: 45000 },
      ),
    );

    return parseRcaResponse(completion.choices[0]?.message.content ?? "", {
      url: context.url,
      title: context.title,
      symptom: context.symptom,
      severityHint: context.severityHint,
      model: completion.model || this.config.b3iqModel,
      vision: context.vision,
      sandbox: context.sandbox,
      hn: context.hn,
    });
  }

  async triggerHealthProbeRoutine(url: string): Promise<RoutineRunResult> {
    const run = await this.call(
      routinesOps.createRun.path.replace("{routine}", "health-probe"),
      this.sdk.routines.createRun("health-probe", { input: { url } }, { timeoutMs: 15000 }),
    );

    return {
      run_id: run.id,
      routine: "health-probe",
      status: run.status,
      url,
      created_at: run.created_at,
    };
  }

  async dispatchOptionalAlert(incident: IncidentRecord): Promise<AlertDispatchResult> {
    const dispatchedAt = new Date().toISOString();
    const channels: AlertDispatchResult["channels"] = [];
    const configured = Boolean(
      this.config.alertActionRef ||
        this.config.alertSlackWebhookUrl ||
        this.config.alertDiscordWebhookUrl,
    );

    if (!configured) {
      return { configured: false, delivered: false, channels, dispatched_at: dispatchedAt };
    }

    const summaryText = `[${incident.severity}] ${incident.title} — ${incident.url} (${incident.rca?.summary ?? incident.symptom})`;

    if (this.config.alertActionRef) {
      try {
        await this.call(
          actionsOps.call.path,
          this.sdk.actions.call(
            {
              ref: this.config.alertActionRef,
              input: {
                ...(this.config.alertActionChannel ? { channel: this.config.alertActionChannel } : {}),
                text: summaryText,
                subject: `[${incident.severity}] ${incident.title}`,
              },
            },
            { timeoutMs: 10000 },
          ),
        );
        channels.push({
          channel: `b3iq-action:${this.config.alertActionRef}`,
          ok: true,
          detail: "Dispatched via B3IQ Vault Action Pack",
        });
      } catch (err) {
        channels.push({
          channel: `b3iq-action:${this.config.alertActionRef}`,
          ok: false,
          detail: err instanceof Error ? err.message : String(err),
        });
      }
    }

    if (this.config.alertSlackWebhookUrl) {
      try {
        const res = await postWebhook(this.config.alertSlackWebhookUrl, { text: summaryText });
        channels.push({
          channel: "slack-webhook",
          ok: res.ok,
          detail: res.ok ? "Delivered to Slack webhook" : `HTTP ${res.status}`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        channels.push({
          channel: "slack-webhook",
          ok: false,
          detail: `${rawMsg} — outbound webhook requests are blocked when service egress is set to deny; use ALERT_ACTION_REF (B3IQ Action Pack) or allowlist the webhook host in b3iq.yaml.`,
        });
      }
    }

    if (this.config.alertDiscordWebhookUrl) {
      try {
        const res = await postWebhook(this.config.alertDiscordWebhookUrl, { content: summaryText });
        channels.push({
          channel: "discord-webhook",
          ok: res.ok,
          detail: res.ok ? "Delivered to Discord webhook" : `HTTP ${res.status}`,
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        channels.push({
          channel: "discord-webhook",
          ok: false,
          detail: `${rawMsg} — outbound webhook requests are blocked when service egress is set to deny; use ALERT_ACTION_REF (B3IQ Action Pack) or allowlist the webhook host in b3iq.yaml.`,
        });
      }
    }

    return {
      configured: true,
      delivered: channels.some((c) => c.ok),
      channels,
      dispatched_at: dispatchedAt,
    };
  }
}
