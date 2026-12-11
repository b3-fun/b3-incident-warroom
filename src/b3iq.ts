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

export class B3iqApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly endpoint: string;
  readonly detail: string;

  constructor(options: { status: number; code: string; endpoint: string; message: string; detail?: string }) {
    super(options.message);
    this.name = "B3iqApiError";
    this.status = options.status;
    this.code = options.code;
    this.endpoint = options.endpoint;
    this.detail = options.detail ?? options.message;
  }
}

export class B3iqClient {
  private readonly config: WarRoomConfig;

  constructor(config: WarRoomConfig) {
    this.config = config;
  }

  private async requestJson<T>(
    method: "GET" | "POST" | "DELETE",
    endpoint: string,
    body?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<{ data: T; elapsedMs: number }> {
    const url = `${this.config.b3iqApiUrl}${endpoint}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? this.config.probeTimeoutMs);
    const started = performance.now();

    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
        Authorization: `Bearer ${this.config.b3iqApiKey}`,
      };
      if (body !== undefined) {
        headers["Content-Type"] = "application/json";
      }

      const response = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const rawText = await response.text();
      const elapsedMs = Math.round(performance.now() - started);
      let parsed: Record<string, unknown> | null = null;
      if (rawText.trim().length > 0) {
        try {
          parsed = JSON.parse(rawText) as Record<string, unknown>;
        } catch {
          parsed = null;
        }
      }

      if (!response.ok) {
        const errObj =
          parsed && typeof parsed.error === "object" && parsed.error !== null
            ? (parsed.error as Record<string, unknown>)
            : parsed;
        const code =
          typeof errObj?.code === "string"
            ? errObj.code
            : `http_${response.status}`;
        const message =
          typeof errObj?.message === "string"
            ? errObj.message
            : `B3IQ ${method} ${endpoint} failed with HTTP ${response.status}`;
        throw new B3iqApiError({
          status: response.status,
          code,
          endpoint,
          message,
          detail: rawText.slice(0, 500),
        });
      }

      return { data: (parsed ?? {}) as T, elapsedMs };
    } catch (err) {
      if (err instanceof B3iqApiError) {
        throw err;
      }
      const isAbort = err instanceof Error && err.name === "AbortError";
      throw new B3iqApiError({
        status: isAbort ? 504 : 502,
        code: isAbort ? "upstream_timeout" : "upstream_unreachable",
        endpoint,
        message: isAbort
          ? `B3IQ request timed out calling ${endpoint} (${this.config.b3iqApiUrl})`
          : `Failed to reach B3IQ gateway at ${this.config.b3iqApiUrl}${endpoint}: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async visionScrape(url: string): Promise<VisionScrapeEvidence> {
    interface VisionResponse {
      url?: string;
      final_url?: string;
      status_code?: number;
      content_type?: string;
      tier?: string;
      cache?: string | { state?: string; age_s?: number };
      markdown?: string;
      text?: string;
      html?: string;
      warnings?: string[];
      metadata?: { title?: string };
      timing?: { total_ms?: number };
    }

    const { data, elapsedMs } = await this.requestJson<VisionResponse>(
      "POST",
      "/v1/vision/scrape",
      {
        url,
        formats: ["markdown", "text", "html"],
        only_main_content: false,
        timeout_ms: Math.min(this.config.probeTimeoutMs, 25000),
      },
      this.config.probeTimeoutMs + 5000,
    );

    const cacheState =
      typeof data.cache === "string"
        ? data.cache
        : typeof data.cache === "object" && data.cache !== null && typeof data.cache.state === "string"
          ? data.cache.state
          : null;
    const isCacheHit = cacheState?.toLowerCase() === "hit";
    const serverTimingMs =
      typeof data.timing?.total_ms === "number" && data.timing.total_ms > 0
        ? Math.round(data.timing.total_ms)
        : 0;
    // Vision cache hits often report 1-2ms server lookup time; prefer the full HTTP round-trip
    // latency whenever Vision served a cache hit or reported implausibly tiny sub-10ms timing.
    const latencyMs =
      isCacheHit || serverTimingMs < 10
        ? Math.max(serverTimingMs, elapsedMs)
        : serverTimingMs;

    return {
      url: data.url || url,
      final_url: data.final_url || url,
      status_code: typeof data.status_code === "number" ? data.status_code : 0,
      content_type: data.content_type ?? null,
      tier: data.tier || "fetch",
      cache_state: cacheState,
      title: data.metadata?.title ?? null,
      latency_ms: latencyMs,
      markdown_excerpt: (data.markdown ?? "").slice(0, 4000),
      text_excerpt: (data.text ?? "").slice(0, 4000),
      html_excerpt: (data.html ?? "").slice(0, 6000),
      warnings: Array.isArray(data.warnings) ? data.warnings.slice(0, 8) : [],
    };
  }

  async renderScreenshot(url: string): Promise<RenderScreenshotEvidence> {
    interface RenderResponse {
      id?: string;
      status_code?: number;
      final_url?: string;
      width?: number;
      height?: number;
      format?: string;
      expires_at?: string;
      timing?: { total_ms?: number };
      artifacts?: Array<{
        id?: string;
        url?: string;
        content_type?: string;
        width?: number;
        height?: number;
      }>;
    }

    const { data, elapsedMs } = await this.requestJson<RenderResponse>(
      "POST",
      "/v1/render/screenshots",
      {
        url,
        viewport: { width: 1280, height: 800 },
        dpr: 1,
        format: "png",
        timeout_ms: Math.min(this.config.probeTimeoutMs, 25000),
      },
      this.config.probeTimeoutMs + 5000,
    );

    const primary = Array.isArray(data.artifacts) ? data.artifacts[0] : undefined;
    return {
      screenshot_id: data.id ?? null,
      url,
      final_url: data.final_url ?? url,
      status_code: typeof data.status_code === "number" ? data.status_code : null,
      width: data.width ?? primary?.width ?? 1280,
      height: data.height ?? primary?.height ?? 800,
      format: data.format || "png",
      artifact_id: primary?.id ?? null,
      artifact_url: primary?.url ?? null,
      expires_at: data.expires_at ?? null,
      timing_ms:
        typeof data.timing?.total_ms === "number" && data.timing.total_ms > 0
          ? Math.round(data.timing.total_ms)
          : elapsedMs,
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
    interface SandboxCreateResponse {
      id: string;
      status: string;
    }
    interface SandboxExecResponse {
      exit_code: number | null;
      signal: string | null;
      timed_out: boolean;
      stdout: string;
      stderr: string;
      duration_ms: number;
    }

    let sandboxId: string | null = null;
    const started = performance.now();
    let result: SandboxDiagnosticEvidence | null = null;
    let thrown: unknown = null;

    try {
      const created = await this.requestJson<SandboxCreateResponse>(
        "POST",
        "/v1/sandboxes",
        {
          template: "base",
          vcpu: 1,
          memory_mib: 512,
          timeout_s: 120,
          egress: { mode: "deny" },
          metadata: {
            app: "incident-warroom",
            role: "probe",
          },
        },
        20000,
      );

      sandboxId = created.data.id;
      if (!sandboxId) {
        throw new B3iqApiError({
          status: 502,
          code: "missing_sandbox_id",
          endpoint: "/v1/sandboxes",
          message: "B3IQ /v1/sandboxes returned no sandbox ID",
        });
      }

      const execRes = await this.requestJson<SandboxExecResponse>(
        "POST",
        `/v1/sandboxes/${encodeURIComponent(sandboxId)}/exec`,
        {
          cmd: ["node", "-e", buildSandboxProbeScript()],
          stdin: JSON.stringify(payload),
          timeout_ms: 20000,
        },
        25000,
      );

      const stdout = execRes.data.stdout ?? "";
      const stderr = execRes.data.stderr ?? "";

      let parsed: ReturnType<typeof analyzeCapturedPayload>;
      try {
        parsed = JSON.parse(stdout) as ReturnType<typeof analyzeCapturedPayload>;
      } catch {
        parsed = analyzeCapturedPayload(payload);
      }

      result = {
        sandbox_id: sandboxId,
        template: "base",
        exit_code: execRes.data.exit_code,
        duration_ms: Math.round(execRes.data.duration_ms || performance.now() - started),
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
          await this.requestJson("DELETE", `/v1/sandboxes/${encodeURIComponent(sandboxId)}`, undefined, 10000);
          if (result) result.cleaned_up = true;
        } catch {
          if (result) result.cleaned_up = false;
        }
      }
    }

    if (thrown) throw thrown;
    return result!;
  }

  async searchHackerNewsOutage(query: string): Promise<HnCorrelationEvidence> {
    interface ActionCallResponse {
      object?: string;
      ref?: string;
      output?: {
        stories?: RawHnStory[];
        total?: number;
      };
      timing?: { total_ms?: number };
    }

    const { data, elapsedMs } = await this.requestJson<ActionCallResponse>(
      "POST",
      "/v1/actions/call",
      {
        ref: "io.b3os/hacker-news/search-recent@1",
        input: {
          query,
          type: "story",
          hits_per_page: 8,
        },
      },
      15000,
    );

    const stories = Array.isArray(data.output?.stories) ? data.output.stories : [];
    const timingMs =
      typeof data.timing?.total_ms === "number" && data.timing.total_ms > 0
        ? Math.round(data.timing.total_ms)
        : elapsedMs;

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
    interface ChatCompletionResponse {
      model?: string;
      choices?: Array<{
        message?: {
          content?: string | Array<{ type?: string; text?: string }>;
        };
      }>;
    }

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

    const { data } = await this.requestJson<ChatCompletionResponse>(
      "POST",
      "/v1/infer/chat/completions",
      {
        model: this.config.b3iqModel,
        temperature: 0.2,
        max_tokens: 1400,
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: JSON.stringify(evidencePacket, null, 2) },
        ],
      },
      45000,
    );

    const rawContent = data.choices?.[0]?.message?.content;
    const text =
      typeof rawContent === "string"
        ? rawContent
        : Array.isArray(rawContent)
          ? rawContent.map((part) => part.text ?? "").join("\n")
          : "";

    return parseRcaResponse(text, {
      url: context.url,
      title: context.title,
      symptom: context.symptom,
      severityHint: context.severityHint,
      model: data.model || this.config.b3iqModel,
      vision: context.vision,
      sandbox: context.sandbox,
      hn: context.hn,
    });
  }

  async triggerHealthProbeRoutine(url: string): Promise<RoutineRunResult> {
    interface RoutineRunResponse {
      id?: string;
      status?: string;
      created_at?: string;
    }

    const { data } = await this.requestJson<RoutineRunResponse>(
      "POST",
      "/v1/routines/health-probe/runs",
      {
        input: { url },
      },
      15000,
    );

    return {
      run_id: data.id || "run_unknown",
      routine: "health-probe",
      status: data.status || "queued",
      url,
      created_at: data.created_at || new Date().toISOString(),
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
        await this.requestJson(
          "POST",
          "/v1/actions/call",
          {
            ref: this.config.alertActionRef,
            input: {
              ...(this.config.alertActionChannel ? { channel: this.config.alertActionChannel } : {}),
              text: summaryText,
              subject: `[${incident.severity}] ${incident.title}`,
            },
          },
          10000,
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
        const res = await fetch(this.config.alertSlackWebhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: summaryText }),
        });
        channels.push({
          channel: "slack-webhook",
          ok: res.ok,
          detail: res.ok ? "Delivered to Slack webhook" : `HTTP ${res.status}`,
        });
      } catch (err) {
        channels.push({
          channel: "slack-webhook",
          ok: false,
          detail: err instanceof Error ? err.message : String(err),
        });
      }
    }

    if (this.config.alertDiscordWebhookUrl) {
      try {
        const res = await fetch(this.config.alertDiscordWebhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: summaryText }),
        });
        channels.push({
          channel: "discord-webhook",
          ok: res.ok,
          detail: res.ok ? "Delivered to Discord webhook" : `HTTP ${res.status}`,
        });
      } catch (err) {
        channels.push({
          channel: "discord-webhook",
          ok: false,
          detail: err instanceof Error ? err.message : String(err),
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
