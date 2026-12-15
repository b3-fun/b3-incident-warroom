import {
  buildFallbackRca,
  buildHnOutageQuery,
  buildIncidentFingerprint,
  evaluateCheckHealth,
  normalizeTargetUrl,
} from "./analyzer.ts";
import { B3iqApiError, B3iqClient } from "./b3iq.ts";
import type { WarRoomConfig } from "./config.ts";
import type { WarRoomStore } from "./db.ts";
import {
  demoHackerNewsCorrelation,
  demoRcaSynthesis,
  demoRenderScreenshot,
  demoRoutineRun,
  demoSandboxProbe,
  demoVisionScrape,
} from "./demo.ts";
import type {
  CheckRecord,
  EventKind,
  HnCorrelationEvidence,
  IncidentDetail,
  IncidentEventRecord,
  IncidentRecord,
  IncidentSeverity,
  MonitorRecord,
  RcaSynthesis,
  RenderScreenshotEvidence,
  RoutineRunResult,
  SandboxDiagnosticEvidence,
  VisionScrapeEvidence,
} from "./types.ts";

export interface SseMessage {
  event: "stage" | "timeline" | "snapshot" | "done" | "error";
  data: Record<string, unknown>;
}

type SseListener = (msg: SseMessage) => void;

export interface MonitorCheckOutcome {
  monitor: MonitorRecord;
  check: CheckRecord;
  reasons: string[];
  incident: IncidentRecord | null;
  deduplicated: boolean;
}

export class WarRoomEngine {
  readonly store: WarRoomStore;
  readonly b3iq: B3iqClient;
  readonly config: WarRoomConfig;

  private readonly subscribers = new Map<string, Set<SseListener>>();
  private readonly inflight = new Map<string, Promise<IncidentDetail>>();
  private readonly checks = new Map<string, Promise<MonitorCheckOutcome>>();
  private readonly scheduled = new Set<string>();
  private closing = false;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(store: WarRoomStore, b3iq: B3iqClient, config: WarRoomConfig) {
    this.store = store;
    this.b3iq = b3iq;
    this.config = config;
  }

  subscribe(incidentId: string, listener: SseListener): () => void {
    let listeners = this.subscribers.get(incidentId);
    if (!listeners) {
      listeners = new Set();
      this.subscribers.set(incidentId, listeners);
    }
    listeners.add(listener);
    return () => {
      const set = this.subscribers.get(incidentId);
      if (!set) return;
      set.delete(listener);
      if (set.size === 0) {
        this.subscribers.delete(incidentId);
      }
    };
  }

  private publish(incidentId: string, msg: SseMessage): void {
    const listeners = this.subscribers.get(incidentId);
    if (!listeners || listeners.size === 0) return;
    for (const listener of listeners) {
      try {
        listener(msg);
      } catch {
        // Ignore broken listener
      }
    }
  }

  private recordAndBroadcastEvent(input: {
    incident_id: string;
    stage: string;
    kind: EventKind;
    title: string;
    detail?: string;
    data?: Record<string, unknown> | null;
  }): IncidentEventRecord {
    const event = this.store.appendIncidentEvent(input);
    this.publish(input.incident_id, {
      event: "timeline",
      data: event as unknown as Record<string, unknown>,
    });
    return event;
  }

  private emitStage(
    incidentId: string,
    stage: "vision" | "render" | "sandbox" | "hn" | "rca" | "alert" | "complete",
    status: "running" | "ok" | "warn" | "error",
    title: string,
    detail: string,
    extra?: Record<string, unknown>,
  ): void {
    this.publish(incidentId, {
      event: "stage",
      data: {
        stage,
        status,
        incident_id: incidentId,
        title,
        detail,
        created_at: new Date().toISOString(),
        ...(extra ?? {}),
      },
    });
  }

  checkMonitor(monitorId: string): Promise<MonitorCheckOutcome> {
    const pending = this.checks.get(monitorId);
    if (pending) return pending;
    const run = this.performCheck(monitorId).finally(() => this.checks.delete(monitorId));
    this.checks.set(monitorId, run);
    return run;
  }

  private async performCheck(monitorId: string): Promise<MonitorCheckOutcome> {
    const monitor = this.store.getMonitor(monitorId);
    if (!monitor) {
      throw new Error(`Monitor not found: ${monitorId}`);
    }

    const scrape = this.config.demoMode
      ? demoVisionScrape(monitor.url, !monitor.last_checked_at && new URL(monitor.url).hostname === "recovery.example")
      : await this.b3iq.visionScrape(monitor.url);

    const evaluation = evaluateCheckHealth({
      status_code: scrape.status_code,
      expected_status: monitor.expected_status,
      expected_text: monitor.expected_text,
      latency_ms: scrape.latency_ms,
      sla_ms: monitor.sla_ms,
      body: `${scrape.title ?? ""}\n${scrape.text_excerpt}\n${scrape.markdown_excerpt}`,
    });

    const check = this.store.recordCheck({
      monitor_id: monitor.id,
      status: evaluation.status,
      http_status: scrape.status_code,
      latency_ms: scrape.latency_ms,
      final_url: scrape.final_url,
      title: scrape.title,
      error_summary: evaluation.status === "healthy" ? null : evaluation.reasons.join("; "),
      tier: scrape.tier,
      raw_excerpt: (scrape.text_excerpt || scrape.markdown_excerpt).slice(0, 600),
    });

    const updatedMonitor = this.store.getMonitor(monitor.id)!;
    let incident: IncidentRecord | null = null;
    let deduplicated = false;

    if (evaluation.status === "degraded" || evaluation.status === "down") {
      const opened = this.store.openOrDeduplicateIncident({
        monitor_id: monitor.id,
        failedCheck: check,
        url: monitor.url,
        title: `${monitor.name}: ${evaluation.status === "down" ? `HTTP ${scrape.status_code || "ERR"} Outage` : "SLA / Content Degradation"}`,
        symptom: evaluation.reasons.join("; "),
        severity: evaluation.severityHint,
        triage_state: "pending",
      });
      incident = opened.incident;
      deduplicated = opened.deduplicated;

      this.store.updateIncidentTriage(incident.id, {
        vision: scrape,
      });
      incident = this.store.getIncident(incident.id)!;
    } else {
      const fp = buildIncidentFingerprint(monitor.url);
      const active = this.store.findActiveIncidentByFingerprint(fp);
      if (active && (active.monitor_id ? active.monitor_id === monitor.id : active.url === monitor.url)) {
        // A recovery is a transition, not a new incident event on every green poll.
        if (monitor.last_status !== "healthy" || !monitor.last_checked_at || monitor.last_checked_at < active.created_at) {
          this.recordAndBroadcastEvent({
            incident_id: active.id,
            stage: "monitor",
            kind: "info",
            title: `Recovery signal observed on ${monitor.name}`,
            detail: `HTTP ${scrape.status_code} in ${Math.round(scrape.latency_ms)}ms (within ${monitor.sla_ms}ms SLA). Confirm stability and resolve.`,
            data: { http_status: scrape.status_code, latency_ms: scrape.latency_ms, checked_at: check.checked_at },
          });
        }
        incident = this.store.getIncident(active.id);
        deduplicated = true;
      }
    }

    return {
      monitor: updatedMonitor,
      check,
      reasons: evaluation.reasons,
      incident,
      deduplicated,
    };
  }

  async triggerRoutine(monitorId: string): Promise<RoutineRunResult> {
    const monitor = this.store.getMonitor(monitorId);
    if (!monitor) {
      throw new Error(`Monitor not found: ${monitorId}`);
    }
    return this.config.demoMode
      ? demoRoutineRun(monitor.url)
      : await this.b3iq.triggerHealthProbeRoutine(monitor.url);
  }

  startTriage(input: {
    url: string;
    title?: string;
    symptom?: string;
    monitor_id?: string | null;
    incident_id?: string | null;
    forceNew?: boolean;
  }): { incident: IncidentRecord; deduplicated: boolean; done: Promise<IncidentDetail> } {
    const cleanUrl = normalizeTargetUrl(input.url);
    const matchedMonitorId =
      input.monitor_id ??
      this.store.findMonitorByFingerprint(buildIncidentFingerprint(cleanUrl))?.id ??
      null;
    let incident: IncidentRecord;
    let deduplicated = false;

    if (input.incident_id) {
      const existing = this.store.getIncident(input.incident_id);
      if (!existing) {
        throw new Error(`Incident not found: ${input.incident_id}`);
      }
      incident = this.store.updateIncidentTriage(existing.id, {
        triage_state: "running",
        vision: null,
        screenshot: null,
        sandbox: null,
        hn: null,
        rca: null,
      })!;
    } else {
      const opened = this.store.openOrDeduplicateIncident({
        monitor_id: matchedMonitorId,
        url: cleanUrl,
        title: input.title,
        symptom: input.symptom || "Manual full multi-primitive war-room triage triggered",
        triage_state: "running",
        forceNew: input.forceNew,
      });
      incident = opened.incident;
      deduplicated = opened.deduplicated;
      incident = this.store.updateIncidentTriage(incident.id, {
        triage_state: "running",
        vision: null,
        screenshot: null,
        sandbox: null,
        hn: null,
        rca: null,
      })!;
    }

    const existingPromise = this.inflight.get(incident.id);
    if (existingPromise) {
      return { incident, deduplicated, done: existingPromise };
    }

    const done = this.executeTriagePipeline(incident.id, matchedMonitorId ?? incident.monitor_id).finally(() => {
      this.inflight.delete(incident.id);
    });
    this.inflight.set(incident.id, done);

    return { incident, deduplicated, done };
  }

  isTriageRunning(incidentId: string): boolean {
    return this.inflight.has(incidentId);
  }

  private async executeTriagePipeline(
    incidentId: string,
    monitorId: string | null,
  ): Promise<IncidentDetail> {
    const initial = this.store.getIncident(incidentId);
    if (!initial) {
      throw new Error(`Incident disappeared before triage: ${incidentId}`);
    }

    const monitor = monitorId ? this.store.getMonitor(monitorId) : null;
    const url = initial.url;
    const slaMs = monitor?.sla_ms ?? 2500;
    const expectedStatus = monitor?.expected_status ?? 200;

    let vision: VisionScrapeEvidence | null = null;
    let screenshot: RenderScreenshotEvidence | null = null;
    let sandbox: SandboxDiagnosticEvidence | null = null;
    let hn: HnCorrelationEvidence | null = null;
    let rca: RcaSynthesis | null = null;
    let upstreamFailures = 0;

    // Stage 1: Vision Scrape
    this.emitStage(incidentId, "vision", "running", "Scraping live endpoint via B3IQ Vision", url);
    this.recordAndBroadcastEvent({
      incident_id: incidentId,
      stage: "vision",
      kind: "step",
      title: "Vision scrape started",
      detail: `Fetching live HTTP status and content for ${url}`,
    });

    try {
      vision = this.config.demoMode
        ? demoVisionScrape(url, true)
        : await this.b3iq.visionScrape(url);
      this.store.updateIncidentTriage(incidentId, { vision });
      this.emitStage(
        incidentId,
        "vision",
        "ok",
        `Vision scraped HTTP ${vision.status_code} (${vision.tier})`,
        `${Math.round(vision.latency_ms)}ms — ${vision.title || vision.final_url}`,
        { status_code: vision.status_code, latency_ms: vision.latency_ms },
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "vision",
        kind: "evidence",
        title: `Vision scrape returned HTTP ${vision.status_code} in ${Math.round(vision.latency_ms)}ms`,
        detail: vision.title ? `Page title: "${vision.title}" (tier: ${vision.tier})` : `Final URL: ${vision.final_url}`,
        data: { status_code: vision.status_code, latency_ms: vision.latency_ms, tier: vision.tier },
      });
    } catch (err) {
      upstreamFailures++;
      const message = formatUpstreamError(err);
      vision = {
        url,
        final_url: url,
        status_code: 0,
        content_type: null,
        tier: "error",
        title: null,
        latency_ms: 0,
        markdown_excerpt: "",
        text_excerpt: "",
        html_excerpt: "",
        warnings: [],
        error: message,
      };
      this.store.updateIncidentTriage(incidentId, { vision });
      this.emitStage(incidentId, "vision", "error", "Vision scrape failed", message);
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "vision",
        kind: "error",
        title: "Vision scrape failed",
        detail: message,
      });
    }

    // Stage 2: Render Outage Screenshot
    this.emitStage(incidentId, "render", "running", "Capturing visual evidence via B3IQ Render", "1280×800 PNG");
    try {
      screenshot = this.config.demoMode
        ? demoRenderScreenshot(url, vision?.status_code ?? 502)
        : await this.b3iq.renderScreenshot(url);
      this.store.updateIncidentTriage(incidentId, { screenshot });
      this.emitStage(
        incidentId,
        "render",
        "ok",
        "Forensic screenshot captured",
        `${screenshot.width ?? 1280}×${screenshot.height ?? 800} ${screenshot.format.toUpperCase()} (${screenshot.timing_ms}ms)`,
        { artifact_url: screenshot.artifact_url, screenshot_id: screenshot.screenshot_id },
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "render",
        kind: "evidence",
        title: `Render captured ${screenshot.format.toUpperCase()} outage snapshot`,
        detail: screenshot.screenshot_id
          ? `Screenshot ${screenshot.screenshot_id} (${screenshot.timing_ms}ms)`
          : "Screenshot artifact stored",
        data: { screenshot_id: screenshot.screenshot_id, artifact_url: screenshot.artifact_url },
      });
    } catch (err) {
      upstreamFailures++;
      const message = formatUpstreamError(err);
      screenshot = {
        screenshot_id: null,
        url,
        final_url: null,
        status_code: null,
        width: null,
        height: null,
        format: "png",
        artifact_id: null,
        artifact_url: null,
        expires_at: null,
        timing_ms: 0,
        error: message,
      };
      this.store.updateIncidentTriage(incidentId, { screenshot });
      this.emitStage(incidentId, "render", "warn", "Render screenshot unavailable", message);
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "render",
        kind: "warning",
        title: "Render screenshot failed",
        detail: message,
      });
    }

    // Stage 3: Ephemeral Firecracker Sandbox Probe
    this.emitStage(
      incidentId,
      "sandbox",
      "running",
      "Running deterministic diagnostics in ephemeral Firecracker sandbox",
      "template=base, vcpu=1, memory=512MiB",
    );
    const probePayload = {
      url,
      status_code: vision && !vision.error ? vision.status_code : null,
      content_type: vision?.content_type ?? null,
      latency_ms: vision && !vision.error ? vision.latency_ms : null,
      sla_ms: slaMs,
      body: vision?.text_excerpt || vision?.markdown_excerpt || "",
      html: vision?.html_excerpt || "",
    };

    try {
      sandbox = this.config.demoMode
        ? demoSandboxProbe(probePayload)
        : await this.b3iq.runSandboxProbe(probePayload);
      this.store.updateIncidentTriage(incidentId, { sandbox });
      this.emitStage(
        incidentId,
        "sandbox",
        "ok",
        `Sandbox probe classified "${sandbox.fingerprint}"`,
        `${sandbox.classification} (${sandbox.duration_ms}ms, cleaned_up=${sandbox.cleaned_up})`,
        {
          sandbox_id: sandbox.sandbox_id,
          fingerprint: sandbox.fingerprint,
          cleaned_up: sandbox.cleaned_up,
        },
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "sandbox",
        kind: "evidence",
        title: `Sandbox probe (${sandbox.sandbox_id ?? "ephemeral"}) completed`,
        detail: `Fingerprint: ${sandbox.fingerprint} — ${sandbox.classification}. MicroVM deleted: ${sandbox.cleaned_up ? "yes" : "no"}.`,
        data: {
          sandbox_id: sandbox.sandbox_id,
          fingerprint: sandbox.fingerprint,
          trace_ids: sandbox.trace_ids,
          cleaned_up: sandbox.cleaned_up,
        },
      });
    } catch (err) {
      upstreamFailures++;
      const message = formatUpstreamError(err);
      const sandboxId = err instanceof B3iqApiError ? (err.sandboxId ?? null) : null;
      const sandboxCreated = Boolean(sandboxId);
      const cleanedUp = sandboxCreated && err instanceof B3iqApiError ? Boolean(err.cleanedUp) : false;
      sandbox = {
        sandbox_id: sandboxId,
        template: "base",
        exit_code: null,
        duration_ms: 0,
        cleaned_up: cleanedUp,
        fingerprint: "probe_error",
        classification: sandboxCreated
          ? "Sandbox probe failed during execution"
          : "Sandbox microVM failed to start",
        http_status: probePayload.status_code,
        sla_breach_ratio: null,
        json_valid: null,
        json_error_keys: [],
        trace_ids: [],
        detected_clues: [],
        reproduction_commands: [],
        stdout_excerpt: "",
        stderr_excerpt: "",
        error: message,
      };
      this.store.updateIncidentTriage(incidentId, { sandbox });
      this.emitStage(incidentId, "sandbox", "warn", "Sandbox diagnostic probe failed", message);
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "sandbox",
        kind: "warning",
        title: "Sandbox diagnostic probe failed",
        detail: message,
      });
    }

    // Stage 4: Hacker News Broader Outage Correlation
    const hnQuery = buildHnOutageQuery(url, vision, initial.symptom);
    this.emitStage(
      incidentId,
      "hn",
      "running",
      "Checking Hacker News for wider cloud/provider outage",
      `io.b3os/hacker-news/search-recent@1 ("${hnQuery}")`,
    );
    try {
      hn = this.config.demoMode
        ? demoHackerNewsCorrelation(hnQuery, (vision?.status_code ?? 500) >= 500)
        : await this.b3iq.searchHackerNewsOutage(hnQuery);
      this.store.updateIncidentTriage(incidentId, { hn });
      this.emitStage(
        incidentId,
        "hn",
        hn.level === "high" || hn.level === "medium" ? "warn" : "ok",
        `HN correlation: ${hn.level.toUpperCase()} (${hn.matched_count} matched)`,
        hn.summary,
        { level: hn.level, matched_count: hn.matched_count },
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "hn",
        kind: "evidence",
        title: `Hacker News outage correlation: ${hn.level.toUpperCase()}`,
        detail: hn.summary,
        data: { query: hn.query, level: hn.level, matched_count: hn.matched_count },
      });
    } catch (err) {
      upstreamFailures++;
      const message = formatUpstreamError(err);
      hn = {
        query: hnQuery,
        level: "none",
        total_scanned: 0,
        matched_count: 0,
        summary: `Hacker News lookup failed: ${message}`,
        stories: [],
        timing_ms: 0,
        error: message,
      };
      this.store.updateIncidentTriage(incidentId, { hn });
      this.emitStage(incidentId, "hn", "warn", "Hacker News correlation unavailable", message);
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "hn",
        kind: "warning",
        title: "Hacker News outage lookup failed",
        detail: message,
      });
    }

    // Compute deterministic severity hint before LLM synthesis
    const healthEval =
      vision && !vision.error
        ? evaluateCheckHealth({
            status_code: vision.status_code,
            expected_status: expectedStatus,
            expected_text: monitor?.expected_text,
            latency_ms: vision.latency_ms,
            sla_ms: slaMs,
            body: `${vision.title ?? ""}\n${vision.text_excerpt}\n${vision.markdown_excerpt}`,
          })
        : null;
    const severityHint: IncidentSeverity =
      healthEval && healthEval.status !== "healthy"
        ? healthEval.severityHint
        : initial.severity;

    // Stage 5: LLM RCA & Runbook Synthesis
    this.emitStage(
      incidentId,
      "rca",
      "running",
      `Synthesizing RCA & runbook via ${this.config.b3iqModel}`,
      "Correlating scrape, screenshot, sandbox forensics, and HN signal",
    );

    if (upstreamFailures === 4 && !this.config.demoMode) {
      const failDetail =
        "All 4 B3IQ diagnostic primitives failed. Verify B3IQ_API_KEY (or the service's grant in b3iq.yaml) before retrying.";
      this.store.updateIncidentTriage(incidentId, { triage_state: "failed" });
      this.emitStage(incidentId, "rca", "error", "Triage aborted — upstream B3IQ unreachable", failDetail);
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "rca",
        kind: "error",
        title: "Triage failed across all upstream primitives",
        detail: failDetail,
      });
      const failedDetail = this.store.getIncidentDetail(incidentId)!;
      this.publish(incidentId, { event: "snapshot", data: failedDetail as unknown as Record<string, unknown> });
      this.publish(incidentId, { event: "done", data: { incident_id: incidentId, triage_state: "failed" } });
      return failedDetail;
    }

    try {
      rca = this.config.demoMode
        ? demoRcaSynthesis({
            url,
            severityHint,
            model: this.config.b3iqModel,
            vision: vision!,
            sandbox: sandbox!,
            hn: hn!,
          })
        : await this.b3iq.synthesizeRca({
            url,
            title: initial.title,
            symptom: initial.symptom,
            severityHint,
            vision,
            screenshot,
            sandbox,
            hn,
          });
      this.store.updateIncidentTriage(incidentId, {
        rca,
        severity: rca.severity,
        triage_state: "completed",
      });
      this.emitStage(
        incidentId,
        "rca",
        "ok",
        `RCA synthesized (${rca.severity})`,
        rca.summary,
        { severity: rca.severity, model: rca.model },
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "rca",
        kind: "evidence",
        title: `Root-Cause Analysis synthesized (${rca.severity})`,
        detail: rca.probable_root_cause,
        data: { severity: rca.severity, model: rca.model, steps: rca.remediation_steps.length },
      });
    } catch (err) {
      const message = formatUpstreamError(err);
      const fallback = buildFallbackRca({
        url,
        title: initial.title,
        symptom: initial.symptom,
        severityHint,
        model: this.config.b3iqModel,
        vision,
        sandbox,
        hn,
      });
      this.store.updateIncidentTriage(incidentId, {
        rca: fallback,
        severity: fallback.severity,
        triage_state: "completed",
      });
      this.emitStage(
        incidentId,
        "rca",
        "warn",
        `LLM synthesis failed — deterministic fallback RCA saved (${fallback.severity})`,
        message,
      );
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "rca",
        kind: "warning",
        title: "Inference call failed; saved deterministic evidence summary",
        detail: message,
      });
    }

    // Optional Alert Hook Dispatch (zero external keys required by default)
    const updatedForAlert = this.store.getIncident(incidentId)!;
    const alertResult = this.config.demoMode
      ? { configured: false, delivered: false, channels: [], dispatched_at: new Date().toISOString() }
      : await this.b3iq.dispatchOptionalAlert(updatedForAlert);

    if (alertResult.configured) {
      this.store.updateIncidentTriage(incidentId, { alert: alertResult });
      this.recordAndBroadcastEvent({
        incident_id: incidentId,
        stage: "alert",
        kind: alertResult.delivered ? "info" : "warning",
        title: alertResult.delivered ? "Incident alert delivered" : "Incident alert dispatch reported errors",
        detail: alertResult.channels.map((c) => `${c.channel}: ${c.detail}`).join("; "),
      });
    }

    const finalDetail = this.store.getIncidentDetail(incidentId)!;
    this.emitStage(
      incidentId,
      "complete",
      "ok",
      "Automated war-room triage completed",
      `${finalDetail.severity} — ready for operator review and postmortem export`,
    );
    this.publish(incidentId, { event: "snapshot", data: finalDetail as unknown as Record<string, unknown> });
    this.publish(incidentId, {
      event: "done",
      data: { incident_id: incidentId, triage_state: finalDetail.triage_state, severity: finalDetail.severity },
    });
    return finalDetail;
  }

  get mode(): "demo" | "live" {
    return this.config.demoMode ? "demo" : "live";
  }

  get intervalSeconds(): number {
    if (!this.config.demoMode && !this.config.monitorToken) return 0;
    return this.config.autoPollIntervalS;
  }

  listServices() {
    const schedules = new Map(this.store.schedules().map(row => [row.monitor_id, row]));
    return this.store.listMonitorsWithChecks(20).map(m => {
      const saved = schedules.get(m.id);
      const active = saved?.mode === this.mode && this.intervalSeconds > 0;
      return {
        ...m,
        checking: this.checks.has(m.id),
        schedule: saved ? {
          active,
          next_check_at: active ? saved.next_check_at : null,
          last_attempt_at: saved.last_attempt_at,
          last_error: this.scheduled.has(m.id) ? null : saved.last_error,
        } : null,
      };
    });
  }

  async watch(id: string): Promise<void> {
    if (!this.intervalSeconds) throw new Error("Monitoring is disabled");
    this.store.schedule(id, this.mode);
    await this.runScheduled(id);
  }

  private async runScheduled(id: string, now = new Date()): Promise<void> {
    if (this.closing || !this.intervalSeconds || this.scheduled.has(id)) return;
    const started = now.toISOString();
    const next = new Date(now.getTime() + this.intervalSeconds * 1000).toISOString();
    if (!this.store.claimDueCheck(id, this.mode, started, next)) return;
    this.scheduled.add(id);
    let failure = null;
    try {
      await this.checkMonitor(id);
    } catch {
      // A failed provider request says nothing about the service's availability.
      failure = "Check failed before a response. The last service result is unchanged.";
    } finally {
      this.scheduled.delete(id);
      if (!this.closing) this.store.finishAttempt(id, started, failure);
    }
  }

  async pollDue(now?: Date): Promise<void> {
    if (!this.intervalSeconds || this.closing) return;
    const ids = this.store.dueMonitorIds(this.mode, (now ?? new Date()).toISOString());
    for (const id of ids) {
      if (this.closing) return;
      await this.runScheduled(id, now);
    }
  }

  startBackgroundPolling(): void {
    if (!this.intervalSeconds || this.pollTimer) return;
    let running = false;
    const tick = async () => {
      if (running) return;
      running = true;
      try {
        await this.pollDue();
      } catch {
        console.error("[warroom] Could not update scheduled checks");
      } finally {
        running = false;
      }
    };
    void tick();
    this.pollTimer = setInterval(tick, 1000);
    this.pollTimer.unref();
  }

  async shutdown(): Promise<void> {
    this.closing = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.subscribers.clear();
    if (this.inflight.size > 0 || this.checks.size > 0) {
      await Promise.race([
        Promise.allSettled([...this.inflight.values(), ...this.checks.values()]),
        new Promise((resolve) => setTimeout(resolve, 5000)),
      ]);
    }
    this.store.close();
  }
}

export function formatUpstreamError(err: unknown): string {
  if (err instanceof B3iqApiError) {
    return `${err.code} (HTTP ${err.status}) on ${err.endpoint}: ${err.message}`;
  }
  return err instanceof Error ? err.message : String(err);
}
