import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { buildIncidentFingerprint, normalizeTargetUrl } from "./analyzer.ts";
import type {
  AlertDispatchResult,
  CheckRecord,
  CheckStatus,
  EventKind,
  HnCorrelationEvidence,
  IncidentDetail,
  IncidentEventRecord,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
  MonitorRecord,
  MonitorStatus,
  MonitorWithChecks,
  OverviewMetrics,
  RcaSynthesis,
  RenderScreenshotEvidence,
  SandboxDiagnosticEvidence,
  TriageState,
  VisionScrapeEvidence,
} from "./types.ts";

interface MonitorRow {
  id: string;
  name: string;
  url: string;
  expected_status: number;
  expected_text: string | null;
  sla_ms: number;
  enabled: number;
  created_at: string;
  updated_at: string;
  last_checked_at: string | null;
  last_status: MonitorStatus;
  last_http_status: number | null;
  last_latency_ms: number | null;
}

export interface Schedule {
  monitor_id: string;
  mode: "demo" | "live";
  next_check_at: string;
  last_attempt_at: string | null;
  last_error: string | null;
}

interface CheckRow {
  id: string;
  monitor_id: string;
  status: CheckStatus;
  http_status: number | null;
  latency_ms: number;
  final_url: string | null;
  title: string | null;
  error_summary: string | null;
  tier: string | null;
  raw_excerpt: string | null;
  checked_at: string;
}

interface IncidentRow {
  id: string;
  monitor_id: string | null;
  fingerprint: string;
  url: string;
  title: string;
  symptom: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  triage_state: TriageState;
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  vision_json: string | null;
  screenshot_json: string | null;
  sandbox_json: string | null;
  hn_json: string | null;
  rca_json: string | null;
  alert_json: string | null;
  created_at: string;
  updated_at: string;
}

interface IncidentEventRow {
  id: number;
  incident_id: string;
  stage: string;
  kind: EventKind;
  title: string;
  detail: string;
  data_json: string | null;
  created_at: string;
}

function makeId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(6).toString("hex")}`;
}

function safeJsonParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

const SEVERITY_RANK: Record<IncidentSeverity, number> = {
  SEV1: 1,
  SEV2: 2,
  SEV3: 3,
  SEV4: 4,
};

function effectiveMonitorStatus(
  baseStatus: MonitorStatus,
  activeSeverity: IncidentSeverity | null,
): MonitorStatus {
  if (!activeSeverity || activeSeverity === "SEV4") return baseStatus;
  if (baseStatus === "down") return "down";
  if (activeSeverity === "SEV1") return "down";
  if (activeSeverity === "SEV2" || activeSeverity === "SEV3") return "degraded";
  return baseStatus;
}

const DEFAULT_MONITORS: Array<{
  name: string;
  url: string;
  expected_status: number;
  expected_text: string | null;
  sla_ms: number;
}> = [
  {
    name: "Cloudflare Status",
    url: "https://www.cloudflarestatus.com/",
    expected_status: 200,
    expected_text: "Cloudflare",
    sla_ms: 2500,
  },
  {
    name: "GitHub Status",
    url: "https://www.githubstatus.com/",
    expected_status: 200,
    expected_text: "GitHub",
    sla_ms: 2500,
  },
  {
    name: "B3IQ Portal",
    url: "https://b3iq.org/",
    expected_status: 200,
    expected_text: "B3IQ",
    sla_ms: 2500,
  },
  {
    name: "B3IQ Docs",
    url: "https://docs.b3iq.org/",
    expected_status: 200,
    expected_text: "B3IQ",
    sla_ms: 2500,
  },
];

export class WarRoomStore {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string, options: { seedDefaults?: boolean } = {}) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
    `);
    this.migrate();
    if (options.seedDefaults) {
      this.seedDefaultMonitorsIfEmpty();
    }
    this.syncActiveIncidentMonitorChecks();
  }

  /**
   * If an open/acknowledged incident targets a monitored URL whose monitor has no recorded probe checks yet
   * (e.g. after upgrading DEFAULT_MONITORS or manual triage before first scheduled check), record the incident's
   * observed degraded probe so monitor history and 24h SLO uptime stay operationally coherent.
   */
  private syncActiveIncidentMonitorChecks(): void {
    const activeIncidents = this.db
      .prepare(
        `SELECT id, monitor_id, fingerprint, url, severity, symptom, vision_json, last_seen_at
         FROM incidents
         WHERE status IN ('open', 'acknowledged')`,
      )
      .all() as unknown as Array<{
      id: string;
      monitor_id: string | null;
      fingerprint: string;
      url: string;
      severity: IncidentSeverity;
      symptom: string;
      vision_json: string | null;
      last_seen_at: string;
    }>;
    if (activeIncidents.length === 0) return;

    const monitors = this.db.prepare("SELECT * FROM monitors").all() as unknown as MonitorRow[];
    const countStmt = this.db.prepare("SELECT COUNT(*) as c FROM checks WHERE monitor_id = ?");
    for (const inc of activeIncidents) {
      const targetMon = monitors.find(
        (m) => m.id === inc.monitor_id || buildIncidentFingerprint(m.url) === inc.fingerprint,
      );
      if (!targetMon) continue;
      const existing = countStmt.get(targetMon.id) as { c: number };
      if ((existing?.c ?? 0) > 0) continue;
      if (!inc.monitor_id) {
        this.db.prepare("UPDATE incidents SET monitor_id = ? WHERE id = ?").run(targetMon.id, inc.id);
      }
      // Only sync real observed telemetry from vision_json; never fabricate latency/HTTP status on boot.
      if (!inc.vision_json) continue;
      let latencyMs: number | null = null;
      let httpStatus: number | null = null;
      try {
        const parsed = JSON.parse(inc.vision_json) as { latency_ms?: number; status_code?: number; error?: string };
        if (parsed.error) continue;
        if (typeof parsed.latency_ms === "number" && parsed.latency_ms > 0) latencyMs = Math.round(parsed.latency_ms);
        if (typeof parsed.status_code === "number" && parsed.status_code > 0) httpStatus = parsed.status_code;
      } catch {
        continue;
      }
      if (latencyMs === null || httpStatus === null) continue;
      const checkStatus: CheckStatus = inc.severity === "SEV1" ? "down" : "degraded";
      this.recordCheck({
        monitor_id: targetMon.id,
        status: checkStatus,
        http_status: httpStatus,
        latency_ms: latencyMs,
        final_url: inc.url,
        title: targetMon.name,
        error_summary: inc.symptom || `Active ${inc.severity} incident`,
        tier: "triage",
        raw_excerpt: null,
      });
    }
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS monitors (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        url TEXT NOT NULL,
        expected_status INTEGER NOT NULL DEFAULT 200,
        expected_text TEXT,
        sla_ms INTEGER NOT NULL DEFAULT 2500,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_checked_at TEXT,
        last_status TEXT NOT NULL DEFAULT 'unknown',
        last_http_status INTEGER,
        last_latency_ms REAL
      );

      CREATE TABLE IF NOT EXISTS monitor_schedules (
        monitor_id TEXT PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
        mode TEXT NOT NULL,
        next_check_at TEXT NOT NULL,
        last_attempt_at TEXT,
        last_error TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_schedule_due ON monitor_schedules(mode, next_check_at);

      CREATE TABLE IF NOT EXISTS checks (
        id TEXT PRIMARY KEY,
        monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
        status TEXT NOT NULL,
        http_status INTEGER,
        latency_ms REAL NOT NULL,
        final_url TEXT,
        title TEXT,
        error_summary TEXT,
        tier TEXT,
        raw_excerpt TEXT,
        checked_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_checks_monitor_time ON checks(monitor_id, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_checks_time ON checks(checked_at DESC);

      CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        monitor_id TEXT REFERENCES monitors(id) ON DELETE SET NULL,
        fingerprint TEXT NOT NULL,
        url TEXT NOT NULL,
        title TEXT NOT NULL,
        symptom TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'SEV2',
        status TEXT NOT NULL DEFAULT 'open',
        triage_state TEXT NOT NULL DEFAULT 'pending',
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        acknowledged_at TEXT,
        resolved_at TEXT,
        vision_json TEXT,
        screenshot_json TEXT,
        sandbox_json TEXT,
        hn_json TEXT,
        rca_json TEXT,
        alert_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint_status ON incidents(fingerprint, status);
      CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);

      CREATE TABLE IF NOT EXISTS incident_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        stage TEXT NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        data_json TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_incident_events_inc ON incident_events(incident_id, id ASC);
    `);
  }

  private seedDefaultMonitorsIfEmpty(): void {
    const countRow = this.db.prepare("SELECT COUNT(*) as count FROM monitors").get() as { count: number };
    if (countRow.count > 0) return;
    for (const preset of DEFAULT_MONITORS) {
      this.createMonitor(preset);
    }
  }

  ping(): boolean {
    if (this.closed) return false;
    const row = this.db.prepare("SELECT 1 as ok").get() as { ok: number } | undefined;
    return row?.ok === 1;
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }

  private mapMonitor(row: MonitorRow): MonitorRecord {
    return {
      id: row.id,
      name: row.name,
      url: row.url,
      expected_status: row.expected_status,
      expected_text: row.expected_text,
      sla_ms: row.sla_ms,
      enabled: row.enabled === 1,
      created_at: row.created_at,
      updated_at: row.updated_at,
      last_checked_at: row.last_checked_at,
      last_status: row.last_status,
      last_http_status: row.last_http_status,
      last_latency_ms: row.last_latency_ms,
    };
  }

  private mapCheck(row: CheckRow): CheckRecord {
    return {
      id: row.id,
      monitor_id: row.monitor_id,
      status: row.status,
      http_status: row.http_status,
      latency_ms: row.latency_ms,
      final_url: row.final_url,
      title: row.title,
      error_summary: row.error_summary,
      tier: row.tier,
      raw_excerpt: row.raw_excerpt,
      checked_at: row.checked_at,
    };
  }

  private mapIncident(row: IncidentRow): IncidentRecord {
    return {
      id: row.id,
      monitor_id: row.monitor_id,
      fingerprint: row.fingerprint,
      url: row.url,
      title: row.title,
      symptom: row.symptom,
      severity: row.severity,
      status: row.status,
      triage_state: row.triage_state,
      occurrence_count: row.occurrence_count,
      first_seen_at: row.first_seen_at,
      last_seen_at: row.last_seen_at,
      acknowledged_at: row.acknowledged_at,
      resolved_at: row.resolved_at,
      vision: safeJsonParse<VisionScrapeEvidence>(row.vision_json),
      screenshot: safeJsonParse<RenderScreenshotEvidence>(row.screenshot_json),
      sandbox: safeJsonParse<SandboxDiagnosticEvidence>(row.sandbox_json),
      hn: safeJsonParse<HnCorrelationEvidence>(row.hn_json),
      rca: safeJsonParse<RcaSynthesis>(row.rca_json),
      alert: safeJsonParse<AlertDispatchResult>(row.alert_json),
      created_at: row.created_at,
      updated_at: row.updated_at,
    };
  }

  private mapEvent(row: IncidentEventRow): IncidentEventRecord {
    return {
      id: row.id,
      incident_id: row.incident_id,
      stage: row.stage,
      kind: row.kind,
      title: row.title,
      detail: row.detail,
      data: safeJsonParse<Record<string, unknown>>(row.data_json),
      created_at: row.created_at,
    };
  }

  createMonitor(input: {
    name: string;
    url: string;
    expected_status?: number;
    expected_text?: string | null;
    sla_ms?: number;
  }): MonitorRecord {
    const cleanUrl = normalizeTargetUrl(input.url);
    const name = input.name.trim() || new URL(cleanUrl).hostname;
    const expectedStatus =
      typeof input.expected_status === "number" && input.expected_status >= 100 && input.expected_status <= 599
        ? Math.round(input.expected_status)
        : 200;
    const expectedText = input.expected_text?.trim() ? input.expected_text.trim() : null;
    const slaMs =
      typeof input.sla_ms === "number" && input.sla_ms >= 50 && input.sla_ms <= 60000
        ? Math.round(input.sla_ms)
        : 2500;

    const now = new Date().toISOString();
    const id = makeId("mon");
    this.db
      .prepare(
        `INSERT INTO monitors (id, name, url, expected_status, expected_text, sla_ms, enabled, created_at, updated_at, last_status)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 'unknown')`,
      )
      .run(id, name, cleanUrl, expectedStatus, expectedText, slaMs, now, now);

    return this.getMonitor(id)!;
  }

  getMonitor(id: string): MonitorRecord | null {
    const row = this.db.prepare("SELECT * FROM monitors WHERE id = ?").get(id) as unknown as MonitorRow | undefined;
    return row ? this.mapMonitor(row) : null;
  }

  findMonitorByFingerprint(fingerprint: string): MonitorRecord | null {
    const rows = this.db
      .prepare("SELECT * FROM monitors ORDER BY created_at ASC")
      .all() as unknown as MonitorRow[];
    for (const row of rows) {
      if (buildIncidentFingerprint(row.url) === fingerprint) {
        return this.mapMonitor(row);
      }
    }
    return null;
  }

  private getActiveIncidentSeverityMaps(): {
    byMonitorId: Map<string, IncidentSeverity>;
    byFingerprint: Map<string, IncidentSeverity>;
  } {
    const rows = this.db
      .prepare(
        `SELECT monitor_id, fingerprint, severity
         FROM incidents
         WHERE status IN ('open', 'acknowledged')`,
      )
      .all() as unknown as Array<{
      monitor_id: string | null;
      fingerprint: string;
      severity: IncidentSeverity;
    }>;

    const byMonitorId = new Map<string, IncidentSeverity>();
    const byFingerprint = new Map<string, IncidentSeverity>();
    const pick = (cur: IncidentSeverity | undefined, next: IncidentSeverity): IncidentSeverity =>
      !cur || SEVERITY_RANK[next] < SEVERITY_RANK[cur] ? next : cur;

    for (const row of rows) {
      if (row.monitor_id) {
        byMonitorId.set(row.monitor_id, pick(byMonitorId.get(row.monitor_id), row.severity));
      }
      if (row.fingerprint) {
        byFingerprint.set(row.fingerprint, pick(byFingerprint.get(row.fingerprint), row.severity));
      }
    }
    return { byMonitorId, byFingerprint };
  }

  private resolveActiveSeverityForMonitor(
    monitor: { id: string; url: string },
    maps: {
      byMonitorId: Map<string, IncidentSeverity>;
      byFingerprint: Map<string, IncidentSeverity>;
    },
  ): IncidentSeverity | null {
    const byId = maps.byMonitorId.get(monitor.id);
    const byFp = maps.byFingerprint.get(buildIncidentFingerprint(monitor.url));
    if (byId && byFp) {
      return SEVERITY_RANK[byId] <= SEVERITY_RANK[byFp] ? byId : byFp;
    }
    return byId ?? byFp ?? null;
  }

  listMonitorsWithChecks(limitPerMonitor = 20): MonitorWithChecks[] {
    const rows = this.db
      .prepare("SELECT * FROM monitors ORDER BY created_at ASC")
      .all() as unknown as MonitorRow[];
    const activeSevMaps = this.getActiveIncidentSeverityMaps();

    const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const recentStmt = this.db.prepare(
      "SELECT * FROM checks WHERE monitor_id = ? ORDER BY checked_at DESC, rowid DESC LIMIT ?",
    );
    const uptimeStmt = this.db.prepare(
      `SELECT COUNT(*) as total,
              SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END) as healthy
       FROM checks
       WHERE monitor_id = ? AND checked_at >= ?`,
    );

    return rows.map((row) => {
      const monitor = this.mapMonitor(row);
      const activeSev = this.resolveActiveSeverityForMonitor(monitor, activeSevMaps);
      const checks = (recentStmt.all(monitor.id, limitPerMonitor) as unknown as CheckRow[])
        .map((c) => this.mapCheck(c))
        .reverse();
      const up = uptimeStmt.get(monitor.id, since24h) as { total: number; healthy: number | null };
      const uptime24h =
        up.total > 0 ? Number((((up.healthy ?? 0) / up.total) * 100).toFixed(2)) : null;
      return {
        ...monitor,
        last_status: effectiveMonitorStatus(monitor.last_status, activeSev),
        recent_checks: checks,
        uptime_24h_pct: uptime24h,
      };
    });
  }

  schedules(): Schedule[] {
    return this.db.prepare("SELECT * FROM monitor_schedules").all() as unknown as Schedule[];
  }

  getSchedule(id: string): Schedule | null {
    const row = this.db.prepare("SELECT * FROM monitor_schedules WHERE monitor_id = ?").get(id);
    return (row as unknown as Schedule | undefined) ?? null;
  }

  watchingUrl(url: string, mode: Schedule["mode"], exceptId = ""): boolean {
    return Boolean(this.db.prepare(`SELECT 1 FROM monitors m
      JOIN monitor_schedules s ON s.monitor_id = m.id
      WHERE m.url = ? AND s.mode = ? AND m.id != ? LIMIT 1`).get(url, mode, exceptId));
  }

  schedule(id: string, mode: Schedule["mode"]): void {
    // Starting an existing watch is idempotent. It must never pull the next check forward.
    this.db.prepare(`INSERT OR IGNORE INTO monitor_schedules (monitor_id, mode, next_check_at)
      VALUES (?, ?, ?)`).run(id, mode, new Date().toISOString());
  }

  pause(id: string): void {
    this.db.prepare("DELETE FROM monitor_schedules WHERE monitor_id = ?").run(id);
  }

  dueMonitorIds(mode: Schedule["mode"], now: string): string[] {
    const rows = this.db.prepare(`SELECT monitor_id FROM monitor_schedules
      WHERE mode = ? AND next_check_at <= ? ORDER BY next_check_at LIMIT 10`).all(mode, now);
    return rows.map(row => String(row.monitor_id));
  }

  claimDueCheck(id: string, mode: Schedule["mode"], now: string, next: string): boolean {
    // Advance before I/O. Missed intervals are skipped after restarts or delays.
    const result = this.db.prepare(`UPDATE monitor_schedules
      SET last_attempt_at = ?, next_check_at = ?, last_error = 'Check interrupted before a response'
      WHERE monitor_id = ? AND mode = ? AND next_check_at <= ?`).run(now, next, id, mode, now);
    return result.changes === 1;
  }

  finishAttempt(id: string, startedAt: string, error: string | null): void {
    this.db.prepare(`UPDATE monitor_schedules SET last_error = ?
      WHERE monitor_id = ? AND last_attempt_at = ?`).run(error, id, startedAt);
  }

  deleteMonitor(id: string): boolean {
    const res = this.db.prepare("DELETE FROM monitors WHERE id = ?").run(id);
    return Number(res.changes) > 0;
  }

  recordCheck(input: {
    monitor_id: string;
    status: CheckStatus;
    http_status: number | null;
    latency_ms: number;
    final_url: string | null;
    title: string | null;
    error_summary: string | null;
    tier: string | null;
    raw_excerpt: string | null;
  }): CheckRecord {
    const id = makeId("chk");
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO checks (id, monitor_id, status, http_status, latency_ms, final_url, title, error_summary, tier, raw_excerpt, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.monitor_id,
        input.status,
        input.http_status,
        Math.round(input.latency_ms),
        input.final_url,
        input.title,
        input.error_summary,
        input.tier,
        input.raw_excerpt,
        now,
      );

    this.db
      .prepare(
        `UPDATE monitors
         SET last_checked_at = ?, last_status = ?, last_http_status = ?, last_latency_ms = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(now, input.status, input.http_status, Math.round(input.latency_ms), now, input.monitor_id);

    const row = this.db.prepare("SELECT * FROM checks WHERE id = ?").get(id) as unknown as CheckRow;
    return this.mapCheck(row);
  }

  findActiveIncidentByFingerprint(fingerprint: string): IncidentRecord | null {
    const row = this.db
      .prepare(
        `SELECT * FROM incidents
         WHERE fingerprint = ? AND status IN ('open', 'acknowledged')
         ORDER BY created_at DESC LIMIT 1`,
      )
      .get(fingerprint) as unknown as IncidentRow | undefined;
    return row ? this.mapIncident(row) : null;
  }

  openOrDeduplicateIncident(input: {
    monitor_id?: string | null;
    url: string;
    title?: string;
    symptom?: string;
    severity?: IncidentSeverity;
    triage_state?: TriageState;
    forceNew?: boolean;
    failedCheck?: CheckRecord;
  }): { incident: IncidentRecord; deduplicated: boolean } {
    // A probe is persisted just before incident creation. Keep its timestamp
    // and verdict with the event even after it leaves the recent checks window.
    const c = input.failedCheck;
    const evidence = c ? { probe: { id:c.id, monitor_id:c.monitor_id, checked_at:c.checked_at,
      status:c.status, http_status:c.http_status, latency_ms:c.latency_ms, error_summary:c.error_summary } } : {};
    const cleanUrl = normalizeTargetUrl(input.url);
    const fingerprint = buildIncidentFingerprint(cleanUrl);
    const now = new Date().toISOString();

    if (!input.forceNew) {
      const existing = this.findActiveIncidentByFingerprint(fingerprint);
      if (existing) {
        const severityOrder: Record<IncidentSeverity, number> = {
          SEV1: 1,
          SEV2: 2,
          SEV3: 3,
          SEV4: 4,
        };
        const nextSeverity =
          input.severity && severityOrder[input.severity] < severityOrder[existing.severity]
            ? input.severity
            : existing.severity;

        this.db
          .prepare(
            `UPDATE incidents
             SET occurrence_count = occurrence_count + 1,
                 last_seen_at = ?,
                 severity = ?,
                 symptom = CASE WHEN ? != '' THEN ? ELSE symptom END,
                 triage_state = COALESCE(?, triage_state),
                 updated_at = ?
             WHERE id = ?`,
          )
          .run(
            now,
            nextSeverity,
            input.symptom?.trim() ?? "",
            input.symptom?.trim() ?? "",
            input.triage_state ?? null,
            now,
            existing.id,
          );

        const updated = this.getIncident(existing.id)!;
        this.appendIncidentEvent({
          incident_id: updated.id,
          stage: "dedup",
          kind: "warning",
          title: `Recurrence #${updated.occurrence_count} deduplicated into active incident`,
          detail: input.symptom?.trim() || `Repeated failure signal on ${fingerprint}`,
          data: { occurrence_count: updated.occurrence_count, fingerprint, ...evidence },
        });
        return { incident: updated, deduplicated: true };
      }
    }

    const id = makeId("inc");
    const hostname = new URL(cleanUrl).hostname;
    const title = input.title?.trim() || `Incident on ${hostname}`;
    const symptom = input.symptom?.trim() || "Degradation or availability anomaly detected";
    const severity = input.severity ?? "SEV2";
    const triageState = input.triage_state ?? "pending";

    this.db
      .prepare(
        `INSERT INTO incidents (
           id, monitor_id, fingerprint, url, title, symptom, severity, status, triage_state,
           occurrence_count, first_seen_at, last_seen_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, 1, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.monitor_id ?? null,
        fingerprint,
        cleanUrl,
        title,
        symptom,
        severity,
        triageState,
        now,
        now,
        now,
        now,
      );

    const created = this.getIncident(id)!;
    this.appendIncidentEvent({
      incident_id: id,
      stage: "incident",
      kind: "status",
      title: `Incident opened (${severity})`,
      detail: symptom,
      data: { url: cleanUrl, fingerprint, severity, ...evidence },
    });
    return { incident: created, deduplicated: false };
  }

  getIncident(id: string): IncidentRecord | null {
    const row = this.db.prepare("SELECT * FROM incidents WHERE id = ?").get(id) as unknown as IncidentRow | undefined;
    return row ? this.mapIncident(row) : null;
  }

  getIncidentDetail(id: string): IncidentDetail | null {
    const incident = this.getIncident(id);
    if (!incident) return null;
    const events = this.listIncidentEvents(id);
    return { ...incident, events };
  }

  listIncidents(statusFilter?: string, limit = 100): IncidentRecord[] {
    let rows: IncidentRow[];
    if (statusFilter === "active") {
      rows = this.db
        .prepare(
          `SELECT * FROM incidents
           WHERE status IN ('open', 'acknowledged')
           ORDER BY updated_at DESC LIMIT ?`,
        )
        .all(limit) as unknown as IncidentRow[];
    } else if (statusFilter === "open" || statusFilter === "acknowledged" || statusFilter === "resolved") {
      rows = this.db
        .prepare("SELECT * FROM incidents WHERE status = ? ORDER BY updated_at DESC LIMIT ?")
        .all(statusFilter, limit) as unknown as IncidentRow[];
    } else {
      rows = this.db
        .prepare("SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?")
        .all(limit) as unknown as IncidentRow[];
    }
    return rows.map((row) => this.mapIncident(row));
  }

  listIncidentEvents(incidentId: string): IncidentEventRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM incident_events WHERE incident_id = ? ORDER BY id ASC")
      .all(incidentId) as unknown as IncidentEventRow[];
    return rows.map((r) => this.mapEvent(r));
  }

  appendIncidentEvent(input: {
    incident_id: string;
    stage: string;
    kind: EventKind;
    title: string;
    detail?: string;
    data?: Record<string, unknown> | null;
  }): IncidentEventRecord {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `INSERT INTO incident_events (incident_id, stage, kind, title, detail, data_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.incident_id,
        input.stage,
        input.kind,
        input.title,
        input.detail ?? "",
        input.data ? JSON.stringify(input.data) : null,
        now,
      );
    const id = Number(res.lastInsertRowid);
    const row = this.db.prepare("SELECT * FROM incident_events WHERE id = ?").get(id) as unknown as IncidentEventRow;
    return this.mapEvent(row);
  }

  updateIncidentTriage(
    id: string,
    patch: {
      triage_state?: TriageState;
      severity?: IncidentSeverity;
      title?: string;
      vision?: VisionScrapeEvidence | null;
      screenshot?: RenderScreenshotEvidence | null;
      sandbox?: SandboxDiagnosticEvidence | null;
      hn?: HnCorrelationEvidence | null;
      rca?: RcaSynthesis | null;
      alert?: AlertDispatchResult | null;
    },
  ): IncidentRecord | null {
    const existing = this.getIncident(id);
    if (!existing) return null;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE incidents
         SET triage_state = ?,
             severity = ?,
             title = ?,
             vision_json = ?,
             screenshot_json = ?,
             sandbox_json = ?,
             hn_json = ?,
             rca_json = ?,
             alert_json = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.triage_state ?? existing.triage_state,
        patch.severity ?? existing.severity,
        patch.title ?? existing.title,
        patch.vision !== undefined
          ? patch.vision
            ? JSON.stringify(patch.vision)
            : null
          : existing.vision
            ? JSON.stringify(existing.vision)
            : null,
        patch.screenshot !== undefined
          ? patch.screenshot
            ? JSON.stringify(patch.screenshot)
            : null
          : existing.screenshot
            ? JSON.stringify(existing.screenshot)
            : null,
        patch.sandbox !== undefined
          ? patch.sandbox
            ? JSON.stringify(patch.sandbox)
            : null
          : existing.sandbox
            ? JSON.stringify(existing.sandbox)
            : null,
        patch.hn !== undefined
          ? patch.hn
            ? JSON.stringify(patch.hn)
            : null
          : existing.hn
            ? JSON.stringify(existing.hn)
            : null,
        patch.rca !== undefined
          ? patch.rca
            ? JSON.stringify(patch.rca)
            : null
          : existing.rca
            ? JSON.stringify(existing.rca)
            : null,
        patch.alert !== undefined
          ? patch.alert
            ? JSON.stringify(patch.alert)
            : null
          : existing.alert
            ? JSON.stringify(existing.alert)
            : null,
        now,
        id,
      );

    return this.getIncident(id);
  }

  patchIncidentLifecycle(
    id: string,
    patch: {
      action?: "acknowledge" | "resolve" | "reopen";
      severity?: IncidentSeverity;
      note?: string;
      author?: string;
    },
  ): IncidentDetail | null {
    const existing = this.getIncident(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    let status: IncidentStatus = existing.status;
    let ackAt = existing.acknowledged_at;
    let resAt = existing.resolved_at;
    const severity: IncidentSeverity = patch.severity ?? existing.severity;

    if (patch.action === "acknowledge") {
      status = "acknowledged";
      ackAt = ackAt ?? now;
    } else if (patch.action === "resolve") {
      status = "resolved";
      ackAt = ackAt ?? now;
      resAt = now;
    } else if (patch.action === "reopen") {
      status = "open";
      resAt = null;
    }

    this.db
      .prepare(
        `UPDATE incidents
         SET status = ?, severity = ?, acknowledged_at = ?, resolved_at = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(status, severity, ackAt, resAt, now, id);

    const author = patch.author?.trim() || "on-call";

    if (patch.action) {
      const actionLabels: Record<NonNullable<typeof patch.action>, string> = {
        acknowledge: `Incident acknowledged by ${author}`,
        resolve: `Incident resolved by ${author}`,
        reopen: `Incident reopened by ${author}`,
      };
      this.appendIncidentEvent({
        incident_id: id,
        stage: "lifecycle",
        kind: "status",
        title: actionLabels[patch.action],
        detail: patch.note?.trim() || `Status changed to ${status.toUpperCase()}`,
        data: { status, author },
      });
    } else if (patch.severity && patch.severity !== existing.severity) {
      this.appendIncidentEvent({
        incident_id: id,
        stage: "lifecycle",
        kind: "status",
        title: `Severity updated from ${existing.severity} to ${severity}`,
        detail: `Updated by ${author}`,
        data: { previous: existing.severity, severity, author },
      });
    }

    if (patch.note?.trim() && !patch.action) {
      this.appendIncidentEvent({
        incident_id: id,
        stage: "operator",
        kind: "note",
        title: `Note from ${author}`,
        detail: patch.note.trim(),
        data: { author },
      });
    }

    return this.getIncidentDetail(id);
  }

  getOverviewMetrics(runtime: {
    mode: "live" | "demo";
    model: string;
    alertsConfigured: boolean;
  }): OverviewMetrics {
    const monitorRows = this.db
      .prepare("SELECT id, url, last_status FROM monitors")
      .all() as unknown as Array<{ id: string; url: string; last_status: MonitorStatus }>;
    const activeSevMaps = this.getActiveIncidentSeverityMaps();

    let monitorsHealthy = 0;
    let monitorsDegraded = 0;
    let monitorsDown = 0;
    let monitorsUnknown = 0;
    for (const row of monitorRows) {
      const activeSev = this.resolveActiveSeverityForMonitor(row, activeSevMaps);
      const status = effectiveMonitorStatus(row.last_status, activeSev);
      if (status === "healthy") monitorsHealthy++;
      else if (status === "degraded") monitorsDegraded++;
      else if (status === "down") monitorsDown++;
      else monitorsUnknown++;
    }

    const monStats = {
      total: monitorRows.length,
      healthy: monitorsHealthy,
      degraded: monitorsDegraded,
      down: monitorsDown,
      unknown: monitorsUnknown,
    };

    const incStats = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) as open_count,
           SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) as ack_count,
           SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) as resolved_count
         FROM incidents`,
      )
      .get() as {
      open_count: number | null;
      ack_count: number | null;
      resolved_count: number | null;
    };

    const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const checkStats = this.db
      .prepare(
        `SELECT COUNT(*) as total,
                SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END) as healthy
         FROM checks
         WHERE checked_at >= ?`,
      )
      .get(since24h) as { total: number; healthy: number | null };

    const resolvedRows = this.db
      .prepare(
        `SELECT created_at, resolved_at FROM incidents
         WHERE status = 'resolved' AND resolved_at IS NOT NULL`,
      )
      .all() as unknown as Array<{ created_at: string; resolved_at: string }>;

    let mttrSeconds: number | null = null;
    if (resolvedRows.length > 0) {
      let sumSec = 0;
      let valid = 0;
      for (const r of resolvedRows) {
        const diff = (Date.parse(r.resolved_at) - Date.parse(r.created_at)) / 1000;
        if (Number.isFinite(diff) && diff >= 0) {
          sumSec += diff;
          valid++;
        }
      }
      if (valid > 0) {
        mttrSeconds = Math.round(sumSec / valid);
      }
    }

    const openCount = incStats.open_count ?? 0;
    const ackCount = incStats.ack_count ?? 0;
    const resolvedCount = incStats.resolved_count ?? 0;

    return {
      monitors_total: monStats.total,
      monitors_healthy: monStats.healthy ?? 0,
      monitors_degraded: monStats.degraded ?? 0,
      monitors_down: monStats.down ?? 0,
      monitors_unknown: monStats.unknown ?? 0,
      active_incidents: openCount + ackCount,
      open_incidents: openCount,
      acknowledged_incidents: ackCount,
      resolved_incidents: resolvedCount,
      uptime_24h_pct:
        checkStats.total > 0
          ? Number((((checkStats.healthy ?? 0) / checkStats.total) * 100).toFixed(2))
          : null,
      checks_24h: checkStats.total,
      mttr_seconds: mttrSeconds,
      mode: runtime.mode,
      model: runtime.model,
      alerts_configured: runtime.alertsConfigured,
    };
  }
}
