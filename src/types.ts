export type MonitorStatus = "unknown" | "healthy" | "degraded" | "down";
export type CheckStatus = "healthy" | "degraded" | "down";
export type IncidentSeverity = "SEV1" | "SEV2" | "SEV3" | "SEV4";
export type IncidentStatus = "open" | "acknowledged" | "resolved";
export type TriageState = "pending" | "running" | "completed" | "failed";
export type EventKind = "info" | "step" | "evidence" | "warning" | "error" | "note" | "status";

export interface MonitorRecord {
  id: string;
  name: string;
  url: string;
  expected_status: number;
  expected_text: string | null;
  sla_ms: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  last_checked_at: string | null;
  last_status: MonitorStatus;
  last_http_status: number | null;
  last_latency_ms: number | null;
}

export interface CheckRecord {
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

export interface MonitorWithChecks extends MonitorRecord {
  recent_checks: CheckRecord[];
  uptime_24h_pct: number | null;
}

export interface VisionScrapeEvidence {
  url: string;
  final_url: string;
  status_code: number;
  content_type: string | null;
  tier: string;
  cache_state?: string | null;
  title: string | null;
  latency_ms: number;
  markdown_excerpt: string;
  text_excerpt: string;
  html_excerpt: string;
  warnings: string[];
  error?: string;
}

export interface RenderScreenshotEvidence {
  screenshot_id: string | null;
  url: string;
  final_url: string | null;
  status_code: number | null;
  width: number | null;
  height: number | null;
  format: string;
  artifact_id: string | null;
  artifact_url: string | null;
  expires_at: string | null;
  timing_ms: number;
  error?: string;
}

export interface SandboxDiagnosticEvidence {
  sandbox_id: string | null;
  template: string;
  exit_code: number | null;
  duration_ms: number;
  cleaned_up: boolean;
  fingerprint: string;
  classification: string;
  http_status: number | null;
  sla_breach_ratio: number | null;
  json_valid: boolean | null;
  json_error_keys: string[];
  trace_ids: string[];
  detected_clues: string[];
  reproduction_commands: string[];
  stdout_excerpt: string;
  stderr_excerpt: string;
  error?: string;
}

export interface HnStoryHit {
  id: string;
  title: string;
  url: string | null;
  hn_url: string;
  author: string | null;
  points: number;
  comments: number;
  created_at: string;
  age_minutes: number;
  matched_keywords: string[];
}

export interface HnCorrelationEvidence {
  query: string;
  level: "high" | "medium" | "low" | "none";
  total_scanned: number;
  matched_count: number;
  summary: string;
  stories: HnStoryHit[];
  timing_ms: number;
  error?: string;
}

export interface RcaSynthesis {
  severity: IncidentSeverity;
  summary: string;
  probable_root_cause: string;
  impact: string;
  timeline: string[];
  remediation_steps: Array<{
    title: string;
    detail: string;
    command?: string;
  }>;
  reproduction_commands: string[];
  prevention_actions: string[];
  model: string;
  generated_at: string;
  fallback_used?: boolean;
}

export interface AlertDispatchResult {
  configured: boolean;
  delivered: boolean;
  channels: Array<{
    channel: string;
    ok: boolean;
    detail: string;
  }>;
  dispatched_at: string;
}

export interface IncidentRecord {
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
  vision: VisionScrapeEvidence | null;
  screenshot: RenderScreenshotEvidence | null;
  sandbox: SandboxDiagnosticEvidence | null;
  hn: HnCorrelationEvidence | null;
  rca: RcaSynthesis | null;
  alert: AlertDispatchResult | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentEventRecord {
  id: number;
  incident_id: string;
  stage: string;
  kind: EventKind;
  title: string;
  detail: string;
  data: Record<string, unknown> | null;
  created_at: string;
}

export interface IncidentDetail extends IncidentRecord {
  events: IncidentEventRecord[];
}

export interface OverviewMetrics {
  monitors_total: number;
  monitors_healthy: number;
  monitors_degraded: number;
  monitors_down: number;
  monitors_unknown: number;
  active_incidents: number;
  open_incidents: number;
  acknowledged_incidents: number;
  resolved_incidents: number;
  uptime_24h_pct: number | null;
  checks_24h: number;
  mttr_seconds: number | null;
  mode: "live" | "demo";
  model: string;
  alerts_configured: boolean;
}

export interface TriageStageProgress {
  stage: "vision" | "render" | "sandbox" | "hn" | "rca" | "alert" | "complete";
  status: "running" | "ok" | "warn" | "error";
  incident_id: string;
  title: string;
  detail: string;
  data?: Record<string, unknown>;
  created_at: string;
}

export interface RoutineRunResult {
  run_id: string;
  routine: string;
  status: string;
  url: string;
  created_at: string;
}

export interface HealthEvaluation {
  status: CheckStatus;
  reasons: string[];
  severityHint: IncidentSeverity;
}
