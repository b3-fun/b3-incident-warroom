import type {
  HealthEvaluation,
  HnCorrelationEvidence,
  HnStoryHit,
  IncidentEventRecord,
  IncidentRecord,
  IncidentSeverity,
  RcaSynthesis,
  SandboxDiagnosticEvidence,
  VisionScrapeEvidence,
} from "./types.ts";

const OUTAGE_KEYWORD_PATTERNS: Array<{ keyword: string; pattern: RegExp }> = [
  "outage",
  "down",
  "degraded",
  "502",
  "503",
  "504",
  "500",
  "incident",
  "disruption",
  "unreachable",
  "bgp",
  "dns",
  "latency",
  "timeout",
  "elevated errors",
  "status page",
  "offline",
].map((keyword) => ({
  keyword,
  pattern: new RegExp(`\\b${keyword.replace(/\s+/g, "\\s+")}\\b`, "i"),
}));

const KNOWN_PROVIDERS: Array<{ match: RegExp; name: string }> = [
  { match: /cloudflare|cf-ray|error\s*52[0-6]/i, name: "Cloudflare" },
  { match: /amazonaws|cloudfront|aws|x-amzn/i, name: "AWS" },
  { match: /github/i, name: "GitHub" },
  { match: /vercel/i, name: "Vercel" },
  { match: /fastly/i, name: "Fastly" },
  { match: /stripe/i, name: "Stripe" },
  { match: /openai/i, name: "OpenAI" },
  { match: /anthropic/i, name: "Anthropic" },
  { match: /google|gcp|firebase/i, name: "Google Cloud" },
  { match: /azure|microsoft/i, name: "Azure" },
  { match: /supabase/i, name: "Supabase" },
  { match: /fly\.io|fly-request-id/i, name: "Fly.io" },
  { match: /netlify/i, name: "Netlify" },
  { match: /datadog/i, name: "Datadog" },
];

export function normalizeTargetUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Target URL is required.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL: ${trimmed}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Only http:// and https:// URLs are supported (got ${parsed.protocol}).`);
  }
  return parsed.toString();
}

export function buildIncidentFingerprint(rawUrl: string): string {
  const parsed = new URL(normalizeTargetUrl(rawUrl));
  const cleanPath = parsed.pathname.replace(/\/+$/, "") || "/";
  return `${parsed.hostname.toLowerCase()}${cleanPath === "/" ? "" : cleanPath}`;
}

export function evaluateCheckHealth(input: {
  status_code: number;
  expected_status: number;
  expected_text?: string | null;
  latency_ms: number;
  sla_ms: number;
  body: string;
}): HealthEvaluation {
  const reasons: string[] = [];
  let status: HealthEvaluation["status"] = "healthy";
  let severityHint: IncidentSeverity = "SEV4";

  if (input.status_code === 0 || input.status_code >= 500) {
    status = "down";
    severityHint = "SEV1";
    reasons.push(
      input.status_code === 0
        ? "Target returned no HTTP response (network or origin failure)"
        : `HTTP ${input.status_code} server error (expected ${input.expected_status})`,
    );
  } else if (input.status_code !== input.expected_status) {
    status = input.status_code >= 400 ? "down" : "degraded";
    severityHint = input.status_code >= 400 ? "SEV2" : "SEV3";
    reasons.push(`HTTP ${input.status_code} mismatched expected status ${input.expected_status}`);
  }

  if (input.expected_text && input.expected_text.trim().length > 0) {
    const needle = input.expected_text.trim();
    if (!input.body.toLowerCase().includes(needle.toLowerCase())) {
      if (status !== "down") {
        status = "degraded";
        severityHint = "SEV2";
      }
      reasons.push(`Expected text "${needle}" was absent from response body`);
    }
  }

  if (input.sla_ms > 0 && input.latency_ms > input.sla_ms) {
    const ratio = input.latency_ms / input.sla_ms;
    if (status === "healthy") {
      status = "degraded";
      severityHint = ratio >= 2.5 ? "SEV2" : "SEV3";
    }
    reasons.push(
      `Latency ${Math.round(input.latency_ms)}ms exceeded SLA budget ${input.sla_ms}ms (${ratio.toFixed(1)}x)`,
    );
  }

  if (reasons.length === 0) {
    reasons.push(`HTTP ${input.status_code} in ${Math.round(input.latency_ms)}ms within ${input.sla_ms}ms SLA`);
  }

  return { status, reasons, severityHint };
}

export interface DiagnosticPayloadInput {
  url: string;
  status_code: number | null;
  content_type: string | null;
  latency_ms: number | null;
  sla_ms: number | null;
  body: string;
  html?: string;
}

export interface DeterministicDiagnosticResult {
  fingerprint: string;
  classification: string;
  http_status: number | null;
  sla_breach_ratio: number | null;
  json_valid: boolean | null;
  json_error_keys: string[];
  trace_ids: string[];
  detected_clues: string[];
  reproduction_commands: string[];
}

export function analyzeCapturedPayload(input: DiagnosticPayloadInput): DeterministicDiagnosticResult {
  const combined = `${input.html ?? ""}\n${input.body ?? ""}`;
  const lower = combined.toLowerCase();
  const status = input.status_code ?? 0;

  let host = "target";
  let port = "443";
  let isHttps = true;
  try {
    const u = new URL(input.url);
    host = u.hostname;
    isHttps = u.protocol === "https:";
    port = u.port || (isHttps ? "443" : "80");
  } catch {
    // Keep defaults if URL is partial
  }

  const traceIds = new Set<string>();
  const tracePatterns: Array<[string, RegExp]> = [
    ["cf-ray", /(?:cloudflare\s+ray\s+id|cf-ray)\s*[:=#]?\s*([a-f0-9]{10,24}(?:-[a-z]{3})?)/gi],
    ["request-id", /(?:x-request-id|request[_-]?id|x-amzn-requestid|trace[_-]?id)\s*[:=#]?\s*([a-z0-9._-]{8,64})/gi],
    ["error-code", /\b(ERR_[A-Z0-9_]{3,32}|52[0-6]|50[0-4])\b/g],
  ];

  for (const [label, regex] of tracePatterns) {
    for (const match of combined.matchAll(regex)) {
      if (match[1]) {
        traceIds.add(`${label}:${match[1]}`);
      }
      if (traceIds.size >= 8) break;
    }
  }

  const clues: string[] = [];
  let fingerprint = "healthy";
  let classification = "No active failure fingerprint detected";

  const isCloudflareEdge =
    /cloudflare|cf-ray|error\s+52[0-6]|bad gateway.*cloudflare/i.test(combined);
  const isAwsEdge =
    /cloudfront|awselb|x-amzn|amazon web services|api gateway/i.test(combined);
  const isNginxOrEnvoy =
    /nginx|openresty|envoy|caddy|502 bad gateway|504 gateway time-?out/i.test(combined);

  let jsonValid: boolean | null = null;
  const jsonErrorKeys: string[] = [];
  const trimmedBody = (input.body ?? "").trim();
  const looksJson =
    (input.content_type ?? "").toLowerCase().includes("json") ||
    trimmedBody.startsWith("{") ||
    trimmedBody.startsWith("[");

  if (looksJson && trimmedBody.length > 0) {
    try {
      const parsed: unknown = JSON.parse(trimmedBody);
      jsonValid = true;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        for (const key of ["error", "errors", "code", "detail", "message", "status"]) {
          if (key in obj && obj[key] !== null && obj[key] !== undefined && obj[key] !== "ok") {
            jsonErrorKeys.push(`${key}=${String(obj[key]).slice(0, 80)}`);
          }
        }
      }
    } catch {
      jsonValid = false;
      clues.push("Response declared or resembled JSON but failed strict JSON.parse validation");
    }
  }

  const slaBreachRatio =
    input.sla_ms && input.sla_ms > 0 && input.latency_ms !== null
      ? Number((input.latency_ms / input.sla_ms).toFixed(2))
      : null;

  if (status === 429 || /rate limit|too many requests|retry-after/i.test(lower)) {
    fingerprint = "rate_limited";
    classification = "Upstream rate limit or quota exhaustion (HTTP 429)";
    clues.push("Rate-limiting indicators detected in status or payload");
  } else if (status === 401 || status === 403) {
    fingerprint = "auth_gate";
    classification = `Access or authentication gate failure (HTTP ${status})`;
    clues.push(`Endpoint rejected request with HTTP ${status}`);
  } else if ((status >= 500 || status === 0) && (isCloudflareEdge || isAwsEdge)) {
    fingerprint = "provider_edge";
    classification = isCloudflareEdge
      ? `Edge proxy failure between Cloudflare and origin (HTTP ${status || "network"})`
      : `Cloud edge / gateway failure on AWS perimeter (HTTP ${status || "network"})`;
    clues.push(isCloudflareEdge ? "Cloudflare edge error signature found" : "AWS edge/gateway error signature found");
  } else if (status >= 500 || status === 0) {
    fingerprint = "origin_5xx";
    classification = isNginxOrEnvoy
      ? `Reverse proxy or upstream gateway failure (HTTP ${status || "network"})`
      : `Origin server failure (HTTP ${status || "network"})`;
    if (isNginxOrEnvoy) clues.push("Reverse-proxy error page detected (Nginx/Envoy/Gateway)");
  } else if (jsonValid === false) {
    fingerprint = "json_contract";
    classification = "Malformed JSON API contract payload";
  } else if (status >= 400) {
    fingerprint = "http_error";
    classification = `Client or routing error (HTTP ${status})`;
  } else if (trimmedBody.length < 32 && (input.html ?? "").length > 200) {
    fingerprint = "blank_render";
    classification = "Possible client-side hydration crash or empty DOM shell";
    clues.push("HTML document returned almost no visible text content");
  } else if (slaBreachRatio !== null && slaBreachRatio > 1) {
    fingerprint = "sla_latency";
    classification = `SLA latency degradation (${slaBreachRatio}x over budget)`;
    clues.push(`Observed latency exceeded SLA threshold by ${slaBreachRatio}x`);
  }

  if (/maintenance|scheduled downtime|temporarily unavailable/i.test(lower)) {
    clues.push("Maintenance or temporary unavailability notice present in response body");
  }
  if (/certificate|ssl|tls|handshake/i.test(lower)) {
    clues.push("TLS/certificate error string referenced in payload");
  }
  if (/database|postgres|redis|connection pool|timeout/i.test(lower)) {
    clues.push("Backend dependency or timeout string referenced in error text");
  }
  if (jsonErrorKeys.length > 0) {
    clues.push(`Structured JSON error keys: ${jsonErrorKeys.join(", ")}`);
  }

  const safeUrl = input.url.replace(/'/g, "'\\''");
  const reproductionCommands = [
    `curl -iSsv --max-time 15 -w '\\nhttp=%{http_code} dns=%{time_namelookup}s tls=%{time_appconnect}s ttfb=%{time_starttransfer}s total=%{time_total}s\\n' '${safeUrl}'`,
    ...(isHttps
      ? [`echo | openssl s_client -servername ${host} -connect ${host}:${port} 2>/dev/null | openssl x509 -noout -dates -subject -issuer`]
      : []),
    `dig +short A ${host} && dig +short AAAA ${host}`,
  ];

  return {
    fingerprint,
    classification,
    http_status: input.status_code,
    sla_breach_ratio: slaBreachRatio,
    json_valid: jsonValid,
    json_error_keys: jsonErrorKeys,
    trace_ids: [...traceIds],
    detected_clues: clues,
    reproduction_commands: reproductionCommands,
  };
}

/**
 * Deterministic diagnostic script executed inside an ephemeral B3IQ Firecracker microVM (`probe`).
 * Reads captured scrape telemetry JSON on stdin (works even under `egress: deny` without external deps)
 * and emits structured JSON forensics on stdout.
 */
export function buildSandboxProbeScript(): string {
  return `
const fs = require("node:fs");
const raw = fs.readFileSync(0, "utf8");
const input = JSON.parse(raw || "{}");
const combined = String(input.html || "") + "\\n" + String(input.body || "");
const lower = combined.toLowerCase();
const status = Number(input.status_code || 0);
let host = "target", port = "443", isHttps = true;
try {
  const u = new URL(String(input.url || ""));
  host = u.hostname;
  isHttps = u.protocol === "https:";
  port = u.port || (isHttps ? "443" : "80");
} catch {}

const traceIds = new Set();
const patterns = [
  ["cf-ray", /(?:cloudflare\\s+ray\\s+id|cf-ray)\\s*[:=#]?\\s*([a-f0-9]{10,24}(?:-[a-z]{3})?)/gi],
  ["request-id", /(?:x-request-id|request[_-]?id|x-amzn-requestid|trace[_-]?id)\\s*[:=#]?\\s*([a-z0-9._-]{8,64})/gi],
  ["error-code", /\\b(ERR_[A-Z0-9_]{3,32}|52[0-6]|50[0-4])\\b/g]
];
for (const [label, re] of patterns) {
  for (const m of combined.matchAll(re)) {
    if (m[1]) traceIds.add(label + ":" + m[1]);
    if (traceIds.size >= 8) break;
  }
}

const clues = [];
let jsonValid = null;
const jsonErrorKeys = [];
const trimmed = String(input.body || "").trim();
const looksJson = String(input.content_type || "").toLowerCase().includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[");
if (looksJson && trimmed.length > 0) {
  try {
    const parsed = JSON.parse(trimmed);
    jsonValid = true;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const k of ["error", "errors", "code", "detail", "message", "status"]) {
        if (k in parsed && parsed[k] != null && parsed[k] !== "ok") {
          jsonErrorKeys.push(k + "=" + String(parsed[k]).slice(0, 80));
        }
      }
    }
  } catch {
    jsonValid = false;
    clues.push("Response declared or resembled JSON but failed strict JSON.parse validation");
  }
}

const isCf = /cloudflare|cf-ray|error\\s+52[0-6]/i.test(combined);
const isAws = /cloudfront|awselb|x-amzn|amazon web services|api gateway/i.test(combined);
const isProxy = /nginx|openresty|envoy|caddy|502 bad gateway|504 gateway time-?out/i.test(combined);
const slaRatio = input.sla_ms > 0 && typeof input.latency_ms === "number" ? Number((input.latency_ms / input.sla_ms).toFixed(2)) : null;

let fingerprint = "healthy";
let classification = "No active failure fingerprint detected";
if (status === 429 || /rate limit|too many requests/i.test(lower)) {
  fingerprint = "rate_limited";
  classification = "Upstream rate limit or quota exhaustion (HTTP 429)";
  clues.push("Rate-limiting indicators detected in status or payload");
} else if (status === 401 || status === 403) {
  fingerprint = "auth_gate";
  classification = "Access or authentication gate failure (HTTP " + status + ")";
  clues.push("Endpoint rejected request with HTTP " + status);
} else if ((status >= 500 || status === 0) && (isCf || isAws)) {
  fingerprint = "provider_edge";
  classification = isCf ? "Edge proxy failure between Cloudflare and origin (HTTP " + (status || "network") + ")" : "Cloud edge / gateway failure on AWS perimeter (HTTP " + (status || "network") + ")";
  clues.push(isCf ? "Cloudflare edge error signature found" : "AWS edge/gateway error signature found");
} else if (status >= 500 || status === 0) {
  fingerprint = "origin_5xx";
  classification = isProxy ? "Reverse proxy or upstream gateway failure (HTTP " + (status || "network") + ")" : "Origin server failure (HTTP " + (status || "network") + ")";
  if (isProxy) clues.push("Reverse-proxy error page detected (Nginx/Envoy/Gateway)");
} else if (jsonValid === false) {
  fingerprint = "json_contract";
  classification = "Malformed JSON API contract payload";
} else if (status >= 400) {
  fingerprint = "http_error";
  classification = "Client or routing error (HTTP " + status + ")";
} else if (trimmed.length < 32 && String(input.html || "").length > 200) {
  fingerprint = "blank_render";
  classification = "Possible client-side hydration crash or empty DOM shell";
  clues.push("HTML document returned almost no visible text content");
} else if (slaRatio !== null && slaRatio > 1) {
  fingerprint = "sla_latency";
  classification = "SLA latency degradation (" + slaRatio + "x over budget)";
  clues.push("Observed latency exceeded SLA threshold by " + slaRatio + "x");
}

if (/maintenance|scheduled downtime|temporarily unavailable/i.test(lower)) clues.push("Maintenance notice detected");
if (/certificate|ssl|tls|handshake/i.test(lower)) clues.push("TLS/certificate error string present");
if (/database|postgres|redis|connection pool|timeout/i.test(lower)) clues.push("Backend dependency/timeout indicator present");
if (jsonErrorKeys.length > 0) clues.push("Structured JSON error keys: " + jsonErrorKeys.join(", "));

const safeUrl = String(input.url || "").replace(/'/g, "'\\\\''");
const cmds = [
  "curl -iSsv --max-time 15 -w '\\\\nhttp=%{http_code} dns=%{time_namelookup}s tls=%{time_appconnect}s ttfb=%{time_starttransfer}s total=%{time_total}s\\\\n' '" + safeUrl + "'",
  ...(isHttps ? ["echo | openssl s_client -servername " + host + " -connect " + host + ":" + port + " 2>/dev/null | openssl x509 -noout -dates -subject -issuer"] : []),
  "dig +short A " + host + " && dig +short AAAA " + host
];

process.stdout.write(JSON.stringify({
  fingerprint,
  classification,
  http_status: status || null,
  sla_breach_ratio: slaRatio,
  json_valid: jsonValid,
  json_error_keys: jsonErrorKeys,
  trace_ids: [...traceIds],
  detected_clues: clues,
  reproduction_commands: cmds
}));
`.trim();
}

export function buildHnOutageQuery(
  url: string,
  scrape: VisionScrapeEvidence | null,
  symptom?: string,
): string {
  const haystack = [
    url,
    scrape?.title ?? "",
    scrape?.markdown_excerpt ?? "",
    symptom ?? "",
  ].join(" ");

  for (const provider of KNOWN_PROVIDERS) {
    if (provider.match.test(haystack)) {
      return `${provider.name} outage down`;
    }
  }

  try {
    const parsed = new URL(url);
    const parts = parsed.hostname.toLowerCase().split(".").filter(Boolean);
    const core =
      parts.length >= 2 ? parts[parts.length - 2] : parts[0] || "cloud";
    const cleaned = core.replace(/^www$/, "") || "cloud";
    return `${cleaned} outage down`;
  } catch {
    return "cloud outage down";
  }
}

export interface RawHnStory {
  id: string;
  title?: string | null;
  url?: string | null;
  hn_url?: string | null;
  author?: string | null;
  points?: number | null;
  comments?: number | null;
  created_at?: string | null;
  created_at_i?: number | null;
  age_minutes?: number | null;
}

export function scoreHnOutageCorrelation(
  query: string,
  stories: RawHnStory[],
  nowMs = Date.now(),
  timingMs = 0,
): HnCorrelationEvidence {
  const matched: HnStoryHit[] = [];
  let maxSignal = 0;

  for (const item of stories) {
    const title = (item.title ?? "").trim();
    if (!title) continue;
    const matchedKeywords = OUTAGE_KEYWORD_PATTERNS.filter(({ pattern }) => pattern.test(title)).map(
      ({ keyword }) => keyword,
    );

    let ageMinutes: number;
    if (typeof item.age_minutes === "number" && Number.isFinite(item.age_minutes)) {
      ageMinutes = Math.max(0, Math.round(item.age_minutes));
    } else if (typeof item.created_at_i === "number" && item.created_at_i > 0) {
      ageMinutes = Math.max(0, Math.round((nowMs / 1000 - item.created_at_i) / 60));
    } else if (item.created_at) {
      const ts = Date.parse(item.created_at);
      ageMinutes = Number.isFinite(ts) ? Math.max(0, Math.round((nowMs - ts) / 60000)) : 9999;
    } else {
      ageMinutes = 9999;
    }

    const points = typeof item.points === "number" ? item.points : 0;
    const comments = typeof item.comments === "number" ? item.comments : 0;

    if (matchedKeywords.length > 0 && ageMinutes <= 24 * 60) {
      let score = 0;
      if (ageMinutes <= 120) score += 3;
      else if (ageMinutes <= 360) score += 2;
      else score += 1;

      if (points >= 100 || comments >= 50) score += 3;
      else if (points >= 25 || comments >= 15) score += 2;
      else score += 1;

      if (matchedKeywords.length >= 2) score += 1;
      if (score > maxSignal) maxSignal = score;

      matched.push({
        id: String(item.id),
        title,
        url: item.url ?? null,
        hn_url: item.hn_url || `https://news.ycombinator.com/item?id=${item.id}`,
        author: item.author ?? null,
        points,
        comments,
        created_at: item.created_at ?? new Date(nowMs - ageMinutes * 60000).toISOString(),
        age_minutes: ageMinutes,
        matched_keywords: matchedKeywords,
      });
    }
  }

  matched.sort((a, b) => b.points + b.comments - (a.points + a.comments));

  let level: HnCorrelationEvidence["level"] = "none";
  if (maxSignal >= 6 || (matched.length >= 2 && maxSignal >= 5)) {
    level = "high";
  } else if (maxSignal >= 4 || matched.length >= 2) {
    level = "medium";
  } else if (matched.length >= 1) {
    level = "low";
  }

  const summary =
    level === "high"
      ? `High broader-outage correlation: ${matched.length} recent Hacker News outage thread(s) with heavy engagement (${matched[0].points} pts, ${matched[0].comments} comments).`
      : level === "medium"
        ? `Moderate broader-outage signal: ${matched.length} recent Hacker News report(s) mention downtime or errors.`
        : level === "low"
          ? `Weak external signal: ${matched.length} low-velocity or older Hacker News mention found.`
          : `No active wider outage detected on Hacker News for "${query}" (${stories.length} recent stories scanned).`;

  return {
    query,
    level,
    total_scanned: stories.length,
    matched_count: matched.length,
    summary,
    stories: matched.slice(0, 6),
    timing_ms: timingMs,
  };
}

function normalizeSeverity(value: unknown, fallback: IncidentSeverity): IncidentSeverity {
  if (typeof value === "string") {
    const upper = value.trim().toUpperCase();
    if (upper === "SEV1" || upper === "SEV2" || upper === "SEV3" || upper === "SEV4") {
      return upper;
    }
  }
  return fallback;
}

function stripJsonFences(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced?.[1]) return fenced[1].trim();
  const firstBrace = trimmed.indexOf("{");
  const lastBrace = trimmed.lastIndexOf("}");
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    return trimmed.slice(firstBrace, lastBrace + 1);
  }
  return trimmed;
}

export function buildFallbackRca(context: {
  url: string;
  title: string;
  symptom: string;
  severityHint: IncidentSeverity;
  model: string;
  vision: VisionScrapeEvidence | null;
  sandbox: SandboxDiagnosticEvidence | null;
  hn: HnCorrelationEvidence | null;
}): RcaSynthesis {
  const status = context.vision?.status_code ?? context.sandbox?.http_status ?? null;
  const fingerprint = context.sandbox?.fingerprint ?? "unknown";
  const hnNote =
    context.hn && context.hn.level !== "none"
      ? `Hacker News correlation is ${context.hn.level.toUpperCase()} (${context.hn.matched_count} thread(s)).`
      : "No corroborating widespread outage detected on Hacker News.";

  const probableRootCause =
    context.sandbox?.classification && context.sandbox.classification !== "No active failure fingerprint detected"
      ? `${context.sandbox.classification}. ${hnNote}`
      : status && status >= 500
        ? `Origin or upstream proxy returned HTTP ${status} for ${context.url}. ${hnNote}`
        : `${context.symptom || "Endpoint degradation observed during automated triage"}. ${hnNote}`;

  const commands = context.sandbox?.reproduction_commands ?? [
    `curl -iSsv --max-time 15 '${context.url.replace(/'/g, "'\\''")}'`,
  ];

  return {
    severity: context.severityHint,
    summary: `Automated multi-primitive triage completed for ${context.url} (${status ? `HTTP ${status}` : "status unavailable"}, fingerprint: ${fingerprint}).`,
    probable_root_cause: probableRootCause,
    impact:
      context.severityHint === "SEV1"
        ? `Customer-facing requests to ${context.url} are failing outright or timing out.`
        : `Requests to ${context.url} are experiencing degraded latency, contract errors, or partial failures.`,
    timeline: [
      `Target ${context.url} entered automated war-room triage (${context.symptom || "manual trigger"}).`,
      context.vision
        ? `Vision scrape observed HTTP ${context.vision.status_code} in ${Math.round(context.vision.latency_ms)}ms (tier: ${context.vision.tier}).`
        : "Vision scrape failed or did not return an HTTP response.",
      context.sandbox
        ? `Isolated sandbox probe (${context.sandbox.sandbox_id ?? "ephemeral"}) classified failure as "${context.sandbox.fingerprint}".`
        : "Sandbox diagnostic probe did not complete.",
      hnNote,
    ],
    remediation_steps: [
      {
        title: "Verify live origin headers, TLS handshake, and DNS resolution",
        detail: "Run the deterministic reproduction probe from an operational host to separate edge vs origin failures.",
        command: commands[0],
      },
      {
        title: "Inspect upstream deployment, error logs, and dependency pool saturation",
        detail:
          context.sandbox?.trace_ids.length
            ? `Filter edge/origin logs by captured trace IDs: ${context.sandbox.trace_ids.join(", ")}.`
            : "Correlate error spikes against recent rollouts, connection pool ceilings, and upstream status dashboards.",
      },
      {
        title: "Mitigate customer blast radius",
        detail:
          context.hn?.level === "high"
            ? "Upstream cloud provider outage is likely active; activate failover route or post customer status update."
            : "Roll back the last risky change, drain unhealthy instances, or raise upstream timeouts/circuit breakers.",
      },
    ],
    reproduction_commands: commands,
    prevention_actions: [
      "Add synthetic content + latency SLA alerts via routines/health-probe.yaml.",
      "Capture structured request/trace IDs on every 5xx response to speed log correlation.",
      "Run chaos/failover drills for edge proxy timeouts and upstream dependency saturation.",
    ],
    model: context.model,
    generated_at: new Date().toISOString(),
    fallback_used: true,
  };
}

export function parseRcaResponse(
  rawContent: string,
  fallbackContext: {
    url: string;
    title: string;
    symptom: string;
    severityHint: IncidentSeverity;
    model: string;
    vision: VisionScrapeEvidence | null;
    sandbox: SandboxDiagnosticEvidence | null;
    hn: HnCorrelationEvidence | null;
  },
): RcaSynthesis {
  const fallback = buildFallbackRca(fallbackContext);
  try {
    const parsed = JSON.parse(stripJsonFences(rawContent)) as Record<string, unknown>;
    const summary = typeof parsed.summary === "string" && parsed.summary.trim() ? parsed.summary.trim() : fallback.summary;
    const probableRootCause =
      typeof parsed.probable_root_cause === "string" && parsed.probable_root_cause.trim()
        ? parsed.probable_root_cause.trim()
        : fallback.probable_root_cause;
    const impact = typeof parsed.impact === "string" && parsed.impact.trim() ? parsed.impact.trim() : fallback.impact;
    const timeline = Array.isArray(parsed.timeline)
      ? parsed.timeline.filter((x): x is string => typeof x === "string" && x.trim().length > 0).slice(0, 10)
      : fallback.timeline;

    const remediationSteps = Array.isArray(parsed.remediation_steps)
      ? parsed.remediation_steps
          .map((item) => {
            if (typeof item === "string") {
              return { title: item, detail: item };
            }
            if (item && typeof item === "object") {
              const obj = item as Record<string, unknown>;
              const title = typeof obj.title === "string" ? obj.title.trim() : "Remediation step";
              const detail = typeof obj.detail === "string" ? obj.detail.trim() : title;
              const command =
                typeof obj.command === "string" && obj.command.trim().length > 0
                  ? obj.command.trim()
                  : undefined;
              return { title, detail, ...(command ? { command } : {}) };
            }
            return null;
          })
          .filter((x): x is NonNullable<typeof x> => x !== null)
          .slice(0, 8)
      : fallback.remediation_steps;

    const reproductionCommands = Array.isArray(parsed.reproduction_commands)
      ? parsed.reproduction_commands
          .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
          .slice(0, 6)
      : fallback.reproduction_commands;

    const preventionActions = Array.isArray(parsed.prevention_actions)
      ? parsed.prevention_actions
          .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
          .slice(0, 6)
      : fallback.prevention_actions;

    return {
      severity: normalizeSeverity(parsed.severity, fallbackContext.severityHint),
      summary,
      probable_root_cause: probableRootCause,
      impact,
      timeline: timeline.length > 0 ? timeline : fallback.timeline,
      remediation_steps: remediationSteps.length > 0 ? remediationSteps : fallback.remediation_steps,
      reproduction_commands:
        reproductionCommands.length > 0 ? reproductionCommands : fallback.reproduction_commands,
      prevention_actions: preventionActions.length > 0 ? preventionActions : fallback.prevention_actions,
      model: fallbackContext.model,
      generated_at: new Date().toISOString(),
      fallback_used: false,
    };
  } catch {
    return fallback;
  }
}

export function renderPostmortemMarkdown(
  incident: IncidentRecord,
  events: IncidentEventRecord[],
): string {
  const lines: string[] = [];
  const durationSec =
    incident.resolved_at && incident.created_at
      ? Math.max(0, Math.round((Date.parse(incident.resolved_at) - Date.parse(incident.created_at)) / 1000))
      : null;

  lines.push(`# Incident Postmortem: ${incident.title}`);
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("| --- | --- |");
  lines.push(`| Incident ID | \`${incident.id}\` |`);
  lines.push(`| Severity | **${incident.severity}** |`);
  lines.push(`| Status | ${incident.status.toUpperCase()} |`);
  lines.push(`| Target URL | ${incident.url} |`);
  lines.push(`| Fingerprint | \`${incident.fingerprint}\` |`);
  lines.push(`| Occurrences (Deduped) | ${incident.occurrence_count} |`);
  lines.push(`| First Seen (UTC) | ${incident.first_seen_at} |`);
  lines.push(`| Last Seen (UTC) | ${incident.last_seen_at} |`);
  lines.push(`| Acknowledged (UTC) | ${incident.acknowledged_at ?? "—"} |`);
  lines.push(`| Resolved (UTC) | ${incident.resolved_at ?? "—"} |`);
  lines.push(`| Time to Resolve | ${durationSec !== null ? `${durationSec}s` : "Ongoing"} |`);
  lines.push("");

  lines.push("## Executive Summary");
  lines.push("");
  lines.push(incident.rca?.summary ?? incident.symptom ?? "Incident detected and triaged by B3 Incident War Room.");
  lines.push("");

  lines.push("## Root Cause Analysis");
  lines.push("");
  lines.push(incident.rca?.probable_root_cause ?? "Pending root-cause synthesis.");
  lines.push("");
  if (incident.rca?.impact) {
    lines.push(`**Customer Impact:** ${incident.rca.impact}`);
    lines.push("");
  }

  lines.push("## Forensic Evidence");
  lines.push("");
  if (incident.vision) {
    lines.push("### Live Vision Scrape");
    lines.push(`- **HTTP Status:** ${incident.vision.status_code} (${incident.vision.tier}, ${Math.round(incident.vision.latency_ms)}ms)`);
    lines.push(`- **Final URL:** ${incident.vision.final_url}`);
    if (incident.vision.title) lines.push(`- **Page Title:** ${incident.vision.title}`);
    if (incident.vision.error) lines.push(`- **Scrape Error:** ${incident.vision.error}`);
    lines.push("");
  }

  if (incident.screenshot) {
    lines.push("### Render Outage Screenshot");
    lines.push(`- **Screenshot ID:** \`${incident.screenshot.screenshot_id ?? "n/a"}\``);
    lines.push(`- **Artifact URL:** ${incident.screenshot.artifact_url ?? "Unavailable"}`);
    if (incident.screenshot.error) lines.push(`- **Capture Error:** ${incident.screenshot.error}`);
    lines.push("");
  }

  if (incident.sandbox) {
    lines.push("### Isolated Sandbox Diagnostics");
    lines.push(`- **Sandbox ID:** \`${incident.sandbox.sandbox_id ?? "n/a"}\` (cleaned up: ${incident.sandbox.cleaned_up ? "yes" : "no"})`);
    lines.push(`- **Failure Fingerprint:** \`${incident.sandbox.fingerprint}\` — ${incident.sandbox.classification}`);
    if (incident.sandbox.trace_ids.length > 0) {
      lines.push(`- **Trace / Ray IDs:** ${incident.sandbox.trace_ids.map((t) => `\`${t}\``).join(", ")}`);
    }
    if (incident.sandbox.detected_clues.length > 0) {
      for (const clue of incident.sandbox.detected_clues) {
        lines.push(`- Clue: ${clue}`);
      }
    }
    lines.push("");
  }

  if (incident.hn) {
    lines.push("### Broader Outage Correlation (Hacker News)");
    lines.push(`- **Signal Level:** ${incident.hn.level.toUpperCase()} (${incident.hn.matched_count} matched / ${incident.hn.total_scanned} scanned)`);
    lines.push(`- **Summary:** ${incident.hn.summary}`);
    for (const story of incident.hn.stories) {
      lines.push(`- [${story.title}](${story.hn_url}) (${story.points} pts, ${story.comments} comments, ${story.age_minutes}m ago)`);
    }
    lines.push("");
  }

  lines.push("## Remediation Runbook");
  lines.push("");
  const steps = incident.rca?.remediation_steps ?? [];
  if (steps.length === 0) {
    lines.push("_No automated remediation steps generated yet._");
  } else {
    steps.forEach((step, idx) => {
      lines.push(`${idx + 1}. **${step.title}** — ${step.detail}`);
      if (step.command) {
        lines.push("");
        lines.push("```bash");
        lines.push(step.command);
        lines.push("```");
      }
    });
  }
  lines.push("");

  if (incident.rca?.reproduction_commands?.length) {
    lines.push("## Diagnostic Reproduction Commands");
    lines.push("");
    lines.push("```bash");
    for (const cmd of incident.rca.reproduction_commands) {
      lines.push(cmd);
    }
    lines.push("```");
    lines.push("");
  }

  lines.push("## Incident Timeline & Operator Notes");
  lines.push("");
  if (events.length === 0) {
    lines.push("_No timeline entries recorded._");
  } else {
    for (const ev of events) {
      const badge = ev.kind === "note" ? "[OPERATOR NOTE]" : `[${ev.stage.toUpperCase()}]`;
      lines.push(`- \`${ev.created_at}\` ${badge} **${ev.title}**${ev.detail ? ` — ${ev.detail}` : ""}`);
    }
  }
  lines.push("");

  if (incident.rca?.prevention_actions?.length) {
    lines.push("## Follow-Up Action Items");
    lines.push("");
    for (const item of incident.rca.prevention_actions) {
      lines.push(`- [ ] ${item}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}
