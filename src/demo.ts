import { analyzeCapturedPayload, scoreHnOutageCorrelation } from "./analyzer.ts";
import type {
  HnCorrelationEvidence,
  IncidentSeverity,
  RcaSynthesis,
  RenderScreenshotEvidence,
  RoutineRunResult,
  SandboxDiagnosticEvidence,
  VisionScrapeEvidence,
} from "./types.ts";

function buildDemoSvgDataUri(url: string, statusCode: number, host: string): string {
  const safeHost = host.replace(/[<>&"']/g, "");
  const safeUrl = url.slice(0, 72).replace(/[<>&"']/g, "");
  const isError = statusCode >= 500 || statusCode === 0;
  const accent = isError ? "#e05252" : "#2450ff";
  const label = isError ? `${statusCode || 502} Bad Gateway` : `${statusCode} Operational Snapshot`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="800" viewBox="0 0 1280 800">
  <rect width="1280" height="800" fill="#0b0f1e"/>
  <rect x="0" y="0" width="1280" height="54" fill="#11172f"/>
  <circle cx="28" cy="27" r="6" fill="#535c89"/>
  <circle cx="48" cy="27" r="6" fill="#535c89"/>
  <circle cx="68" cy="27" r="6" fill="#535c89"/>
  <rect x="108" y="13" width="640" height="28" rx="4" fill="#0b0f1e" stroke="#2c3558"/>
  <text x="122" y="32" fill="#9496a8" font-family="ui-monospace, monospace" font-size="14">${safeUrl}</text>
  <rect x="96" y="118" width="1088" height="564" rx="8" fill="#11172f" stroke="#2c3558" stroke-width="1.5"/>
  <rect x="136" y="162" width="180" height="32" rx="4" fill="${accent}"/>
  <text x="152" y="183" fill="#ffffff" font-family="ui-monospace, monospace" font-size="14" font-weight="700">DEMO RENDER CAPTURE</text>
  <text x="136" y="264" fill="#d9d9d9" font-family="system-ui, sans-serif" font-size="52" font-weight="700">${label}</text>
  <text x="136" y="314" fill="#9496a8" font-family="ui-monospace, monospace" font-size="20">Host: ${safeHost}  •  Ray ID: 8e4f9a21bc04d112-SJC</text>
  <line x1="136" y1="358" x2="1144" y2="358" stroke="#2c3558"/>
  <text x="136" y="408" fill="#c9c8d0" font-family="ui-monospace, monospace" font-size="18">Upstream origin closed TCP connection during TLS handshake (502).</text>
  <text x="136" y="446" fill="#9496a8" font-family="ui-monospace, monospace" font-size="16">Captured in DEMO_MODE=1 preview. Deploy on B3IQ for live Chromium Render artifacts.</text>
  <rect x="136" y="510" width="310" height="118" rx="6" fill="#0b0f1e" stroke="#2c3558"/>
  <text x="158" y="544" fill="#9496a8" font-family="ui-monospace, monospace" font-size="13">BROWSER VIEWPORT</text>
  <text x="158" y="582" fill="#d9d9d9" font-family="ui-monospace, monospace" font-size="22">1280 × 800 PNG</text>
  <rect x="474" y="510" width="310" height="118" rx="6" fill="#0b0f1e" stroke="#2c3558"/>
  <text x="496" y="544" fill="#9496a8" font-family="ui-monospace, monospace" font-size="13">HTTP STATUS</text>
  <text x="496" y="582" fill="${accent}" font-family="ui-monospace, monospace" font-size="22">${statusCode}</text>
  <rect x="812" y="510" width="332" height="118" rx="6" fill="#0b0f1e" stroke="#2c3558"/>
  <text x="834" y="544" fill="#9496a8" font-family="ui-monospace, monospace" font-size="13">SANDBOX TRACE</text>
  <text x="834" y="582" fill="#d9d9d9" font-family="ui-monospace, monospace" font-size="22">sbx_demo_probe_01</text>
</svg>`;
  return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
}

export function demoVisionScrape(url: string, forceFailure = false): VisionScrapeEvidence {
  const host = new URL(url).hostname;
  const shouldFail = forceFailure || /502|503|500|fail|broken|outage|down/i.test(url);
  if (shouldFail) {
    return {
      url,
      final_url: url,
      status_code: 502,
      content_type: "text/html; charset=utf-8",
      tier: "browser",
      title: `502 Bad Gateway | ${host}`,
      latency_ms: 3420,
      markdown_excerpt: `# 502 Bad Gateway\n\nOrigin server unreachable behind edge proxy.\nCloudflare Ray ID: 8e4f9a21bc04d112-SJC\nx-request-id: req_demo_9914ab`,
      text_excerpt: `502 Bad Gateway. Origin server unreachable behind edge proxy. Cloudflare Ray ID: 8e4f9a21bc04d112-SJC`,
      html_excerpt: `<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>Cloudflare Ray ID: 8e4f9a21bc04d112-SJC</p></body></html>`,
      warnings: ["DEMO_MODE=1 simulated outage response"],
    };
  }
  return {
    url,
    final_url: url,
    status_code: 200,
    content_type: "text/html; charset=utf-8",
    tier: "fetch",
    title: `${host} — All Systems Operational`,
    latency_ms: 215,
    markdown_excerpt: `# ${host}\n\nAll Systems Operational. Cloudflare, GitHub, and B3IQ services responding normally.`,
    text_excerpt: `${host} All Systems Operational. Cloudflare GitHub B3IQ healthy.`,
    html_excerpt: `<html><head><title>${host}</title></head><body><h1>All Systems Operational</h1></body></html>`,
    warnings: ["DEMO_MODE=1 simulated healthy response"],
  };
}

export function demoRenderScreenshot(url: string, statusCode: number): RenderScreenshotEvidence {
  const host = new URL(url).hostname;
  return {
    screenshot_id: "shot_01demo00000000000000000000",
    url,
    final_url: url,
    status_code: statusCode,
    width: 1280,
    height: 800,
    format: "png",
    artifact_id: "art_01demo00000000000000000000",
    artifact_url: buildDemoSvgDataUri(url, statusCode, host),
    expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    timing_ms: 480,
  };
}

export function demoSandboxProbe(payload: {
  url: string;
  status_code: number | null;
  content_type: string | null;
  latency_ms: number | null;
  sla_ms: number | null;
  body: string;
  html: string;
}): SandboxDiagnosticEvidence {
  const analyzed = analyzeCapturedPayload(payload);
  return {
    sandbox_id: "sbx_01demo00000000000000000000",
    template: "base",
    exit_code: 0,
    duration_ms: 195,
    cleaned_up: true,
    ...analyzed,
    stdout_excerpt: JSON.stringify(analyzed),
    stderr_excerpt: "",
  };
}

export function demoHackerNewsCorrelation(query: string, simulateOutage: boolean): HnCorrelationEvidence {
  if (!simulateOutage) {
    return scoreHnOutageCorrelation(query, [], Date.now(), 88);
  }
  return scoreHnOutageCorrelation(
    query,
    [
      {
        id: "43199001",
        title: "Cloudflare edge seeing elevated 502 Bad Gateway errors in US-West",
        url: "https://www.cloudflarestatus.com/",
        hn_url: "https://news.ycombinator.com/item?id=43199001",
        author: "sre_watch",
        points: 284,
        comments: 142,
        age_minutes: 18,
      },
      {
        id: "43198950",
        title: "Multiple SaaS APIs returning 502 timeouts right now",
        url: null,
        hn_url: "https://news.ycombinator.com/item?id=43198950",
        author: "ops_pager",
        points: 96,
        comments: 61,
        age_minutes: 34,
      },
    ],
    Date.now(),
    112,
  );
}

export function demoRcaSynthesis(context: {
  url: string;
  severityHint: IncidentSeverity;
  model: string;
  vision: VisionScrapeEvidence;
  sandbox: SandboxDiagnosticEvidence;
  hn: HnCorrelationEvidence;
}): RcaSynthesis {
  return {
    severity: context.vision.status_code >= 500 ? "SEV1" : context.severityHint,
    summary: `DEMO_MODE triage for ${context.url} observed HTTP ${context.vision.status_code} (${context.sandbox.fingerprint}) with ${context.hn.level.toUpperCase()} Hacker News outage correlation.`,
    probable_root_cause:
      context.vision.status_code >= 500
        ? "Edge-to-origin 502 Bad Gateway caused by upstream TLS/connection reset behind Cloudflare edge proxy, corroborated by live Hacker News outage reports."
        : "Target responded within normal HTTP parameters in DEMO_MODE.",
    impact:
      context.vision.status_code >= 500
        ? `End-user and API traffic to ${context.url} is failing with HTTP ${context.vision.status_code} across affected edge PoPs.`
        : "No active customer-facing outage detected.",
    timeline: [
      `Vision scrape captured HTTP ${context.vision.status_code} in ${context.vision.latency_ms}ms (${context.vision.tier}).`,
      "Render captured a 1280×800 forensic outage snapshot.",
      `Ephemeral probe microVM (${context.sandbox.sandbox_id}) extracted trace IDs (${context.sandbox.trace_ids.join(", ") || "none"}) and deleted itself cleanly.`,
      context.hn.summary,
    ],
    remediation_steps: [
      {
        title: "Verify origin bypass directly to separate edge vs origin fault",
        detail: "Compare edge response headers and timing against direct origin health endpoint.",
        command: context.sandbox.reproduction_commands[0],
      },
      {
        title: "Correlate Cloudflare Ray ID in edge logs and shift traffic if PoP-isolated",
        detail: "Query edge analytics by cf-ray and verify upstream pool keepalive timeouts.",
        command: context.sandbox.reproduction_commands[1],
      },
      {
        title: "Post customer status update and keep monitoring until 3 consecutive green probes",
        detail: "Confirm error rate returns below 0.5% before marking incident resolved.",
      },
    ],
    reproduction_commands: context.sandbox.reproduction_commands,
    prevention_actions: [
      "Maintain secondary origin health probe outside primary CDN perimeter.",
      "Align origin keepalive timeout above edge idle timeout to eliminate race resets.",
      "Schedule routines/health-probe.yaml every 15 minutes with visual snapshot diffing.",
    ],
    model: `${context.model} (demo)`,
    generated_at: new Date().toISOString(),
    fallback_used: false,
  };
}

export function demoRoutineRun(url: string): RoutineRunResult {
  return {
    run_id: `run_01demo${Date.now().toString(36).slice(-12)}`,
    routine: "health-probe",
    status: "queued",
    url,
    created_at: new Date().toISOString(),
  };
}
