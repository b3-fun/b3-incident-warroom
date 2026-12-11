const state = {
  overview: null,
  monitors: [],
  incidents: [],
  filter: "all",
  search: "",
  selectedIncidentId: null,
  activeIncident: null,
  activeTab: "rca",
  sse: null,
  pollTimer: null,
  busyMonitorIds: new Set(),
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatRelTime(iso) {
  if (!iso) return "never";
  const diffSec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.round(diffHr / 24)}d ago`;
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${seconds}s`;
  const min = Math.floor(seconds / 60);
  const rem = seconds % 60;
  if (min < 60) return `${min}m ${rem}s`;
  const hr = Math.floor(min / 60);
  return `${hr}h ${min % 60}m`;
}

function showToast(message, tone = "info") {
  const region = $("toast-region");
  const el = document.createElement("div");
  el.className = `toast ${tone === "error" ? "toast-error" : tone === "ok" ? "toast-ok" : ""}`;
  el.textContent = message;
  region.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function apiJson(path, options = {}) {
  const res = await fetch(path, {
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
    ...options,
  });
  const text = await res.text();
  let data = null;
  if (text.trim()) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const msg = data?.error?.message || `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

/* Theme management synced with <meta name="color-scheme"> and cross-tab storage */
function applyTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = next;
  try {
    localStorage.setItem("warroom-theme", next);
  } catch {
    // Ignore restricted storage
  }
}

function initThemeToggle() {
  $("theme-toggle").addEventListener("click", () => {
    const current = document.documentElement.dataset.theme === "light" ? "light" : "dark";
    applyTheme(current === "light" ? "dark" : "light");
  });
  window.addEventListener("storage", (e) => {
    if (e.key === "warroom-theme" && (e.newValue === "light" || e.newValue === "dark")) {
      applyTheme(e.newValue);
    }
  });
}

/* Light-dismiss fallback for browsers without native <dialog closedby="any"> */
function initDialogFallbacks() {
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e, dialog);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e, dialog)) dialog.close();
      });
    }
  }

  for (const btn of document.querySelectorAll("[data-close-dialog]")) {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.closeDialog);
      if (target) target.close();
    });
  }
}

/* Inline SVG Sparkline Latency Chart */
function renderSparklineSvg(checks, slaMs) {
  const slots = 20;
  const width = 260;
  const height = 22;
  const gap = 2;
  const barWidth = (width - gap * (slots - 1)) / slots;

  if (!checks || checks.length === 0) {
    return `<svg class="sparkline-svg" viewBox="0 0 ${width} ${height}" aria-label="No checks yet">
      <line x1="0" y1="${height - 2}" x2="${width}" y2="${height - 2}" stroke="currentColor" stroke-opacity="0.2" stroke-dasharray="3 3"/>
    </svg>`;
  }

  const maxLatency = Math.max(slaMs * 1.25, ...checks.map((c) => c.latency_ms || 0), 250);
  const slaY = Math.max(2, Math.min(height - 2, height - (slaMs / maxLatency) * (height - 4)));
  const padded = [...Array(Math.max(0, slots - checks.length)).fill(null), ...checks.slice(-slots)];

  const bars = padded
    .map((chk, idx) => {
      const x = (idx * (barWidth + gap)).toFixed(1);
      if (!chk) {
        return `<rect x="${x}" y="${height - 3}" width="${barWidth.toFixed(1)}" height="2" rx="1" fill="currentColor" fill-opacity="0.14"/>`;
      }
      const norm = Math.max(0.14, Math.min(1, (chk.latency_ms || 50) / maxLatency));
      const h = Math.max(3, norm * (height - 2));
      const y = height - h;
      const color =
        chk.status === "down"
          ? "#e05252"
          : chk.status === "degraded"
            ? "#e2a03f"
            : "#34b37e";
      const label = `${chk.status.toUpperCase()} · HTTP ${chk.http_status ?? "ERR"} · ${Math.round(chk.latency_ms)}ms`;
      return `<rect x="${x}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="${color}"><title>${escapeHtml(label)}</title></rect>`;
    })
    .join("");

  return `<svg class="sparkline-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Recent check latency sparkline">
    <line x1="0" y1="${slaY.toFixed(1)}" x2="${width}" y2="${slaY.toFixed(1)}" stroke="#9496a8" stroke-opacity="0.45" stroke-dasharray="2 3" stroke-width="1"/>
    ${bars}
  </svg>`;
}

function renderOverview() {
  const ov = state.overview;
  if (!ov) return;

  const modePill = $("mode-pill");
  modePill.textContent = ov.mode === "demo" ? "DEMO MODE" : "B3IQ LIVE";
  modePill.className = `pill ${ov.mode === "demo" ? "pill-demo" : "pill-healthy"}`;
  $("model-pill").textContent = ov.model;

  $("kpi-monitors").textContent = `${ov.monitors_healthy} / ${ov.monitors_total}`;
  $("kpi-monitors-sub").textContent = `${ov.monitors_degraded} degraded · ${ov.monitors_down} down · ${ov.monitors_unknown} pending`;

  $("kpi-incidents").textContent = String(ov.active_incidents);
  $("kpi-incidents-sub").textContent = `${ov.open_incidents} open · ${ov.acknowledged_incidents} acked · ${ov.resolved_incidents} resolved`;
  $("kpi-incidents-tile").classList.toggle("has-alert", ov.open_incidents > 0);

  $("kpi-uptime").textContent = ov.uptime_24h_pct !== null ? `${ov.uptime_24h_pct.toFixed(2)}%` : "—";
  $("kpi-uptime-sub").textContent = `${ov.checks_24h} probe${ov.checks_24h === 1 ? "" : "s"} in last 24h`;

  $("kpi-mttr").textContent = formatDuration(ov.mttr_seconds);
  $("kpi-mttr-sub").textContent = ov.alerts_configured
    ? "Vault / Webhook alerts armed"
    : "0 external keys · standalone SQLite";
}

function renderMonitors() {
  const container = $("monitors-list");
  if (!state.monitors.length) {
    container.innerHTML = `<div class="empty-state">No monitors configured. Click "+ Add Monitor" to watch an endpoint.</div>`;
    return;
  }

  container.innerHTML = state.monitors
    .map((m) => {
      const busy = state.busyMonitorIds.has(m.id);
      const statusPill = `pill-${m.last_status || "unknown"}`;
      const latencyText =
        m.last_latency_ms !== null ? `${Math.round(m.last_latency_ms)}ms / ${m.sla_ms}ms SLA` : `SLA ${m.sla_ms}ms`;
      const httpText = m.last_http_status !== null ? `HTTP ${m.last_http_status}` : "Not checked";
      const uptimeText = m.uptime_24h_pct !== null ? `${m.uptime_24h_pct}% 24h` : "—";

      return `<div class="monitor-row" data-monitor-id="${escapeHtml(m.id)}">
        <div class="monitor-top">
          <div>
            <div class="monitor-name">${escapeHtml(m.name)}</div>
            <div class="monitor-url">${escapeHtml(m.url)}</div>
          </div>
          <span class="pill ${statusPill}">${escapeHtml((m.last_status || "unknown").toUpperCase())}</span>
        </div>
        <div class="sparkline-wrap">${renderSparklineSvg(m.recent_checks, m.sla_ms)}</div>
        <div class="monitor-metrics">
          <span>${escapeHtml(httpText)} · ${escapeHtml(latencyText)}</span>
          <span>${escapeHtml(uptimeText)} · ${escapeHtml(formatRelTime(m.last_checked_at))}</span>
        </div>
        <div class="monitor-actions">
          <button type="button" class="btn btn-sm btn-secondary" data-action="check" data-id="${escapeHtml(m.id)}" ${busy ? "disabled" : ""}>
            ${busy ? "Checking…" : "Check Now"}
          </button>
          <button type="button" class="btn btn-sm btn-primary" data-action="triage" data-id="${escapeHtml(m.id)}">
            Full Triage
          </button>
          <button type="button" class="btn btn-sm btn-secondary" data-action="routine" data-id="${escapeHtml(m.id)}" title="Trigger B3IQ routines/health-probe.yaml">
            Routine
          </button>
          <button type="button" class="btn btn-sm btn-danger-soft" data-action="delete" data-id="${escapeHtml(m.id)}" aria-label="Delete ${escapeHtml(m.name)}">
            Delete
          </button>
        </div>
      </div>`;
    })
    .join("");
}

function renderIncidentsList() {
  const container = $("incidents-list");
  const query = state.search.trim().toLowerCase();
  const filtered = state.incidents.filter((inc) => {
    if (state.filter === "active" && inc.status === "resolved") return false;
    if (state.filter === "resolved" && inc.status !== "resolved") return false;
    if (query) {
      const hay = `${inc.id} ${inc.title} ${inc.url} ${inc.fingerprint} ${inc.severity}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    container.innerHTML = `<div class="empty-state">No matching incidents.</div>`;
    return;
  }

  container.innerHTML = filtered
    .map((inc) => {
      const selected = inc.id === state.selectedIncidentId;
      const occ = inc.occurrence_count > 1 ? `<span class="pill pill-mono">×${inc.occurrence_count}</span>` : "";
      const running = inc.triage_state === "running" ? `<span class="pill pill-warn">TRIAGING</span>` : "";
      return `<button type="button" class="incident-row ${selected ? "selected" : ""}" data-select-incident="${escapeHtml(inc.id)}">
        <div class="incident-row-top">
          <span class="sev-badge sev-${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
          <span class="pill pill-${escapeHtml(inc.status)}">${escapeHtml(inc.status.toUpperCase())}</span>
          ${occ}
          ${running}
        </div>
        <div class="incident-row-title">${escapeHtml(inc.title)}</div>
        <div class="incident-row-sub">
          <span>${escapeHtml(inc.fingerprint)}</span>
          <span>${escapeHtml(formatRelTime(inc.last_seen_at))}</span>
        </div>
      </button>`;
    })
    .join("");
}

function updateStageNode(stage, status, detail) {
  const node = document.querySelector(`.stage-node[data-stage="${stage}"]`);
  if (!node) return;
  node.dataset.state = status;
  const detailEl = node.querySelector(`[data-stage-detail="${stage}"]`);
  if (detailEl && detail !== undefined) {
    detailEl.textContent = detail;
  }
}

function syncPipelineFromIncident(inc) {
  const running = inc.triage_state === "running";
  $("pipeline-state").textContent =
    inc.triage_state === "running"
      ? "Live SSE stream active"
      : inc.triage_state === "completed"
        ? "Completed"
        : inc.triage_state === "failed"
          ? "Upstream failure"
          : "Pending full triage";

  if (inc.vision) {
    updateStageNode(
      "vision",
      inc.vision.error ? "error" : "ok",
      inc.vision.error ? "Scrape error" : `HTTP ${inc.vision.status_code} · ${Math.round(inc.vision.latency_ms)}ms`,
    );
  } else {
    updateStageNode("vision", running ? "running" : "idle", running ? "Scraping…" : "Not run");
  }

  if (inc.screenshot) {
    updateStageNode(
      "render",
      inc.screenshot.error ? "warn" : "ok",
      inc.screenshot.error ? "Capture failed" : `${inc.screenshot.width || 1280}×${inc.screenshot.height || 800} PNG`,
    );
  } else {
    updateStageNode("render", "idle", running ? "Queued" : "Not run");
  }

  if (inc.sandbox) {
    updateStageNode(
      "sandbox",
      inc.sandbox.error ? "warn" : "ok",
      inc.sandbox.error ? "Probe failed" : `${inc.sandbox.fingerprint} (${inc.sandbox.duration_ms}ms)`,
    );
  } else {
    updateStageNode("sandbox", "idle", running ? "Queued" : "Not run");
  }

  if (inc.hn) {
    updateStageNode(
      "hn",
      inc.hn.error ? "warn" : inc.hn.level === "high" || inc.hn.level === "medium" ? "warn" : "ok",
      inc.hn.error ? "Lookup failed" : `${inc.hn.level.toUpperCase()} (${inc.hn.matched_count} hits)`,
    );
  } else {
    updateStageNode("hn", "idle", running ? "Queued" : "Not run");
  }

  if (inc.rca) {
    updateStageNode(
      "rca",
      inc.rca.fallback_used ? "warn" : "ok",
      `${inc.rca.severity} · ${inc.rca.remediation_steps.length} steps`,
    );
  } else {
    updateStageNode(
      "rca",
      inc.triage_state === "failed" ? "error" : "idle",
      inc.triage_state === "failed" ? "Aborted" : running ? "Waiting" : "Not run",
    );
  }
}

function renderCodeBlock(cmd) {
  return `<div class="code-block">
    <pre><code>${escapeHtml(cmd)}</code></pre>
    <button type="button" class="btn btn-sm btn-secondary copy-btn" data-copy="${escapeHtml(cmd)}">Copy</button>
  </div>`;
}

function renderRcaTab(inc) {
  const pane = $("tab-rca");
  if (!inc.rca) {
    if (inc.triage_state === "failed") {
      pane.innerHTML = `<div class="alert-banner is-error">
        Automated triage failed across upstream B3IQ primitives. Inspect the Timeline &amp; Notes tab for exact error codes, then retry once B3IQ_API_URL is reachable.
      </div>`;
      return;
    }
    pane.innerHTML = `<div class="section-block">
      <h3>Symptom Summary</h3>
      <p>${escapeHtml(inc.symptom || "No automated RCA synthesized yet.")}</p>
      <p class="mono-muted">Click "Re-run Triage" to run Vision scrape, Render screenshot, Firecracker sandbox probe, Hacker News check, and AI RCA synthesis.</p>
    </div>`;
    return;
  }

  const rca = inc.rca;
  const fallbackNotice = rca.fallback_used
    ? `<div class="alert-banner" style="margin-bottom:14px">Inference endpoint returned an error; displaying deterministic forensic summary compiled from collected primitives.</div>`
    : "";

  const stepsHtml = rca.remediation_steps
    .map(
      (step, idx) => `<li class="step-item">
        <span class="step-num">${idx + 1}</span>
        <div>
          <div class="step-title">${escapeHtml(step.title)}</div>
          <div class="step-detail">${escapeHtml(step.detail)}</div>
          ${step.command ? renderCodeBlock(step.command) : ""}
        </div>
      </li>`,
    )
    .join("");

  const reproHtml = (rca.reproduction_commands || []).map((cmd) => renderCodeBlock(cmd)).join("");
  const preventionHtml = (rca.prevention_actions || [])
    .map((item) => `<li>${escapeHtml(item)}</li>`)
    .join("");

  pane.innerHTML = `${fallbackNotice}
    <div class="section-block">
      <span class="eyebrow">EXECUTIVE SUMMARY · ${escapeHtml(rca.model)}</span>
      <h3>Probable Root Cause</h3>
      <p><strong>${escapeHtml(rca.probable_root_cause)}</strong></p>
      <p>${escapeHtml(rca.summary)}</p>
      <div class="fact-grid">
        <div class="fact-item">
          <span class="fact-label">Customer Impact</span>
          <span class="fact-value">${escapeHtml(rca.impact)}</span>
        </div>
        <div class="fact-item">
          <span class="fact-label">Synthesized At</span>
          <span class="fact-value">${escapeHtml(rca.generated_at)}</span>
        </div>
      </div>
    </div>

    <div class="section-block">
      <span class="eyebrow">ACTIONABLE RUNBOOK</span>
      <h3>Remediation Steps</h3>
      <ol class="step-list">${stepsHtml}</ol>
    </div>

    ${reproHtml ? `<div class="section-block"><span class="eyebrow">DETERMINISTIC PROBES</span><h3>Reproduction Commands</h3>${reproHtml}</div>` : ""}

    ${preventionHtml ? `<div class="section-block"><span class="eyebrow">RELIABILITY FOLLOW-UPS</span><h3>Prevention Action Items</h3><ul>${preventionHtml}</ul></div>` : ""}
  `;
}

function renderEvidenceTab(inc) {
  const pane = $("tab-evidence");
  const blocks = [];

  // 1. Render Outage Screenshot Viewer
  if (inc.screenshot) {
    const s = inc.screenshot;
    if (s.artifact_url) {
      blocks.push(`<div class="section-block">
        <span class="eyebrow">B3IQ RENDER · VISUAL FORENSIC EVIDENCE</span>
        <h3>Outage Screenshot Capture</h3>
        <div class="screenshot-frame">
          <img src="${escapeHtml(s.artifact_url)}" alt="Captured outage screenshot for ${escapeHtml(inc.url)}" data-zoom-screenshot="1">
          <div class="screenshot-bar">
            <span class="mono-muted">${escapeHtml(s.screenshot_id || "shot")} · ${s.width || 1280}×${s.height || 800} ${escapeHtml((s.format || "png").toUpperCase())} · ${s.timing_ms}ms</span>
            <button type="button" class="btn btn-sm btn-secondary" data-zoom-screenshot="1">Inspect Full Size</button>
          </div>
        </div>
      </div>`);
    } else {
      blocks.push(`<div class="section-block">
        <span class="eyebrow">B3IQ RENDER</span>
        <h3>Outage Screenshot Capture</h3>
        <div class="alert-banner">${escapeHtml(s.error || "Screenshot artifact was not returned.")}</div>
      </div>`);
    }
  }

  // 2. Hacker News Outage Correlation
  if (inc.hn) {
    const hn = inc.hn;
    const badgeClass =
      hn.level === "high"
        ? "pill-down"
        : hn.level === "medium"
          ? "pill-degraded"
          : hn.level === "low"
            ? "pill-neutral"
            : "pill-healthy";
    const storiesHtml = hn.stories.length
      ? `<ul class="hn-list">${hn.stories
          .map(
            (st) => `<li class="hn-item">
              <a href="${escapeHtml(st.hn_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(st.title)}</a>
              <span class="mono-muted">${st.points} pts · ${st.comments} comments · ${st.age_minutes}m ago</span>
            </li>`,
          )
          .join("")}</ul>`
      : "";

    blocks.push(`<div class="section-block">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
        <div>
          <span class="eyebrow">KEYLESS ACTION PACK · io.b3os/hacker-news</span>
          <h3 style="margin:2px 0 0">Broader Outage Correlation</h3>
        </div>
        <span class="pill ${badgeClass}">OUTAGE SIGNAL: ${escapeHtml(hn.level.toUpperCase())}</span>
      </div>
      <p>${escapeHtml(hn.summary)}</p>
      <div class="mono-muted">Query: "${escapeHtml(hn.query)}" · Scanned ${hn.total_scanned} stories in ${hn.timing_ms}ms</div>
      ${storiesHtml}
    </div>`);
  }

  // 3. Sandbox MicroVM Diagnostics Drawer
  if (inc.sandbox) {
    const sb = inc.sandbox;
    const traceTags = (sb.trace_ids || [])
      .map((t) => `<span class="pill pill-mono">${escapeHtml(t)}</span>`)
      .join("");
    const cluesHtml = (sb.detected_clues || [])
      .map((c) => `<li>${escapeHtml(c)}</li>`)
      .join("");

    blocks.push(`<div class="section-block">
      <span class="eyebrow">EPHEMERAL FIRECRACKER MICROVM · probe</span>
      <details class="drawer" open>
        <summary>
          <span>Sandbox Forensic Diagnostics — <code>${escapeHtml(sb.fingerprint)}</code></span>
          <span class="pill ${sb.cleaned_up ? "pill-ok" : "pill-warn"}">${sb.cleaned_up ? "MicroVM deleted" : "Cleanup pending"}</span>
        </summary>
        <div class="drawer-body">
          ${sb.error ? `<div class="alert-banner is-error" style="margin-bottom:10px">${escapeHtml(sb.error)}</div>` : ""}
          <p><strong>${escapeHtml(sb.classification)}</strong></p>
          <div class="fact-grid">
            <div class="fact-item"><span class="fact-label">Sandbox ID</span><span class="fact-value">${escapeHtml(sb.sandbox_id || "—")}</span></div>
            <div class="fact-item"><span class="fact-label">Exit Code</span><span class="fact-value">${sb.exit_code ?? "—"}</span></div>
            <div class="fact-item"><span class="fact-label">Exec Duration</span><span class="fact-value">${sb.duration_ms}ms</span></div>
            <div class="fact-item"><span class="fact-label">SLA Breach Ratio</span><span class="fact-value">${sb.sla_breach_ratio !== null ? `${sb.sla_breach_ratio}x` : "—"}</span></div>
            <div class="fact-item"><span class="fact-label">JSON Contract</span><span class="fact-value">${sb.json_valid === null ? "N/A (non-JSON)" : sb.json_valid ? "Valid JSON" : "Malformed JSON"}</span></div>
          </div>
          ${traceTags ? `<div class="tag-row">${traceTags}</div>` : ""}
          ${cluesHtml ? `<ul style="margin:10px 0 0;padding-left:18px">${cluesHtml}</ul>` : ""}
        </div>
      </details>
    </div>`);
  }

  // 4. Vision Scrape Payload
  if (inc.vision) {
    const v = inc.vision;
    blocks.push(`<div class="section-block">
      <span class="eyebrow">B3IQ VISION SCRAPE</span>
      <h3>Live HTTP &amp; Content Telemetry</h3>
      ${v.error ? `<div class="alert-banner is-error" style="margin-bottom:10px">${escapeHtml(v.error)}</div>` : ""}
      <div class="fact-grid">
        <div class="fact-item"><span class="fact-label">HTTP Status</span><span class="fact-value">${v.status_code}</span></div>
        <div class="fact-item"><span class="fact-label">Latency</span><span class="fact-value">${Math.round(v.latency_ms)}ms</span></div>
        <div class="fact-item"><span class="fact-label">Vision Tier</span><span class="fact-value">${escapeHtml(v.tier)}</span></div>
        <div class="fact-item"><span class="fact-label">Content Type</span><span class="fact-value">${escapeHtml(v.content_type || "—")}</span></div>
      </div>
      ${
        v.markdown_excerpt || v.text_excerpt
          ? `<details class="drawer" style="margin-top:10px">
              <summary><span>Captured Page Excerpt</span><span class="mono-muted">${(v.markdown_excerpt || v.text_excerpt).length} chars</span></summary>
              <div class="drawer-body"><pre style="margin:0;white-space:pre-wrap;font-size:12px">${escapeHtml((v.markdown_excerpt || v.text_excerpt).slice(0, 1800))}</pre></div>
            </details>`
          : ""
      }
    </div>`);
  }

  pane.innerHTML =
    blocks.length > 0
      ? blocks.join("")
      : `<div class="empty-state">No forensic evidence collected yet. Click "Re-run Triage" to gather evidence.</div>`;
}

function renderTimelineTab(inc) {
  const pane = $("tab-timeline");
  const events = inc.events || [];
  const itemsHtml = events
    .map(
      (ev) => `<li class="timeline-entry ${ev.kind === "note" ? "is-note" : ""}">
        <span class="timeline-stage">${escapeHtml(ev.stage)}</span>
        <div>
          <div class="timeline-head">
            <span class="timeline-title">${escapeHtml(ev.title)}</span>
            <span class="mono-muted">${escapeHtml(formatRelTime(ev.created_at))}</span>
          </div>
          ${ev.detail ? `<div class="timeline-detail">${escapeHtml(ev.detail)}</div>` : ""}
        </div>
      </li>`,
    )
    .join("");

  pane.innerHTML = `
    <form id="operator-note-form" class="note-form">
      <div class="note-form-row">
        <input type="text" id="note-author" class="input-compact" placeholder="Operator (e.g. on-call)" value="on-call" style="max-width:180px">
        <button type="submit" class="btn btn-sm btn-primary">Append Note</button>
      </div>
      <textarea id="note-text" rows="2" required placeholder="Log mitigation actions, rollout rollback IDs, or handoff notes to SQLite…"></textarea>
    </form>
    <ol class="timeline-list">${itemsHtml || `<li class="empty-state">No timeline entries yet.</li>`}</ol>
  `;

  $("operator-note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const note = $("note-text").value.trim();
    const author = $("note-author").value.trim() || "on-call";
    if (!note) return;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(inc.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ note, author }),
      });
      state.activeIncident = res.incident;
      renderActiveWarRoom();
      showToast("Operator note persisted to SQLite", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

function renderActiveWarRoom() {
  const inc = state.activeIncident;
  if (!inc) {
    $("warroom-empty").hidden = false;
    $("warroom-active").hidden = true;
    return;
  }

  $("warroom-empty").hidden = true;
  $("warroom-active").hidden = false;

  const sev = $("inc-sev");
  sev.textContent = inc.severity;
  sev.className = `sev-badge sev-${inc.severity}`;

  const statusPill = $("inc-status");
  statusPill.textContent = inc.status.toUpperCase();
  statusPill.className = `pill pill-${inc.status}`;

  const occ = $("inc-occ");
  occ.hidden = inc.occurrence_count <= 1;
  occ.textContent = `×${inc.occurrence_count} deduped`;

  $("inc-id").textContent = inc.id;
  $("inc-title").textContent = inc.title;
  const urlEl = $("inc-url");
  urlEl.href = inc.url;
  urlEl.textContent = inc.url;
  $("inc-timestamps").textContent = `First seen ${formatRelTime(inc.first_seen_at)} · Last seen ${formatRelTime(inc.last_seen_at)}`;

  $("btn-ack").disabled = inc.status !== "open";
  $("btn-resolve").textContent = inc.status === "resolved" ? "Reopen" : "Resolve";
  $("btn-export-md").href = `./api/incidents/${encodeURIComponent(inc.id)}/postmortem.md`;
  $("sev-select").value = inc.severity;

  syncPipelineFromIncident(inc);
  renderRcaTab(inc);
  renderEvidenceTab(inc);
  renderTimelineTab(inc);
  applyActiveTab();
}

function applyActiveTab() {
  for (const btn of document.querySelectorAll("[data-tab]")) {
    const active = btn.dataset.tab === state.activeTab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  }
  $("tab-rca").hidden = state.activeTab !== "rca";
  $("tab-evidence").hidden = state.activeTab !== "evidence";
  $("tab-timeline").hidden = state.activeTab !== "timeline";
}

function disconnectSse() {
  if (state.sse) {
    state.sse.close();
    state.sse = null;
  }
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function connectIncidentStream(incidentId) {
  disconnectSse();
  const es = new EventSource(`./api/incidents/${encodeURIComponent(incidentId)}/stream`);
  state.sse = es;
  let settled = false;

  const finishStream = async () => {
    if (settled) return;
    settled = true;
    disconnectSse();
    await refreshDashboard(incidentId);
  };

  es.addEventListener("snapshot", (ev) => {
    try {
      const detail = JSON.parse(ev.data);
      if (detail.id === state.selectedIncidentId) {
        state.activeIncident = detail;
        renderActiveWarRoom();
      }
    } catch {
      // Ignore malformed SSE payload
    }
  });

  es.addEventListener("stage", (ev) => {
    try {
      const payload = JSON.parse(ev.data);
      if (payload.incident_id !== state.selectedIncidentId) return;
      if (payload.stage !== "complete" && payload.stage !== "alert") {
        updateStageNode(payload.stage, payload.status, payload.detail || payload.title);
      }
      $("pipeline-state").textContent = payload.title;
    } catch {
      // Ignore malformed SSE payload
    }
  });

  es.addEventListener("timeline", (ev) => {
    try {
      const eventRecord = JSON.parse(ev.data);
      if (!state.activeIncident || state.activeIncident.id !== state.selectedIncidentId) return;
      const exists = state.activeIncident.events.some((e) => e.id === eventRecord.id);
      if (!exists) {
        state.activeIncident.events.push(eventRecord);
        if (state.activeTab === "timeline") {
          renderTimelineTab(state.activeIncident);
        }
      }
    } catch {
      // Ignore malformed SSE payload
    }
  });

  es.addEventListener("done", () => {
    void finishStream();
  });

  es.onerror = () => {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
  };

  // Lightweight polling fallback guarantees live pipeline updates even behind SSE-buffering proxies.
  state.pollTimer = setInterval(async () => {
    if (settled) {
      disconnectSse();
      return;
    }
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(incidentId)}`);
      const detail = res?.incident;
      if (!detail) return;
      if (detail.id === state.selectedIncidentId) {
        state.activeIncident = detail;
        renderActiveWarRoom();
      }
      if (detail.triage_state === "completed" || detail.triage_state === "failed") {
        await finishStream();
      }
    } catch {
      // Ignore transient poll failures while triage is running
    }
  }, 750);
}

async function selectIncident(id) {
  state.selectedIncidentId = id;
  renderIncidentsList();
  try {
    const res = await apiJson(`./api/incidents/${encodeURIComponent(id)}`);
    state.activeIncident = res.incident;
    renderActiveWarRoom();
    if (res.incident.triage_state === "running") {
      connectIncidentStream(id);
    } else {
      disconnectSse();
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function refreshDashboard(selectId = null) {
  try {
    const [overview, monitorsRes, incidentsRes] = await Promise.all([
      apiJson("./api/overview"),
      apiJson("./api/monitors"),
      apiJson("./api/incidents"),
    ]);
    state.overview = overview;
    state.monitors = monitorsRes.monitors || [];
    state.incidents = incidentsRes.incidents || [];

    renderOverview();
    renderMonitors();
    renderIncidentsList();

    const latestRich =
      state.incidents.find((i) => i.triage_state === "completed") || state.incidents[0];
    const targetId =
      selectId ||
      (state.selectedIncidentId && state.incidents.some((i) => i.id === state.selectedIncidentId)
        ? state.selectedIncidentId
        : latestRich?.id || null);

    if (targetId) {
      await selectIncident(targetId);
    } else {
      state.selectedIncidentId = null;
      state.activeIncident = null;
      renderActiveWarRoom();
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function checkMonitorById(id) {
  state.busyMonitorIds.add(id);
  renderMonitors();
  try {
    const outcome = await apiJson(`./api/monitors/${encodeURIComponent(id)}/check`, {
      method: "POST",
    });
    const status = outcome.check.status.toUpperCase();
    if (outcome.incident) {
      showToast(
        outcome.deduplicated
          ? `${outcome.monitor.name}: ${status} (deduplicated into ${outcome.incident.id})`
          : `${outcome.monitor.name}: ${status} — opened incident ${outcome.incident.id}`,
        outcome.check.status === "healthy" ? "ok" : "error",
      );
      await refreshDashboard(outcome.incident.id);
    } else {
      showToast(
        `${outcome.monitor.name}: ${status} (HTTP ${outcome.check.http_status} in ${Math.round(outcome.check.latency_ms)}ms)`,
        "ok",
      );
      await refreshDashboard();
    }
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    state.busyMonitorIds.delete(id);
    renderMonitors();
  }
}

async function launchTriage(payload) {
  try {
    const res = await apiJson("./api/incidents/triage", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    showToast(
      res.deduplicated
        ? `Re-triaging active incident ${res.incident.id} (deduplicated)`
        : `Triage stream started for ${res.incident.id}`,
      "ok",
    );
    await refreshDashboard(res.incident.id);
    connectIncidentStream(res.incident.id);
  } catch (err) {
    showToast(err.message, "error");
  }
}

function openTriageDialog(prefillUrl = "") {
  const chips = $("triage-quick-targets");
  chips.innerHTML = state.monitors
    .map(
      (m) =>
        `<button type="button" class="btn btn-sm btn-secondary" data-fill-url="${escapeHtml(m.url)}">${escapeHtml(m.name)}</button>`,
    )
    .join("");
  if (prefillUrl) {
    $("triage-url-input").value = prefillUrl;
  }
  $("triage-dialog").showModal();
}

function wireEvents() {
  $("refresh-btn").addEventListener("click", () => refreshDashboard());
  $("open-monitor-btn").addEventListener("click", () => $("add-monitor-dialog").showModal());
  $("empty-monitor-btn").addEventListener("click", () => $("add-monitor-dialog").showModal());
  $("open-triage-btn").addEventListener("click", () => openTriageDialog());
  $("empty-triage-btn").addEventListener("click", () => openTriageDialog());

  $("check-all-btn").addEventListener("click", async () => {
    for (const m of state.monitors) {
      await checkMonitorById(m.id);
    }
  });

  $("triage-quick-targets").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-fill-url]");
    if (!btn) return;
    $("triage-url-input").value = btn.dataset.fillUrl;
  });

  $("add-monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    try {
      await apiJson("./api/monitors", {
        method: "POST",
        body: JSON.stringify({
          name: String(fd.get("name") || ""),
          url: String(fd.get("url") || ""),
          expected_status: Number(fd.get("expected_status") || 200),
          sla_ms: Number(fd.get("sla_ms") || 2500),
          expected_text: String(fd.get("expected_text") || "") || undefined,
        }),
      });
      e.currentTarget.reset();
      $("add-monitor-dialog").close();
      showToast("Monitor saved to SQLite", "ok");
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("triage-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const payload = {
      url: String(fd.get("url") || ""),
      title: String(fd.get("title") || "") || undefined,
      symptom: String(fd.get("symptom") || "") || undefined,
      force_new: fd.get("force_new") === "on",
    };
    e.currentTarget.reset();
    $("triage-dialog").close();
    await launchTriage(payload);
  });

  $("monitors-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-action]");
    if (!btn) return;
    const id = btn.dataset.id;
    const action = btn.dataset.action;
    const mon = state.monitors.find((m) => m.id === id);
    if (!mon) return;

    if (action === "check") {
      await checkMonitorById(id);
    } else if (action === "triage") {
      await launchTriage({
        url: mon.url,
        title: `${mon.name} Automated Triage`,
        symptom: `Manual war-room triage triggered for ${mon.name}`,
        monitor_id: mon.id,
      });
    } else if (action === "routine") {
      try {
        const res = await apiJson(`./api/monitors/${encodeURIComponent(id)}/routine`, {
          method: "POST",
        });
        showToast(`Dispatched B3IQ routine ${res.run.routine} (${res.run.run_id})`, "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    } else if (action === "delete") {
      try {
        await apiJson(`./api/monitors/${encodeURIComponent(id)}`, { method: "DELETE" });
        showToast(`Removed monitor "${mon.name}"`, "ok");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    }
  });

  $("incidents-list").addEventListener("click", (e) => {
    const row = e.target.closest("[data-select-incident]");
    if (!row) return;
    void selectIncident(row.dataset.selectIncident);
  });

  for (const btn of document.querySelectorAll("[data-filter]")) {
    btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter;
      for (const b of document.querySelectorAll("[data-filter]")) {
        const active = b.dataset.filter === state.filter;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      }
      renderIncidentsList();
    });
  }

  $("incident-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderIncidentsList();
  });

  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.addEventListener("click", () => {
      state.activeTab = btn.dataset.tab;
      applyActiveTab();
    });
  }

  $("btn-ack").addEventListener("click", async () => {
    if (!state.activeIncident) return;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ action: "acknowledge" }),
      });
      state.activeIncident = res.incident;
      showToast(`Acknowledged ${res.incident.id}`, "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("btn-resolve").addEventListener("click", async () => {
    if (!state.activeIncident) return;
    const action = state.activeIncident.status === "resolved" ? "reopen" : "resolve";
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ action }),
      });
      state.activeIncident = res.incident;
      showToast(action === "resolve" ? `Resolved ${res.incident.id}` : `Reopened ${res.incident.id}`, "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("sev-select").addEventListener("change", async (e) => {
    if (!state.activeIncident) return;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ severity: e.target.value }),
      });
      state.activeIncident = res.incident;
      showToast(`Severity updated to ${e.target.value}`, "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("btn-retriage").addEventListener("click", async () => {
    if (!state.activeIncident) return;
    await launchTriage({
      url: state.activeIncident.url,
      incident_id: state.activeIncident.id,
      monitor_id: state.activeIncident.monitor_id,
    });
  });

  $("btn-export-json").addEventListener("click", () => {
    if (!state.activeIncident) return;
    const blob = new Blob([JSON.stringify(state.activeIncident, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `incident-${state.activeIncident.id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  $("warroom-active").addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      try {
        await navigator.clipboard.writeText(copyBtn.dataset.copy);
        const orig = copyBtn.textContent;
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = orig;
        }, 1400);
      } catch {
        showToast("Clipboard permission denied", "error");
      }
      return;
    }

    const zoomEl = e.target.closest("[data-zoom-screenshot]");
    if (zoomEl && state.activeIncident?.screenshot?.artifact_url) {
      const s = state.activeIncident.screenshot;
      $("lightbox-img").src = s.artifact_url;
      $("lightbox-caption").textContent = `${s.screenshot_id || "render"} · ${s.width || 1280}×${s.height || 800} · ${state.activeIncident.url}`;
      $("lightbox-link").href = s.artifact_url;
      $("screenshot-dialog").showModal();
    }
  });

  document.addEventListener("keydown", (e) => {
    const tag = document.activeElement?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (document.querySelector("dialog[open]")) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;

    if (e.key === "/") {
      e.preventDefault();
      $("incident-search").focus();
    } else if (e.key === "n") {
      e.preventDefault();
      $("add-monitor-dialog").showModal();
    } else if (e.key === "t") {
      e.preventDefault();
      openTriageDialog();
    } else if (e.key === "r") {
      e.preventDefault();
      void refreshDashboard();
    }
  });
}

initThemeToggle();
initDialogFallbacks();
wireEvents();
void refreshDashboard();
