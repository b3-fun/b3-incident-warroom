B3UI.mount();

const ICONS = {
  circleCheck:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="m5.6 8.1 1.6 1.6 3.3-3.4"/></svg>',
  triangleAlert:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7.13 2.55a1 1 0 0 1 1.74 0l5.15 8.95A1 1 0 0 1 13.15 13H2.85a1 1 0 0 1-.87-1.5l5.15-8.95Z"/><path d="M8 6.2v2.8M8 11.1h.01"/></svg>',
  alertCircle:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M8 5.2v3.4M8 10.9h.01"/></svg>',
  clock:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M8 4.8V8l2.1 1.3"/></svg>',
  eye:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.75 8s2.3-4.25 6.25-4.25S14.25 8 14.25 8s-2.3 4.25-6.25 4.25S1.75 8 1.75 8Z"/><circle cx="8" cy="8" r="1.75"/></svg>',
  loader:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><path d="M8 2.25a5.75 5.75 0 1 1-4.07 1.68"/></svg>',
};

const state = {
  overview: null,
  monitors: [],
  interval: 0,
  incidents: [],
  filter: "all",
  search: "",
  selectedIncidentId: null,
  selectedMonitorId: null,
  activeIncident: null,
  activeTab: "rca",
  triageStreams: new Set(),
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
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return String(iso);
  const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.round(diffHr / 24)}d ago`;
}

function formatHumanUtc(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const formatted = d.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    hour12: true,
    timeZone: "UTC",
  });
  return `${formatted} UTC`;
}

function formatLatency(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return "Not checked";
  const rounded = Math.round(Number(ms));
  if (rounded < 10) return "< 10 ms";
  return `${rounded} ms`;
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

function extractHost(url) {
  try {
    return new URL(url).host;
  } catch {
    return String(url || "");
  }
}

function capitalize(str) {
  const s = String(str || "");
  return s ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : "";
}

function severityTone(sev) {
  switch (sev) {
    case "SEV1": return "error";
    case "SEV2": return "warning";
    case "SEV3": return "brand";
    default: return "quiet";
  }
}

function incidentStatusMeta(status) {
  switch (status) {
    case "open":
      return { label: "Open", tone: "error", icon: ICONS.alertCircle };
    case "acknowledged":
      return { label: "Acknowledged", tone: "warning", icon: ICONS.eye };
    case "resolved":
      return { label: "Resolved", tone: "success", icon: ICONS.circleCheck };
    default:
      return { label: capitalize(status), tone: "quiet", icon: ICONS.clock };
  }
}

function monitorStatusPill(status) {
  const [tone, icon, label] = {
    healthy: ["success", ICONS.circleCheck, "Online"],
    degraded: ["warning", ICONS.triangleAlert, "Degraded"],
    down: ["error", ICONS.alertCircle, "Down"],
  }[status] || ["quiet", ICONS.clock, "Unchecked"];
  return `<span class="b3-pill" data-tone="${tone}">${icon}${label}</span>`;
}

function isRedundantSummary(rootCause, summary) {
  if (!rootCause || !summary) return false;
  const tokenize = (text) =>
    new Set(
      String(text)
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, " ")
        .split(" ")
        .filter((w) => w.length > 3),
    );
  const a = tokenize(rootCause);
  const b = tokenize(summary);
  if (a.size === 0 || b.size === 0) return false;
  let shared = 0;
  for (const word of a) {
    if (b.has(word)) shared++;
  }
  const overlap = shared / Math.min(a.size, b.size);
  return overlap >= 0.45;
}

function showToast(message, tone = "info") {
  const region = $("toast-region");
  // Keep repeat checks from covering the chart with identical messages.
  for (const item of region.children) {
    if (item.textContent === message && item.dataset.tone === tone) return;
  }
  const el = document.createElement("div");
  el.dataset.tone = tone;
  el.className = B3UI.cn("toast", tone === "error" && "toast-error", tone === "ok" && "toast-ok");
  el.textContent = message;
  region.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function apiJson(path, options = {}) {
  const res = await fetch(path, {
    cache: "no-store",
    ...options,
    headers: {
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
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
    throw Object.assign(new Error(msg), { status: res.status });
  }
  return data;
}

function closeAllMenus(restoreFocus = false) {
  for (const menu of document.querySelectorAll("details.b3-menu[open]")) {
    menu.open = false;
    if (restoreFocus) {
      menu.querySelector("summary")?.focus();
    }
  }
}

/* Theme management */
function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = next;
  $("theme-toggle").title = next === "dark" ? "Switch to light theme" : "Switch to dark theme";
  try {
    localStorage.setItem("warroom-theme", next);
  } catch {
    // Ignore restricted storage
  }
}

function initThemeToggle() {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  $("theme-toggle").addEventListener("click", () => {
    const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    applyTheme(current === "dark" ? "light" : "dark");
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

function renderUptimeBars(checks = []) {
  const list = checks.slice(-10);
  const bars = list.map((check) => {
    const label = `${capitalize(check.status)} · HTTP ${check.http_status ?? "ERR"} · ${formatLatency(check.latency_ms)}`;
    return `<span class="uptime-bar is-${escapeHtml(check.status)}" title="${escapeHtml(label)}"></span>`;
  });
  const missing = '<span class="uptime-bar"></span>'.repeat(10 - list.length);
  const label = list.map((check) => check.status).join(", ") || "No checks yet";
  return `<span class="uptime-bars" role="img" aria-label="${escapeHtml(label)}">${missing}${bars.join("")}</span>`;
}

function renderOverview() {
  const ov = state.overview;
  if (!ov) return;

  const modeStatus = $("mode-status");
  const modeText = $("mode-status-text");
  if (ov.mode === "demo") {
    modeStatus.dataset.tone = "warning";
    modeText.textContent = "Demo";
  } else {
    modeStatus.dataset.tone = "live";
    modeText.textContent = "Live";
  }

  const incVal = $("kpi-incidents");
  incVal.textContent = String(ov.active_incidents);
  incVal.classList.toggle("is-danger-val", ov.active_incidents > 0);
  const incParts = [`${ov.open_incidents} open`, `${ov.acknowledged_incidents} acknowledged`];
  if (ov.resolved_incidents > 0) incParts.push(`${ov.resolved_incidents} resolved`);
  $("kpi-incidents-sub").textContent = incParts.join(" · ");

  const passing = state.monitors.filter(m => m.recent_checks.at(-1)?.status === "healthy").length;
  const pending = state.monitors.filter(m => !m.recent_checks.length).length;
  const checked = state.monitors.length - pending;
  $("kpi-monitors").textContent = checked ? `${passing} / ${checked}` : "—";
  if (ov.monitors_total === 0) {
    $("kpi-monitors-sub").textContent = "No targets configured";
  } else {
    const failed = checked - passing;
    const labels = [];
    if (failed) labels.push(`${failed} failing`);
    if (pending) labels.push(`${pending} unchecked`);
    $("kpi-monitors-sub").textContent = labels.join(" · ") || "Latest checks passed";
  }

  $("kpi-uptime").textContent = String(ov.checks_24h);
  $("kpi-uptime-sub").textContent = ov.uptime_24h_pct === null ? "No checks yet"
    : ov.checks_24h < 10 ? `${Math.round(ov.uptime_24h_pct * ov.checks_24h / 100)} healthy` : `${ov.uptime_24h_pct.toFixed(2)}% healthy`;

  $("kpi-mttr").textContent = formatDuration(ov.mttr_seconds);
  $("kpi-mttr-sub").textContent =
    ov.mttr_seconds === null
      ? "No resolved incidents yet"
      : `Avg across ${ov.resolved_incidents} resolved incident${ov.resolved_incidents === 1 ? "" : "s"}`;
}

function selectedService() {
  return state.monitors.find((m) => m.id === state.selectedMonitorId);
}

function renderMonitors() {
  const container = $("monitors-list");
  $("check-all-btn").hidden = !state.monitors.length;
  if (!state.monitors.length) {
    container.innerHTML = '<li class="empty-state">No services yet</li>';
    return;
  }
  container.innerHTML = state.monitors.map((m) => {
    const busy = m.checking || state.busyMonitorIds.has(m.id);
    const latency = m.last_latency_ms == null ? "—" : formatLatency(m.last_latency_ms);
    return `<li class="monitor-row">
      <button class="monitor-target" type="button" data-monitor-id="${escapeHtml(m.id)}"
        aria-pressed="${state.selectedMonitorId === m.id}" title="${escapeHtml(m.url)}">
        <span class="monitor-name">${escapeHtml(m.name)}</span>
        ${renderUptimeBars(m.recent_checks)}
        <span class="monitor-latency">${escapeHtml(latency)}</span>
        ${monitorStatusPill(m.recent_checks.at(-1)?.status || m.last_status)}
        <span class="monitor-host">${escapeHtml(m.schedule?.active ? nextLabel(m) : m.schedule ? "Paused" : "Manual")}</span>
      </button>
      <button type="button" class="b3-btn b3-btn-raised" data-size="xs" data-action="check"
        data-id="${escapeHtml(m.id)}" aria-label="Check ${escapeHtml(m.name)}" ${busy ? "disabled" : ""}>
        ${busy ? "Checking…" : "Check"}
      </button>
    </li>`;
  }).join("");
}

// The example never enters the service list, check history, or uptime statistics.
const sampleChecks = [211, 243, 410, 805, 3250, 3420, 2970, 614, 310, 215].map((latency_ms, i) => ({
  latency_ms, http_status: latency_ms > 2500 ? 502 : 200,
  status: latency_ms > 2500 ? "down" : "healthy",
  label: `10:${String(30 + i).padStart(2, "0")}`,
}));

function renderCheckEvidence() {
  const m = selectedService();
  const history = m?.recent_checks || [];
  const last = history.at(-1);
  const checks = last ? history.slice(-10) : sampleChecks;
  const limit = last ? m.sla_ms : 2500;
  const peak = Math.max(1, limit, ...checks.map(c => c.latency_ms)) * 1.2;
  const uptime = m?.uptime_24h_pct == null ? "" : `${m.uptime_24h_pct}% healthy · 24h`;
  const time = c => c.label || clockTime(c.checked_at);
  const response = c => c.http_status ? `HTTP ${c.http_status}` : "No response";
  const describe = c => `${time(c)} · ${response(c)} · ${formatLatency(c.latency_ms)}`;
  const demo = state.overview?.mode === "demo";
  const card = $("check-evidence");
  const showHistory = card.querySelector("details[open]")?.dataset.service === m?.id;
  card.innerHTML = `
    ${m ? `<div class="service-head"><h2>${escapeHtml(m.name)}</h2>${monitorStatusPill(last?.status || m.last_status)}</div>
      <p class="service-url">${escapeHtml(m.url)}</p>` : `<div class="service-head"><h2>Watch my service</h2></div>
      <p class="service-url">Check a public URL once or on a schedule.</p>`}
    <div class="check-heading"><strong>${last ? "Response time" : "Example · Outage and recovery"}</strong>
      <span>${last ? escapeHtml(uptime) : "Simulated"}</span></div>
    <div class="probe-plot" style="--limit:${100 * limit / peak}%">
      <div class="limit-rule"><span>${escapeHtml(formatLatency(limit))} limit</span></div>
      ${checks.map((c, i) => `<button type="button" class="probe is-${escapeHtml(c.status)}" data-check="${i}"
        aria-pressed="false" aria-label="${escapeHtml(describe(c))}">
        <span style="height:${100 * c.latency_ms / peak}%"></span></button>`).join("")}
    </div>
    <div class="probe-labels"><span>${escapeHtml(time(checks[0]))}</span>
      ${checks.length > 1 ? `<span>${escapeHtml(time(checks.at(-1)))}</span>` : ""}</div>
    <div class="probe-readout"><strong></strong><span></span></div>
    ${last ? `<details class="check-list" data-service="${escapeHtml(m.id)}" ${showHistory ? "open" : ""}>
      <summary>Recent checks · Expected HTTP ${escapeHtml(m.expected_status)}</summary>
      <ol class="check-history">${checks.slice().reverse().map(check => `<li>
        <time title="${escapeHtml(check.checked_at)}">${escapeHtml(formatRelTime(check.checked_at))}</time>
        <span>${escapeHtml(response(check))}</span>
        <span class="check-track"><i class="is-${escapeHtml(check.status)}" style="width:${100 * check.latency_ms / peak}%"></i></span>
        <span>${escapeHtml(formatLatency(check.latency_ms))}</span>
      </li>`).join("")}</ol>
    </details>` : ""}
    ${!last && m ? `<button type="button" id="check-first" class="b3-btn b3-btn-raised" data-size="sm">Check ${escapeHtml(m.name)}</button>` : ""}
    `;
  $("preview-recovery").hidden = Boolean(last) || !demo;
  const buttons = [...card.querySelectorAll(".probe")];
  const inspect = index => {
    const c = checks[index];
    buttons.forEach((btn, i) => btn.setAttribute("aria-pressed", String(i === index)));
    const readout = card.querySelector(".probe-readout");
    readout.querySelector("strong").textContent = describe(c);
    readout.querySelector("span").textContent = c.error_summary || capitalize(c.status);
    readout.dataset.status = c.status;
  };
  buttons.forEach((button, i) => {
    button.addEventListener("focus", () => inspect(i));
    button.addEventListener("click", () => inspect(i));
    button.addEventListener("pointerenter", e => { if (e.pointerType === "mouse") inspect(i); });
  });
  inspect(last ? checks.length - 1 : 5);
  $("check-first")?.addEventListener("click", async e => {
    e.currentTarget.disabled = true;
    await checkMonitorById(m.id);
    if ($("check-first")) $("check-first").disabled = false;
  });

  $("empty-monitor-btn").hidden = Boolean(last);
  $("empty-triage-btn").hidden = !last;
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
    container.innerHTML = `<li class="empty-state">No matching incidents.</li>`;
    return;
  }

  container.innerHTML = filtered
    .map((inc) => {
      const selected = inc.id === state.selectedIncidentId;
      const st = incidentStatusMeta(inc.status);
      const occ =
        inc.occurrence_count > 1
          ? `<span class="b3-pill" data-tone="quiet">×${inc.occurrence_count}</span>`
          : "";
      const running =
        inc.triage_state === "running"
          ? `<span class="b3-pill" data-tone="brand">Triaging</span>`
          : "";

      return `<li class="incident-row-item">
        <button type="button" class="incident-row ${selected ? "selected" : ""}" data-select-incident="${escapeHtml(inc.id)}">
          <div class="incident-row-top">
            <span class="b3-pill" data-tone="${severityTone(inc.severity)}">${escapeHtml(inc.severity)}</span>
            <span class="b3-pill" data-tone="${st.tone}">${st.icon}<span>${escapeHtml(st.label)}</span></span>
            ${occ}
            ${running}
          </div>
          <div class="incident-row-title">${escapeHtml(inc.title)}</div>
          <div class="incident-row-sub">
            <span>${escapeHtml(extractHost(inc.url))}</span>
            <span>${escapeHtml(formatRelTime(inc.last_seen_at))}</span>
          </div>
        </button>
      </li>`;
    })
    .join("");
}

function stageIconFor(status) {
  switch (status) {
    case "ok": return ICONS.circleCheck;
    case "warn": return ICONS.triangleAlert;
    case "error": return ICONS.alertCircle;
    case "running": return ICONS.loader;
    default: return ICONS.clock;
  }
}

function updateStageNode(stage, status, detail) {
  const node = document.querySelector(`.probe-tile[data-stage="${stage}"]`);
  if (!node) return;
  node.dataset.state = status;
  const iconEl = node.querySelector(`[data-stage-icon="${stage}"]`);
  if (iconEl) iconEl.innerHTML = stageIconFor(status);
  const detailEl = node.querySelector(`[data-stage-detail="${stage}"]`);
  if (detailEl && detail !== undefined) {
    detailEl.textContent = detail;
  }
}

function buildProbeStages(inc) {
  const running = inc.triage_state === "running";
  return [
    {
      stage: "vision",
      label: "Vision",
      status: inc.vision ? (inc.vision.error ? "error" : "ok") : running ? "running" : "idle",
      detail: inc.vision
        ? inc.vision.error
          ? "Error"
          : `HTTP ${inc.vision.status_code} · ${formatLatency(inc.vision.latency_ms)}`
        : running
          ? "Running"
          : "—",
    },
    {
      stage: "render",
      label: "Render",
      status: inc.screenshot ? (inc.screenshot.error ? "warn" : "ok") : "idle",
      detail: inc.screenshot
        ? inc.screenshot.error
          ? "Skipped"
          : `${inc.screenshot.width || 1280}×${inc.screenshot.height || 800}`
        : running
          ? "Queued"
          : "—",
    },
    {
      stage: "sandbox",
      label: "Sandbox",
      status: inc.sandbox ? (inc.sandbox.error ? "warn" : "ok") : "idle",
      detail: inc.sandbox
        ? inc.sandbox.error
          ? "Failed"
          : `${Math.round(inc.sandbox.duration_ms)} ms`
        : running
          ? "Queued"
          : "—",
    },
    {
      stage: "hn",
      label: "HN",
      status: inc.hn
        ? inc.hn.error
          ? "warn"
          : inc.hn.level === "high" || inc.hn.level === "medium"
            ? "warn"
            : "ok"
        : "idle",
      detail: inc.hn
        ? inc.hn.error
          ? "Skipped"
          : inc.hn.matched_count
            ? `${inc.hn.matched_count} hits`
            : "None"
        : running
          ? "Queued"
          : "—",
    },
    {
      stage: "rca",
      label: "RCA",
      status: inc.rca
        ? inc.rca.fallback_used
          ? "warn"
          : "ok"
        : inc.triage_state === "failed"
          ? "error"
          : "idle",
      detail: inc.rca
        ? `${inc.rca.severity} · ${inc.rca.remediation_steps.length} steps`
        : inc.triage_state === "failed"
          ? "Aborted"
          : running
            ? "Pending"
            : "—",
    },
  ];
}

function renderCodeBlock(cmd) {
  return `<div class="code-block">
    <pre><code>${escapeHtml(cmd)}</code></pre>
    <button type="button" class="b3-btn b3-btn-raised copy-btn" data-size="xs" data-copy="${escapeHtml(cmd)}">Copy</button>
  </div>`;
}

function renderRcaTab(inc) {
  const pane = $("tab-rca");
  const openDrawerState = pane.dataset.incidentId === inc.id
    ? [...pane.querySelectorAll("details")].map((d) => d.open)
    : null;
  pane.dataset.incidentId = inc.id;

  if (inc.triage_state === "failed") {
    pane.innerHTML = `<div class="alert-banner is-error">
      Automated triage failed across upstream checks. Inspect Timeline &amp; notes for error details and retry.
    </div>`;
    return;
  }

  if (!inc.rca) {
    pane.innerHTML = `<div class="section-block">
      <h3>Summary</h3>
      <p>${escapeHtml(inc.symptom || "No automated root-cause analysis yet.")}</p>
      <p class="meta-muted">Choose Actions → Re-run triage to capture HTTP telemetry, screenshots, sandbox diagnostics, and remediation steps.</p>
    </div>`;
    return;
  }

  const rca = inc.rca;
  const fallbackNotice = rca.fallback_used
    ? `<div class="alert-banner">Model synthesis unavailable; showing deterministic forensic summary from collected diagnostics.</div>`
    : "";

  const redundant = isRedundantSummary(rca.probable_root_cause, rca.summary);
  const leadText = redundant
    ? (rca.probable_root_cause.length >= rca.summary.length ? rca.probable_root_cause : rca.summary)
    : rca.probable_root_cause;
  const impactText = (rca.impact || "").trim();
  const includeImpact = impactText && !isRedundantSummary(leadText, impactText);
  const impactSpan = includeImpact
    ? ` <span class="summary-impact-inline">${escapeHtml(impactText)}</span>`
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

  const reproCmds = rca.reproduction_commands || [];
  const preventionItems = rca.prevention_actions || [];
  const reproHtml = reproCmds.map((cmd) => renderCodeBlock(cmd)).join("");
  const preventionHtml = preventionItems
    .map((item) => `<li>${escapeHtml(item)}</li>`)
    .join("");

  const followupParts = [];
  if (reproCmds.length) {
    followupParts.push(`${reproCmds.length} command${reproCmds.length === 1 ? "" : "s"}`);
  }
  if (preventionItems.length) {
    followupParts.push(`${preventionItems.length} prevention action${preventionItems.length === 1 ? "" : "s"}`);
  }
  const followupDrawerHtml =
    reproHtml || preventionHtml
      ? `<div class="section-block">
          <details class="drawer">
            <summary>
              <span>Reproduction commands &amp; prevention</span>
              <span class="meta-muted tabular-nums">${escapeHtml(followupParts.join(" · "))}</span>
            </summary>
            <div class="drawer-body">
              ${reproHtml ? `<div><div class="b3-label">Reproduction commands</div>${reproHtml}</div>` : ""}
              ${preventionHtml ? `<div><div class="b3-label" style="margin-bottom:4px">Prevention</div><ul class="prevention-list">${preventionHtml}</ul></div>` : ""}
            </div>
          </details>
        </div>`
      : "";

  pane.innerHTML = `${fallbackNotice}
    <div class="section-block">
      <h3>Summary</h3>
      <p class="summary-lead">${escapeHtml(leadText)}${impactSpan}</p>
    </div>

    <div class="section-block">
      <h3>Remediation</h3>
      <ol class="step-list">${stepsHtml}</ol>
    </div>

    ${followupDrawerHtml}
  `;

  if (openDrawerState) {
    [...pane.querySelectorAll("details")].forEach((d, idx) => {
      if (idx < openDrawerState.length) d.open = openDrawerState[idx];
    });
  }
}

function attachImageErrorFallback(imgEl, fallbackMessage) {
  if (!imgEl) return;
  imgEl.addEventListener("error", () => {
    const parent = imgEl.parentElement;
    if (!parent || parent.querySelector(".img-expired-fallback")) return;
    imgEl.hidden = true;
    const notice = document.createElement("div");
    notice.className = "alert-banner img-expired-fallback";
    notice.textContent =
      fallbackMessage || "Screenshot artifact expired or unavailable. Re-run triage to capture a fresh snapshot.";
    parent.prepend(notice);
  }, { once: true });
}

function renderEvidenceTab(inc) {
  const pane = $("tab-evidence");
  const openDrawerState = pane.dataset.incidentId === inc.id
    ? [...pane.querySelectorAll("details")].map((d) => d.open)
    : null;
  pane.dataset.incidentId = inc.id;
  const blocks = [];

  const stages = buildProbeStages(inc);
  const triageLabel =
    inc.triage_state === "running"
      ? "Triage running…"
      : inc.triage_state === "completed"
        ? "Completed"
        : inc.triage_state === "failed"
          ? "Failed"
          : "Not run";
  const triageTone =
    inc.triage_state === "completed"
      ? "success"
      : inc.triage_state === "failed"
        ? "error"
        : inc.triage_state === "running"
          ? "brand"
          : "quiet";
  const synthesizedNote = inc.rca?.generated_at
    ? `<span class="meta-muted">Synthesized ${escapeHtml(formatHumanUtc(inc.rca.generated_at))}</span>`
    : "";
  const probesHtml = stages
    .map(
      (s) => `<div class="probe-tile" data-stage="${escapeHtml(s.stage)}" data-state="${escapeHtml(s.status)}">
        <div class="probe-head">
          <span class="probe-icon" data-stage-icon="${escapeHtml(s.stage)}">${stageIconFor(s.status)}</span>
          <span>${escapeHtml(s.label)}</span>
        </div>
        <div class="probe-detail" data-stage-detail="${escapeHtml(s.stage)}" title="${escapeHtml(s.detail)}">${escapeHtml(s.detail)}</div>
      </div>`,
    )
    .join("");

  blocks.push(`<div class="section-block">
    <div class="section-title-row">
      <h3>Forensic probe telemetry</h3>
      <span id="evidence-pipeline-state" class="b3-pill" data-tone="${triageTone}">${escapeHtml(triageLabel)}</span>
    </div>
    <div class="probe-grid">${probesHtml}</div>
    ${synthesizedNote}
  </div>`);

  if (inc.screenshot) {
    const s = inc.screenshot;
    if (s.artifact_url) {
      blocks.push(`<div class="section-block">
        <h3>Screenshot capture</h3>
        <div class="b3-media-frame screenshot-frame">
          <img src="${escapeHtml(s.artifact_url)}" alt="Captured outage screenshot for ${escapeHtml(inc.url)}" data-zoom-screenshot="1">
          <div class="screenshot-bar">
            <span class="meta-muted tabular-nums">${s.width || 1280}×${s.height || 800} ${escapeHtml((s.format || "png").toUpperCase())} · ${Math.round(s.timing_ms || 0)} ms</span>
            <button type="button" class="b3-btn b3-btn-raised" data-size="xs" data-zoom-screenshot="1">Inspect full size</button>
          </div>
        </div>
      </div>`);
    } else {
      blocks.push(`<div class="section-block">
        <h3>Screenshot capture</h3>
        <div class="alert-banner">${escapeHtml(s.error || "Screenshot artifact was not returned.")}</div>
      </div>`);
    }
  }

  if (inc.hn) {
    const hn = inc.hn;
    const tone =
      hn.level === "high"
        ? "error"
        : hn.level === "medium"
          ? "warning"
          : hn.level === "low"
            ? "quiet"
            : "success";
    const signalLabel =
      hn.level === "none" ? "No broader outage" : `${capitalize(hn.level)} outage signal`;
    const signalIcon = hn.level === "none" ? ICONS.circleCheck : ICONS.triangleAlert;
    const storiesHtml = hn.stories.length
      ? `<ul class="hn-list">${hn.stories
          .map(
            (st) => `<li class="hn-item">
              <a href="${escapeHtml(st.hn_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(st.title)}</a>
              <span class="meta-muted">${st.points} pts · ${st.comments} comments · ${st.age_minutes}m ago</span>
            </li>`,
          )
          .join("")}</ul>`
      : "";

    blocks.push(`<div class="section-block">
      <div class="section-title-row">
        <h3>Broader outage correlation</h3>
        <span class="b3-pill" data-tone="${tone}">${signalIcon}<span>${escapeHtml(signalLabel)}</span></span>
      </div>
      <p>${escapeHtml(hn.summary)}</p>
      <div class="meta-muted">Query: "${escapeHtml(hn.query)}" · Scanned ${hn.total_scanned} discussions in ${Math.round(hn.timing_ms || 0)} ms</div>
      ${storiesHtml}
    </div>`);
  }

  if (inc.sandbox) {
    const sb = inc.sandbox;
    const traceTags = (sb.trace_ids || [])
      .map((t) => `<span class="b3-pill mono" data-tone="quiet">${escapeHtml(t)}</span>`)
      .join("");
    const cluesHtml = (sb.detected_clues || [])
      .map((c) => `<li>${escapeHtml(c)}</li>`)
      .join("");

    const lifecycleTone = !sb.sandbox_id ? "error" : sb.cleaned_up ? "success" : "warning";
    const lifecycleIcon = !sb.sandbox_id ? ICONS.alertCircle : sb.cleaned_up ? ICONS.circleCheck : ICONS.clock;
    const lifecycleLabel = !sb.sandbox_id
      ? "Not created"
      : sb.cleaned_up
        ? "MicroVM cleaned up"
        : "Cleanup pending";

    blocks.push(`<div class="section-block">
      <details class="drawer" open>
        <summary>
          <span>Sandbox diagnostics · <span class="mono">${escapeHtml(sb.fingerprint)}</span></span>
          <span class="b3-pill" data-tone="${lifecycleTone}">${lifecycleIcon}<span>${lifecycleLabel}</span></span>
        </summary>
        <div class="drawer-body">
          ${sb.error ? `<div class="alert-banner is-error">${escapeHtml(sb.error)}</div>` : ""}
          <p class="summary-lead">${escapeHtml(sb.classification)}</p>
          <div class="fact-grid fact-grid-compact">
            <div class="fact-item"><span class="b3-label">Exit code</span><span class="fact-value tabular-nums">${sb.exit_code ?? "—"}</span></div>
            <div class="fact-item"><span class="b3-label">Duration</span><span class="fact-value tabular-nums">${Math.round(sb.duration_ms || 0)} ms</span></div>
            <div class="fact-item"><span class="b3-label">SLA ratio</span><span class="fact-value tabular-nums">${sb.sla_breach_ratio !== null ? `${sb.sla_breach_ratio}×` : "—"}</span></div>
            <div class="fact-item"><span class="b3-label">JSON contract</span><span class="fact-value">${sb.json_valid === null ? "Non-JSON" : sb.json_valid ? "Valid JSON" : "Malformed JSON"}</span></div>
          </div>
          ${traceTags ? `<div class="tag-row">${traceTags}</div>` : ""}
          ${cluesHtml ? `<ul class="prevention-list">${cluesHtml}</ul>` : ""}
        </div>
      </details>
    </div>`);
  }

  if (inc.vision) {
    const v = inc.vision;
    blocks.push(`<div class="section-block">
      <h3>HTTP &amp; content telemetry</h3>
      ${v.error ? `<div class="alert-banner is-error">${escapeHtml(v.error)}</div>` : ""}
      <div class="fact-grid fact-grid-compact">
        <div class="fact-item"><span class="b3-label">HTTP status</span><span class="fact-value tabular-nums">${v.status_code}</span></div>
        <div class="fact-item"><span class="b3-label">Latency</span><span class="fact-value tabular-nums">${escapeHtml(formatLatency(v.latency_ms))}</span></div>
        <div class="fact-item"><span class="b3-label">Capture tier</span><span class="fact-value">${escapeHtml(capitalize(v.tier))}</span></div>
        <div class="fact-item"><span class="b3-label">Content type</span><span class="fact-value">${escapeHtml(v.content_type || "—")}</span></div>
      </div>
      ${
        v.markdown_excerpt || v.text_excerpt
          ? `<details class="drawer">
              <summary><span>Captured page excerpt</span><span class="meta-muted">${(v.markdown_excerpt || v.text_excerpt).length} chars</span></summary>
              <div class="drawer-body"><pre class="mono" style="margin:0;white-space:pre-wrap;font-size:12px">${escapeHtml((v.markdown_excerpt || v.text_excerpt).slice(0, 1800))}</pre></div>
            </details>`
          : ""
      }
    </div>`);
  }

  pane.innerHTML =
    blocks.length > 0
      ? blocks.join("")
      : `<div class="b3-well">No forensic evidence collected yet. Click "Re-run" to gather evidence.</div>`;

  if (openDrawerState) {
    [...pane.querySelectorAll("details")].forEach((d, idx) => {
      if (idx < openDrawerState.length) d.open = openDrawerState[idx];
    });
  }

  const shotImg = pane.querySelector('img[data-zoom-screenshot="1"]');
  attachImageErrorFallback(shotImg);
}

function renderTimelineTab(inc) {
  const pane = $("tab-timeline");
  const events = inc.events || [];
  const itemsHtml = events
    .map(
      (ev) => `<li class="${B3UI.cn("timeline-entry", ev.kind === "note" && "is-note")}">
        <span class="timeline-stage">${escapeHtml(capitalize(ev.stage))}</span>
        <div>
          <div class="timeline-head">
            <span class="timeline-title">${escapeHtml(ev.title)}</span>
            <span class="meta-muted">${escapeHtml(formatRelTime(ev.created_at))}</span>
          </div>
          ${ev.detail ? `<div class="timeline-detail">${escapeHtml(ev.detail)}</div>` : ""}
        </div>
      </li>`,
    )
    .join("");

  const existingForm = pane.querySelector("#operator-note-form");
  const existingList = pane.querySelector(".timeline-list");
  if (existingForm && existingList && pane.dataset.incidentId === inc.id) {
    existingList.innerHTML = itemsHtml || `<li class="empty-state">No timeline entries yet.</li>`;
    return;
  }

  B3UI.unmount(pane);
  pane.dataset.incidentId = inc.id;
  pane.innerHTML = `
    <form id="operator-note-form" class="note-form">
      <div class="note-form-row">
        <b3-input type="text" id="note-author" aria-label="Operator" class="input-compact" data-size="sm" placeholder="Operator (e.g. on-call)" value="on-call" style="max-width:180px"></b3-input>
        <button type="submit" class="b3-btn b3-btn-raised" data-size="xs">Add note</button>
      </div>
      <b3-textarea id="note-text" aria-label="Operator note" rows="2" required placeholder="Log mitigation actions, rollback IDs, or handoff notes…"></b3-textarea>
    </form>
    <ol class="timeline-list">${itemsHtml || `<li class="empty-state">No timeline entries yet.</li>`}</ol>
  `;

  B3UI.mount(pane);
  $("operator-note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const noteEl = $("note-text");
    const authorEl = $("note-author");
    const submitBtn = e.currentTarget.querySelector('button[type="submit"]');
    const note = noteEl.value.trim();
    const author = authorEl.value.trim() || "on-call";
    if (!note) return;
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(inc.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ note, author }),
      });
      noteEl.value = "";
      state.activeIncident = res.incident;
      renderActiveWarRoom();
      showToast("Operator note saved", "ok");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function renderRecovery(inc) {
  const closed = inc.status === "resolved";
  const input = $("resolution-note");
  if (input.dataset.incident !== inc.id) {
    input.dataset.incident = inc.id;
    input.value = "";
  }
  $("btn-resolve-label").textContent = closed ? "Reopen" : "Resolve incident";
  $("resolution-field").hidden = closed;
  $("closure-record").hidden = !closed;
  const event = inc.events?.findLast(e => e.stage === "lifecycle" && e.data?.status === "resolved");
  $("closure-record").textContent = closed ? [event?.title || "Resolved",event?.detail].filter(Boolean).join(" · ") : "";
  $("handoff").href = `./api/incidents/${encodeURIComponent(inc.id)}/postmortem.md`;
  const panel = $("recovery-evidence");
  const monitor = selectedService();
  panel.replaceChildren();
  if (!monitor || monitor.id !== inc.monitor_id) return;
  const failures = (inc.events || []).map(e => e.data?.probe).filter(c => c?.monitor_id === monitor.id);
  const from = failures[0]?.checked_at || inc.first_seen_at;
  const recent = monitor.recent_checks.filter(c => c.checked_at >= from && (!closed || c.checked_at <= inc.resolved_at));
  const byId = new Map([...failures.slice(-1), ...recent].map(c => [c.id,c]));
  const checks = [...byId.values()].sort((a,b) => a.checked_at.localeCompare(b.checked_at));
  if (!checks.length) return;
  const lastFail = checks.findLastIndex(c => c.status !== "healthy");
  const recovered = checks.at(-1).status === "healthy" && checks.at(-1).checked_at >= inc.last_seen_at;
  const headline = closed ? "Resolved" : recovered ? "Recovered · Awaiting review" : "Recovery unconfirmed";
  const tone = closed ? "live" : recovered ? "warning" : "error";
  const response = c => c.http_status ? "HTTP " + Number(c.http_status) : "No response";
  const time = c => new Date(c.checked_at).toISOString().slice(11,23);
  const label = (c,i) => c.status !== "healthy" ? escapeHtml(capitalize(c.status))
    : i > 0 && checks[i-1].status !== "healthy" ? "Recovered" : "Healthy";
  panel.innerHTML = `
    <div class="probe-title">
      <span class="b3-pill" data-tone="${tone}">${headline}</span>
      <button class="b3-btn b3-btn-raised" data-size="sm" id="recheck" type="button">Check again</button>
    </div>
    <div class="incident-probes">
      <div>
        <div class="probe-caption">Recent checks · UTC</div>
        <div class="probe-sequence">${checks.map((c,i) => `
          <button class="${B3UI.cn("step-probe",c.status !== "healthy" && "bad")}" type="button" data-probe="${escapeHtml(c.id)}" aria-controls="probe-detail">
            <time title="${escapeHtml(c.checked_at)}">${time(c)}</time>
            <i aria-hidden="true">${c.status === "healthy" ? "✓" : "!"}</i>
            <strong>${response(c)} <span>${label(c,i)}</span></strong>
            <span>${escapeHtml(formatLatency(c.latency_ms))}</span>
          </button>`).join("")}
        </div>
      </div>
      <section id="probe-detail" aria-live="polite"></section>
    </div>`;
  const buttons = [...panel.querySelectorAll("[data-probe]")];
  const inspect = (index) => {
    const c = checks[index];
    panel.dataset.selected = c.id;
    buttons.forEach((btn,i) => btn.setAttribute("aria-pressed",String(i === index)));
    $("probe-detail").innerHTML = `
      <strong>${c.status === "healthy" ? "Passing check" : "Failed check"}</strong>
      <code>${escapeHtml(monitor.url)}</code>
      <div>Expected <b>HTTP ${monitor.expected_status} · ${escapeHtml(formatLatency(monitor.sla_ms))} limit</b></div>
      <div>Received <b>${response(c)} · ${escapeHtml(formatLatency(c.latency_ms))}</b></div>
      ${c.error_summary ? `<p>${escapeHtml(c.error_summary)}</p>` : ""}
      <button id="inspect-triage" type="button" class="b3-btn b3-btn-raised" data-size="sm">Incident evidence →</button>`;
    $("inspect-triage").onclick = () => {
      const tab = document.querySelector('[data-tab="evidence"]');
      tab.click();
      tab.scrollIntoView({block:"center"});
    };
  };
  buttons.forEach((button,i) => button.onclick = () => inspect(i));
  const preserved = checks.findIndex(c => c.id === panel.dataset.selected);
  inspect(preserved >= 0 ? preserved : Math.max(0,lastFail));
  $("recheck").onclick = async e => {
    const btn = e.currentTarget;
    btn.disabled = true;
    await checkMonitorById(monitor.id);
    btn.disabled = false;
  };
}

function renderActiveWarRoom() {
  renderWatchPanel();
  const inc = state.activeIncident;
  if (!inc) {
    renderCheckEvidence();
    $("warroom-empty").hidden = false;
    $("warroom-active").hidden = true;
    return;
  }

  $("warroom-empty").hidden = true;
  $("warroom-active").hidden = false;

  const sev = $("inc-sev");
  sev.textContent = inc.severity;
  sev.className = "b3-pill";
  sev.dataset.tone = severityTone(inc.severity);

  const st = incidentStatusMeta(inc.status);
  const statusEl = $("inc-status-text");
  if (inc.triage_state === "running") {
    statusEl.textContent = "Triaging…";
    statusEl.dataset.tone = "brand";
  } else {
    statusEl.textContent = st.label;
    statusEl.dataset.tone = st.tone;
  }

  const occ = $("inc-occ");
  occ.hidden = inc.occurrence_count <= 1;
  occ.textContent = `×${inc.occurrence_count}`;
  occ.title = `${inc.occurrence_count} occurrences`;

  $("inc-title").textContent = inc.title;
  const urlEl = $("inc-url");
  urlEl.href = inc.url;
  urlEl.textContent = extractHost(inc.url);
  urlEl.title = inc.url;

  const relEl = $("inc-rel-time");
  relEl.textContent = formatRelTime(inc.last_seen_at);
  relEl.title = `First seen ${formatRelTime(inc.first_seen_at)} · Last seen ${formatRelTime(inc.last_seen_at)}`;

  $("btn-ack").disabled = inc.status !== "open";
  renderRecovery(inc);
  $("btn-export-md").href = `./api/incidents/${encodeURIComponent(inc.id)}/postmortem.md`;
  $("sev-select").value = inc.severity;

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

function startActivity(title) {
  return window.B3Activity?.start({ title, mode: state.overview?.mode === "demo" ? "demo" : "live" });
}

function checkSummary(code, ms) {
  const status = Number.isInteger(code) && code >= 100 && code < 600 ? `HTTP ${code}` : "No HTTP status";
  return Number.isFinite(ms) ? `${status} · ${formatLatency(ms)}` : status;
}

// Stream stages contain free-form titles, URLs and probe data. Only show known
// transitions and explicitly selected numeric evidence in the activity panel.
const triageSteps = {
  vision: ["Vision", "Reading endpoint", "Response received"],
  render: ["Render", "Capturing page", "Screenshot saved"],
  sandbox: ["Sandbox", "Running diagnostic probe", "Probe complete"],
  hn: ["Hacker News", "Checking outage reports", "Correlation complete"],
  rca: ["Analysis", "Reviewing evidence", "Analysis saved"],
  alert: ["Alert", "", "Notification delivered"],
};

function connectIncidentStream(incidentId, activity) {
  if (state.triageStreams.has(incidentId)) {
    activity?.end("Already following this triage", { tone: "warning" });
    return;
  }
  const run = activity || startActivity("Follow triage");
  const seen = new Set();
  let incomplete = false;
  let lastSseAt = Date.now();
  let polling = false;
  let misses = 0;
  let settled = false;
  const path = `./api/incidents/${encodeURIComponent(incidentId)}`;
  const es = new EventSource(`${path}/stream`);
  const selected = () => state.selectedIncidentId === incidentId;

  function record(stage, status, data) {
    const key = stage + ":" + status;
    if (settled || seen.has(key) || !Object.hasOwn(triageSteps, stage)) return;
    const [tool, action, result] = triageSteps[stage];
    seen.add(key);
    if (status === "running") return run?.log(tool, action);
    if (status === "warn" || status === "error") {
      incomplete = true;
      const message = stage === "rca" && status === "warn" ? "Saved fallback summary" : "Step unsuccessful";
      run?.log(tool, message, { tone: status === "error" ? "error" : "warning" });
    } else if (status === "ok") {
      const message = stage === "vision" ? checkSummary(data?.status_code, data?.latency_ms)
        : stage === "hn" && Number.isInteger(data?.matched_count) ? `${data.matched_count} matching reports` : result;
      const issue = stage === "vision" && (!data?.status_code || data.status_code >= 400);
      run?.log(tool, message, { tone: issue ? "warning" : "success" });
    }
  }

  function timeline(event) {
    const status = { step: "running", warning: "warn", evidence: "ok", error: "error", info: "ok" }[event.kind];
    if (status) record(event.stage, status, event.data);
  }

  function finish(status) {
    if (settled) return;
    settled = true;
    es.close();
    clearInterval(timer);
    state.triageStreams.delete(incidentId);
    if (status === "completed") {
      run?.end(incomplete ? "Triage finished with warnings" : "Triage complete", { tone: incomplete ? "warning" : "success" });
    } else {
      run?.end(status === "failed" ? "Triage failed" : "Triage unavailable", { tone: "error" });
    }
    if (selected() && status !== "unavailable") void refreshDashboard();
  }

  function snapshot(detail) {
    if (settled || detail?.id !== incidentId) return;
    // A retriage appends to the previous incident's log.
    const events = detail.events || [];
    const start = events.findLastIndex(e => e.stage === "vision" && e.kind === "step");
    if (start >= 0) events.slice(start).forEach(timeline);
    if (selected()) {
      state.activeIncident = detail;
      if (["note-text", "note-author"].includes(document.activeElement?.id)) renderTimelineTab(detail);
      else renderActiveWarRoom();
    }
  }
  state.triageStreams.add(incidentId);
  function listen(name, handler) {
    es.addEventListener(name, ev => {
      if (settled) return;
      lastSseAt = Date.now();
      let data;
      try { data = JSON.parse(ev.data); } catch { return; }
      handler(data);
    });
  }
  listen("snapshot", snapshot);
  listen("ping", () => {});
  listen("stage", payload => {
    if (payload.incident_id !== incidentId) return;
    record(payload.stage, payload.status, payload);
    if (!selected() || state.activeIncident?.id !== incidentId) return;
    if (payload.stage !== "complete" && payload.stage !== "alert") {
      updateStageNode(payload.stage, payload.status, payload.detail || payload.title);
    }
    const evidence = $("evidence-pipeline-state");
    if (evidence) evidence.textContent = payload.title;
  });
  listen("timeline", event => {
    timeline(event);
    if (!selected() || state.activeIncident?.id !== incidentId) return;
    if (!state.activeIncident.events.some(e => e.id === event.id)) {
      state.activeIncident.events.push(event);
      if (state.activeTab === "timeline") renderTimelineTab(state.activeIncident);
    }
  });
  listen("done", data => finish(data.triage_state));
  es.onerror = () => {
    if (settled) return;
    es.close();
    lastSseAt = 0;
    run?.log("Updates", "Stream interrupted · checking for results", { tone: "warning" });
  };

  const timer = setInterval(async () => {
    if (settled || polling || Date.now() - lastSseAt < 8000) return;
    polling = true;
    try {
      const { incident } = await apiJson(path, { signal: AbortSignal.timeout(15000) });
      if (settled || Date.now() - lastSseAt < 8000) return;
      misses = 0;
      snapshot(incident);
      if (["completed", "failed"].includes(incident?.triage_state)) finish(incident.triage_state);
    } catch (err) {
      if ([401, 403, 404].includes(err.status) || ++misses >= 5) finish("unavailable");
    } finally {
      polling = false;
    }
  }, 1000);
}

async function selectIncident(id) {
  state.selectedIncidentId = id;
  const match = state.incidents.find((inc) => inc.id === id);
  state.selectedMonitorId = match?.monitor_id || state.monitors.find((m) => m.url === match?.url)?.id || null;
  renderMonitors();
  renderIncidentsList();
  try {
    const res = await apiJson(`./api/incidents/${encodeURIComponent(id)}`);
    if (state.selectedIncidentId !== id) return;
    state.activeIncident = res.incident;
    renderActiveWarRoom();
    if (res.incident.triage_state === "running") {
      connectIncidentStream(id);
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function refreshDashboard(selectId = null, monitorSnapshot = null) {
  const previous = state.monitors;
  try {
    const [overview, monitorsRes, incidentsRes] = await Promise.all([
      apiJson("./api/overview"),
      monitorSnapshot ?? apiJson("./api/monitors"),
      apiJson("./api/incidents"),
    ]);
    // A manual check or selection can finish while the scheduled refresh is in flight.
    if (monitorSnapshot && (previous !== state.monitors || state.busyMonitorIds.size)) return;
    $("retry-panel").hidden = true;
    document.querySelector(".workspace").hidden = false;
    state.overview = overview;
    state.monitors = monitorsRes.monitors || [];
    state.interval = monitorsRes.interval_seconds || 0;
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
        : selectedService() ? null : latestRich?.id || null);

    if (targetId) {
      await selectIncident(targetId);
    } else {
      state.selectedIncidentId = null;
      state.activeIncident = null;
      if (!selectedService()) {
        const service = ["down", "degraded", "unknown", "healthy"].map((status) =>
          state.monitors.find((m) => m.last_status === status)).find(Boolean);
        state.selectedMonitorId = service?.id || null;
        renderMonitors();
      }
      renderActiveWarRoom();
    }
  } catch (err) {
    $("retry-panel").hidden = false;
    document.querySelector(".workspace").hidden = !state.overview;
  }
}

async function checkMonitorById(id, batch = null) {
  const run = batch ? batch.run : startActivity("Check service");
  run?.log("Monitor", batch?.total > 1 ? `Checking service ${batch.index} of ${batch.total}` : "Checking service");
  let result = "Check failed";
  let tone = "error";
  state.busyMonitorIds.add(id);
  renderMonitors();
  try {
    const outcome = await apiJson(`./api/monitors/${encodeURIComponent(id)}/check`, {
      method: "POST",
    });
    const label = outcome.check.status === "healthy" ? "Online" : capitalize(outcome.check.status);
    const check = outcome.check;
    tone = check.status === "healthy" ? "success" : "warning";
    result = check.status === "healthy" ? "Service online" : check.status === "down" ? "Service down" : "Service degraded";
    run?.log("Vision", checkSummary(check.http_status, check.latency_ms), { tone });
    if (outcome.incident) {
      run?.log("Incident", check.status === "healthy" ? "Healthy check · Incident open" : outcome.deduplicated ? "Existing incident updated" : "New incident opened");
      const msg =
        outcome.check.status === "healthy"
          ? `${outcome.monitor.name}: Healthy · Incident open`
          : outcome.deduplicated
            ? `${outcome.monitor.name}: ${label} (updated active incident)`
            : `${outcome.monitor.name}: ${label} — opened new incident`;
      showToast(msg, outcome.check.status === "healthy" ? "ok" : "error");
      await refreshDashboard(outcome.incident.id);
    } else {
      showToast(
        `${outcome.monitor.name}: ${label} (HTTP ${outcome.check.http_status} in ${formatLatency(outcome.check.latency_ms)})`,
        "ok",
      );
      await refreshDashboard();
    }
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    if (batch) run?.log("Check", result, { tone });
    else run?.end(result, { tone });
    state.busyMonitorIds.delete(id);
    renderMonitors();
  }
  return tone;
}

async function launchTriage(payload) {
  const run = startActivity(payload.incident_id ? "Repeat triage" : "Triage incident");
  run?.log("Incident", "Requesting triage");
  try {
    const res = await apiJson("./api/incidents/triage", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    showToast(
      res.deduplicated ? "Re-running triage on active incident" : "Triage started",
      "ok",
    );
    connectIncidentStream(res.incident.id, run);
    await refreshDashboard(res.incident.id);
  } catch (err) {
    run?.end("Triage request failed", { tone: "error" });
    showToast(err.message, "error");
  }
}

function openTriageDialog(prefillUrl = "") {
  const chips = $("triage-quick-targets");
  chips.innerHTML = state.monitors
    .map(
      (m) =>
        `<button type="button" class="b3-btn b3-btn-raised" data-size="xs" data-fill-url="${escapeHtml(m.url)}">${escapeHtml(m.name)}</button>`,
    )
    .join("");
  if (prefillUrl) {
    $("triage-url-input").value = prefillUrl;
  }
  $("triage-dialog").showModal();
}

function openMonitorTarget(monitorId, showHistory = false) {
  const mon = state.monitors.find((m) => m.id === monitorId);
  if (!mon) return;
  const active = state.incidents.find((inc) =>
    inc.status !== "resolved" && (inc.monitor_id === mon.id || inc.url === mon.url));
  if (active && !showHistory) {
    state.activeTab = "evidence";
    void selectIncident(active.id);
  } else {
    state.selectedMonitorId = mon.id;
    state.selectedIncidentId = null;
    state.activeIncident = null;
    renderMonitors();
    renderIncidentsList();
    renderActiveWarRoom();
  }
  if (window.matchMedia("(max-width: 980px)").matches) {
    document.querySelector(".warroom-col").scrollIntoView({ block: "start" });
  }
}

function wireTablistKeyboard(container) {
  container.addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    const tabs = [...container.querySelectorAll('[role="tab"]')];
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0 || !tabs.length) return;
    e.preventDefault();
    const nextIdx =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? tabs.length - 1
          : (idx + (e.key === "ArrowLeft" ? -1 : 1) + tabs.length) % tabs.length;
    tabs[nextIdx].focus();
    tabs[nextIdx].click();
  });
}

function cadence() {
  const seconds = state.interval;
  if (seconds % 3600 === 0) return `${seconds / 3600} hr`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} sec`;
}

function clockTime(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function nextLabel(m) {
  if (m.checking) return "Checking…";
  if (!m.schedule?.active) return m.schedule ? "Paused" : "Manual";
  const due = m.schedule.next_check_at;
  if (Date.now() - Date.parse(due) > 5000) return "Check overdue";
  const date = new Date(due);
  const day = date.toDateString() === new Date().toDateString() ? "" : date.toLocaleDateString([], { weekday: "short" }) + " ";
  return `Next ${day}${clockTime(due)}`;
}

function renderWatchPanel() {
  const panel = $("watch-panel");
  const m = selectedService();
  panel.hidden = !m;
  if (!m) return;
  const last = m.recent_checks.at(-1);
  const incident = state.incidents.find(i => i.status !== "resolved" && i.monitor_id === m.id);
  const recovered = !state.activeIncident && incident && last?.status === "healthy" && last.checked_at >= incident.first_seen_at;
  const next = m.schedule?.active ? `Every ${cadence()} · ${nextLabel(m)}`
    : m.schedule ? "Schedule inactive" : "Manual checks";
  const manage = m.schedule ? "Stop watching" : state.interval ? "Schedule" : "";
  const mode = state.overview?.mode === "demo" ? "Simulated · " : "";
  panel.innerHTML = `
    <div class="watch-row">
      <div>
        <strong>${mode}${escapeHtml(next)}</strong>
        <p>${last ? `Last check ${escapeHtml(clockTime(last.checked_at))} · HTTP ${last.http_status || "error"} · ${escapeHtml(formatLatency(last.latency_ms))}` : "No response recorded"}</p>
      </div>
      <div class="watch-actions">
        ${state.activeIncident ? '<button type="button" class="b3-btn b3-btn-raised" data-size="sm" data-history>Checks</button>' : ""}
        ${manage ? `<button type="button" class="b3-btn b3-btn-raised" data-size="sm" data-manage>${manage}</button>` : ""}
      </div>
    </div>
    ${m.schedule?.last_error ? `<p class="check-error" role="status">${escapeHtml(m.schedule.last_error)}</p>` : ""}
    ${recovered ? `<p class="recovery-note">${ICONS.circleCheck} Service responded. Check stability before resolving.</p>` : ""}
    ${incident && !state.activeIncident ? '<button class="b3-btn b3-btn-quiet" type="button" data-size="sm" data-incident>View active incident</button>' : ""}`;
  panel.querySelector("[data-manage]")?.addEventListener("click", () => openWatchDialog(m));
  panel.querySelector("[data-history]")?.addEventListener("click", () => openMonitorTarget(m.id, true));
  panel.querySelector("[data-incident]")?.addEventListener("click", () => selectIncident(incident.id));
}

function syncWatchDialog() {
  const form = $("add-monitor-form");
  const demo = state.overview?.mode === "demo";
  const editing = Boolean(form.dataset.id);
  const stop = form.dataset.action === "stop";
  const repeat = editing || $("watch-repeat").checked;
  const needsToken = !demo && repeat;
  $("watch-auth").hidden = !needsToken;
  $("watch-token").required = needsToken;
  if (!needsToken) $("watch-token").value = "";
  $("watch-choice").hidden = editing || !state.interval;
  $("watch-frequency").textContent = `Repeat every ${cadence()}`;
  const submit = form.querySelector('[type="submit"]');
  submit.textContent = stop ? "Stop watching" : repeat ? "Start watching" : "Check once";
  let note = demo ? "Simulated responses only. No requests leave the demo." : "Use a public URL without secrets. Checks use B3IQ credits.";
  if (stop) note = "Future checks will stop. Check history stays available.";
  else if (repeat) note += ` First check now, then every ${cadence()} until stopped.`;
  else if (!state.interval) note += demo
    ? " Repeat checks are disabled."
    : " To schedule checks, configure MONITOR_TOKEN and AUTO_POLL_INTERVAL_S on the service.";
  if (demo && !editing && form.elements.url.value === "https://recovery.example/health") {
    note = repeat
      ? `Simulated HTTP 502 now, then HTTP 200. Repeats every ${cadence()} until stopped.`
      : "Simulated HTTP 502 now. Check again for HTTP 200.";
  }
  $("watch-note").textContent = note;
}

function openWatchDialog(m = null) {
  const form = $("add-monitor-form");
  form.reset();
  $("watch-repeat").checked = false;
  form.dataset.id = m?.id || "";
  form.dataset.action = m?.schedule ? "stop" : "start";
  $("watch-create").hidden = Boolean(m);
  $("watch-target").hidden = !m;
  $("watch-target").textContent = m?.url || "";
  $("watch-options").open = false;
  $("watch-error").hidden = true;
  $("try-recovery").hidden = state.overview?.mode !== "demo";
  $("add-monitor-title").textContent = m?.schedule ? "Stop watching?" : m ? "Schedule checks" : "Watch my service";
  for (const input of $("watch-create").querySelectorAll("input")) input.disabled = Boolean(m);
  syncWatchDialog();
  $("add-monitor-dialog").showModal();
}

function wireEvents() {
  $("preview-recovery").addEventListener("click", () => {
    openWatchDialog();
    $("try-recovery").click();
  });
  $("watch-repeat").addEventListener("change", syncWatchDialog);
  $("add-monitor-form").elements.url.addEventListener("input", syncWatchDialog);
  $("try-recovery").addEventListener("click", () => {
    const form = $("add-monitor-form");
    form.reset();
    form.elements.url.value = "https://recovery.example/health";
    form.elements.namedItem("name").value = "Checkout";
    $("watch-repeat").checked = false;
    syncWatchDialog();
  });
  $("add-monitor-dialog").addEventListener("close", () => { $("watch-token").value = ""; });
  $("open-monitor-btn").addEventListener("click", () => openWatchDialog());
  $("empty-monitor-btn").addEventListener("click", () => openWatchDialog());
  $("open-triage-btn").addEventListener("click", () => openTriageDialog());
  $("empty-triage-btn").addEventListener("click", () => openTriageDialog(selectedService()?.url));
  $("retry-btn").addEventListener("click", async (event) => {
    event.target.disabled = true;
    await refreshDashboard();
    event.target.disabled = false;
  });

  $("check-all-btn").addEventListener("click", async () => {
    const btn = $("check-all-btn");
    const labelSpan = btn.querySelector("span");
    btn.disabled = true;
    if (labelSpan) labelSpan.textContent = "Checking…";
    const run = startActivity("Check all services");
    const monitors = state.monitors.filter(m => !state.busyMonitorIds.has(m.id));
    let online = 0, failed = 0;
    try {
      for (const [i, m] of monitors.entries()) {
        const tone = await checkMonitorById(m.id, { run, index: i + 1, total: monitors.length });
        if (tone === "success") online++;
        if (tone === "error") failed++;
      }
    } finally {
      const result = monitors.length ? `${online} of ${monitors.length} online` : "Checks already running";
      run?.end(failed ? `${result} · ${failed} checks failed` : result, {
        tone: failed ? "error" : online === monitors.length ? "success" : "warning",
      });
      btn.disabled = false;
      if (labelSpan) labelSpan.textContent = "Check all";
    }
  });

  // Dismiss open native <details class="b3-menu"> dropdowns on outside click
  document.addEventListener("click", (e) => {
    if (!e.target.closest("details.b3-menu")) {
      closeAllMenus(false);
    }
  });

  for (const tablist of document.querySelectorAll('[role="tablist"]')) {
    wireTablistKeyboard(tablist);
  }

  $("triage-quick-targets").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-fill-url]");
    if (!btn) return;
    $("triage-url-input").value = btn.dataset.fillUrl;
  });

  $("add-monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const submitBtn = form.querySelector('button[type="submit"]');
    const fd = new FormData(form);
    const id = form.dataset.id;
    const repeat = id ? form.dataset.action === "start" : $("watch-repeat").checked;
    const token = $("watch-token").value.trim();
    submitBtn.disabled = true;
    $("watch-error").hidden = true;
    const label = submitBtn.textContent;
    submitBtn.textContent = id && !repeat ? "Stopping…" : "Checking…";
    const run = startActivity(repeat ? "Watch service" : id ? "Stop watching" : "Add service");
    run?.log("Monitor", repeat ? "Requesting a schedule and first check" : id ? "Stopping recurring checks" : "Saving service");
    try {
      const path = id ? `./api/monitors/${encodeURIComponent(id)}/schedule` : "./api/monitors";
      const { monitor } = await apiJson(path, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: JSON.stringify(id ? { enabled: repeat } : {
          name: String(fd.get("name") || ""),
          url: String(fd.get("url") || ""),
          expected_status: Number(fd.get("expected_status") || 200),
          sla_ms: Number(fd.get("sla_ms") || 2500),
          expected_text: String(fd.get("expected_text") || "") || undefined,
          watch: repeat,
        }),
      });
      $("add-monitor-dialog").close();
      state.selectedMonitorId = monitor.id;
      state.activeIncident = null;
      state.selectedIncidentId = null;
      await refreshDashboard();
      if (repeat) {
        run?.log("Monitor", "Recurring checks enabled");
        const service = state.monitors.find(m => m.id === monitor.id);
        if (!service?.schedule?.active || service.schedule.last_error || !monitor.last_checked_at) {
          run?.end("First check unavailable", { tone: "warning" });
        } else {
          const tone = monitor.last_status === "healthy" ? "success" : "warning";
          run?.log("Vision", checkSummary(monitor.last_http_status, monitor.last_latency_ms), { tone });
          run?.end(tone === "success" ? "Watching · online" : "Watching · needs attention", { tone });
        }
      } else if (id) {
        run?.end("Recurring checks stopped");
      } else {
        const tone = await checkMonitorById(monitor.id, { run, index: 1, total: 1 });
        run?.end(tone === "error" ? "Added · check failed" : "Service added", { tone });
      }
      openMonitorTarget(monitor.id);
    } catch (err) {
      run?.end("Monitor request failed", { tone: "error" });
      $("watch-error").textContent = err.message;
      $("watch-error").hidden = false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = label;
      $("watch-token").value = "";
    }
  });

  $("triage-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const fd = new FormData(form);
    const payload = {
      url: String(fd.get("url") || ""),
      title: String(fd.get("title") || "") || undefined,
      symptom: String(fd.get("symptom") || "") || undefined,
      force_new: $("force-new").checked,
    };
    form.reset();
    $("force-new").checked = false;
    $("triage-dialog").close();
    await launchTriage(payload);
  });

  $("monitors-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-action]");
    if (btn) {
      e.stopPropagation();
      const id = btn.dataset.id;
      if (btn.dataset.action === "check") {
        await checkMonitorById(id);
      }
      return;
    }
    const row = e.target.closest("[data-monitor-id]");
    if (row) {
      openMonitorTarget(row.dataset.monitorId);
    }
  });

  $("incidents-list").addEventListener("click", (e) => {
    const row = e.target.closest("[data-select-incident]");
    if (!row) return;
    void selectIncident(row.dataset.selectIncident);
    if (matchMedia("(max-width:980px)").matches) {
      document.querySelector(".warroom-col").scrollIntoView({ block: "start" });
    }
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
    closeAllMenus();
    if (!state.activeIncident) return;
    const btn = $("btn-ack");
    btn.disabled = true;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ action: "acknowledge" }),
      });
      state.activeIncident = res.incident;
      showToast("Incident acknowledged", "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = !state.activeIncident || state.activeIncident.status !== "open";
    }
  });

  $("btn-resolve").addEventListener("click", async () => {
    if (!state.activeIncident) return;
    const btn = $("btn-resolve");
    const id = state.activeIncident.id;
    const action = state.activeIncident.status === "resolved" ? "reopen" : "resolve";
    const note = action === "resolve" ? $("resolution-note").value.trim() : "";
    if (action === "resolve" && !note && !await B3UI.confirm({
      title: "Resolve without a note?",
      description: "The postmortem will record the status change without a handoff.",
      confirmLabel: "Resolve", cancelLabel: "Add note",
    })) {
      $("resolution-note").focus();
      return;
    }
    if (state.selectedIncidentId !== id) return;
    btn.disabled = true;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ action, note }),
      });
      if (state.selectedIncidentId !== id) { await refreshDashboard(); return; }
      $("resolution-note").value = "";
      state.activeIncident = res.incident;
      showToast(action === "resolve" ? "Incident resolved" : "Incident reopened", "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  $("sev-select").addEventListener("change", async (e) => {
    if (!state.activeIncident) return;
    const select = e.target;
    const prevSeverity = state.activeIncident.severity;
    const nextSeverity = select.value;
    select.disabled = true;
    try {
      const res = await apiJson(`./api/incidents/${encodeURIComponent(state.activeIncident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ severity: nextSeverity }),
      });
      state.activeIncident = res.incident;
      showToast(`Severity updated to ${nextSeverity}`, "ok");
      await refreshDashboard(res.incident.id);
    } catch (err) {
      select.value = prevSeverity;
      showToast(err.message, "error");
    } finally {
      select.disabled = false;
    }
  });

  $("btn-retriage").addEventListener("click", async () => {
    closeAllMenus();
    if (!state.activeIncident) return;
    const btn = $("btn-retriage");
    btn.disabled = true;
    try {
      await launchTriage({
        url: state.activeIncident.url,
        incident_id: state.activeIncident.id,
        monitor_id: state.activeIncident.monitor_id,
      });
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-export-md").addEventListener("click", () => {
    closeAllMenus();
  });

  $("btn-export-json").addEventListener("click", () => {
    closeAllMenus();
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
      const lightboxImg = $("lightbox-img");
      lightboxImg.hidden = false;
      lightboxImg.parentElement?.querySelector(".img-expired-fallback")?.remove();
      attachImageErrorFallback(lightboxImg);
      lightboxImg.src = s.artifact_url;
      $("lightbox-caption").textContent = `${s.width || 1280}×${s.height || 800} · ${state.activeIncident.url}`;
      $("lightbox-link").href = s.artifact_url;
      $("screenshot-dialog").showModal();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (document.querySelector("details.b3-menu[open]")) {
        closeAllMenus(true);
      }
      return;
    }
    if (e.defaultPrevented || document.activeElement?.matches('input, textarea, [role="combobox"], [role="option"]')) return;
    if (document.querySelector("dialog[open]")) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;

    if (e.key === "/") {
      e.preventDefault();
      $("incident-search").focus();
    } else if (e.key === "n") {
      e.preventDefault();
      openWatchDialog();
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

// Refresh saved evidence only. Never launch a check from the browser timer.
let refreshingSchedule = false;
setInterval(async () => {
  if (document.hidden || refreshingSchedule || state.triageStreams.has(state.selectedIncidentId) || state.busyMonitorIds.size) return;
  if (!state.monitors.some(m => m.schedule?.active || m.checking)) return;
  if (document.querySelector('dialog[open], details.b3-menu[open], input:focus, textarea:focus, #sev-select[aria-expanded="true"]')) return;
  refreshingSchedule = true;
  try {
    const current = state.monitors;
    const result = await apiJson("./api/monitors");
    if (current !== state.monitors) return;
    const signature = monitors => JSON.stringify(monitors.map(m => [m.id, m.last_checked_at, m.checking, m.schedule]));
    if (signature(current) !== signature(result.monitors)) await refreshDashboard(null, result);
    else if (current.some(m => nextLabel(m) === "Check overdue")) {
      renderWatchPanel();
      renderMonitors();
    }
  } catch {
    $("retry-panel").hidden = false;
  } finally {
    refreshingSchedule = false;
  }
}, 5000);
