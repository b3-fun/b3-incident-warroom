import path from "node:path";

export interface WarRoomConfig {
  port: number;
  host: string;
  dataDir: string;
  dbPath: string;
  b3iqApiUrl: string;
  b3iqApiKey: string;
  b3iqModel: string;
  demoMode: boolean;
  probeTimeoutMs: number;
  autoPollIntervalS: number;
  monitorToken: string | null;
  seedDefaults: boolean;
  alertActionRef: string | null;
  alertActionChannel: string | null;
  alertSlackWebhookUrl: string | null;
  alertDiscordWebhookUrl: string | null;
}

function parseBool(value: string | undefined, fallback = false): boolean {
  if (!value) return fallback;
  const normalized = value.trim().toLowerCase();
  if (normalized === "1" || normalized === "true" || normalized === "yes") return true;
  if (normalized === "0" || normalized === "false" || normalized === "no") return false;
  return fallback;
}

function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function cleanOptional(value: string | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("placeholder") || trimmed.includes("XXXXXXXXXXXXXXXX")) {
    return null;
  }
  return trimmed;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): WarRoomConfig {
  const demoMode = parseBool(env.DEMO_MODE, false);
  const token = cleanOptional(env.MONITOR_TOKEN);
  const monitorToken = token && token.length >= 24 ? token : null;
  const rawInterval = env.AUTO_POLL_INTERVAL_S?.trim() || (demoMode ? "30" : "0");
  const interval = /^\d+$/.test(rawInterval) ? Number(rawInterval) : 0;
  const dataDir = path.resolve(env.DATA_DIR?.trim() || "./data");
  const apiUrl = (
    env.B3IQ_API_URL?.trim() ||
    env.B3OS_API_URL?.trim() ||
    "http://127.0.0.1:7700"
  ).replace(/\/+$/, "");
  const apiKey = env.B3IQ_API_KEY?.trim() || env.B3OS_API_KEY?.trim() || "";
  const model = env.B3IQ_MODEL?.trim() || env.B3OS_MODEL?.trim() || "b3os/default";

  return {
    port: parsePositiveInt(env.PORT, 8000) || 8000,
    host: env.HOST?.trim() || "0.0.0.0",
    dataDir,
    dbPath: path.join(dataDir, "warroom.db"),
    b3iqApiUrl: apiUrl,
    b3iqApiKey: apiKey,
    b3iqModel: model,
    demoMode,
    monitorToken,
    probeTimeoutMs: parsePositiveInt(env.PROBE_TIMEOUT_MS, 25000) || 25000,
    // A public deploy must never enroll visitors or inherited sample rows by default.
    autoPollIntervalS: (demoMode || monitorToken) && interval >= (demoMode ? 5 : 60) && interval <= 86400
      ? interval : 0,
    seedDefaults: parseBool(env.SEED_DEFAULT_MONITORS, demoMode),
    alertActionRef: cleanOptional(env.ALERT_ACTION_REF),
    alertActionChannel: cleanOptional(env.ALERT_ACTION_CHANNEL),
    alertSlackWebhookUrl: cleanOptional(env.ALERT_SLACK_WEBHOOK_URL),
    alertDiscordWebhookUrl: cleanOptional(env.ALERT_DISCORD_WEBHOOK_URL),
  };
}

export function hasAlertsConfigured(config: WarRoomConfig): boolean {
  return Boolean(config.alertActionRef || config.alertSlackWebhookUrl || config.alertDiscordWebhookUrl);
}
