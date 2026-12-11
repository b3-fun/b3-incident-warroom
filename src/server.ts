import { serve } from "@hono/node-server";
import { createApp } from "./app.ts";
import { B3iqClient } from "./b3iq.ts";
import { loadConfig } from "./config.ts";
import { WarRoomStore } from "./db.ts";
import { WarRoomEngine } from "./warroom.ts";

const config = loadConfig();
const store = new WarRoomStore(config.dbPath, { seedDefaults: config.seedDefaults });
const b3iq = new B3iqClient(config);
const engine = new WarRoomEngine(store, b3iq, config);
const app = createApp(engine);

engine.startBackgroundPolling();

const server = serve(
  {
    fetch: app.fetch,
    hostname: config.host,
    port: config.port,
  },
  (info) => {
    const modeLabel = config.demoMode ? "DEMO_MODE" : `B3IQ (${config.b3iqApiUrl})`;
    console.log(
      `[b3-incident-warroom] listening on http://${info.address}:${info.port} — db=${config.dbPath} — ${modeLabel} — model=${config.b3iqModel}`,
    );
  },
);

let shuttingDown = false;
async function handleShutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[b3-incident-warroom] received ${signal}, draining...`);

  await new Promise<void>((resolve) => {
    server.close(() => resolve());
    setTimeout(() => resolve(), 5000).unref();
  });

  try {
    await engine.shutdown();
  } catch (err) {
    console.error("[b3-incident-warroom] shutdown error:", err);
  }
  process.exit(0);
}

process.on("SIGTERM", () => {
  void handleShutdown("SIGTERM");
});
process.on("SIGINT", () => {
  void handleShutdown("SIGINT");
});
