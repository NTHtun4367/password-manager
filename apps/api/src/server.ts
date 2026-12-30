import { createApp } from "./app.js";
import { getEnv } from "./config/env.js";
import {
  connectMongoDb,
  disconnectMongoDb,
  formatMongoError,
  getConnectedDatabaseName,
  isDatabaseConnected,
  redactMongoUri,
} from "./lib/mongodb.js";

const RECONNECT_INTERVAL_MS = 15_000;

const env = getEnv();
const app = createApp(env);

let shuttingDown = false;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

function scheduleReconnect(): void {
  if (shuttingDown || !env.mongodbUri || reconnectTimer !== null) {
    return;
  }
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    if (!shuttingDown && !isDatabaseConnected()) {
      void attemptMongoConnection(0);
    }
  }, RECONNECT_INTERVAL_MS);
  reconnectTimer.unref();
}

async function attemptMongoConnection(maxRetries: number): Promise<void> {
  if (!env.mongodbUri) {
    console.warn(
      "[@vaultzero/api] MONGODB_URI is not configured; /api/v1/health/ready will report degraded.",
    );
    return;
  }

  const target = redactMongoUri(env.mongodbUri);
  console.log(`[@vaultzero/api] connecting to MongoDB at ${target}...`);
  try {
    const connected = await connectMongoDb({
      uri: env.mongodbUri,
      maxRetries,
    });
    if (connected) {
      console.log(
        `[@vaultzero/api] connected to MongoDB (${target}, db: ${getConnectedDatabaseName()})`,
      );
    }
  } catch (error) {
    console.error(
      `[@vaultzero/api] MongoDB connection failed (${target}): ${formatMongoError(error)}. /api/v1/health/ready will report degraded until connected.`,
    );
    scheduleReconnect();
  }
}

void attemptMongoConnection(4);

const server = app.listen(env.port, env.host, () => {
  console.log(
    `[@vaultzero/api] listening on http://${env.host}:${env.port} (${env.nodeEnv})`,
  );
  console.log(
    `[@vaultzero/api] CORS allowed origins: ${Array.from(env.corsOrigins).join(", ")}`,
  );
});

async function shutdown(signal: string): Promise<void> {
  shuttingDown = true;
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  console.log(`[@vaultzero/api] received ${signal}, shutting down gracefully...`);
  server.close(async (closeError) => {
    try {
      await disconnectMongoDb();
    } finally {
      process.exit(closeError ? 1 : 0);
    }
  });
}

process.on("SIGINT", () => {
  void shutdown("SIGINT");
});

process.on("SIGTERM", () => {
  void shutdown("SIGTERM");
});
