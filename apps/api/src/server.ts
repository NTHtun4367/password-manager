import { createApp } from "./app.js";
import { getEnv } from "./config/env.js";
import { connectMongoDb, disconnectMongoDb } from "./lib/mongodb.js";

const env = getEnv();
const app = createApp(env);

if (env.mongodbUri) {
  connectMongoDb()
    .then((connected) => {
      if (connected) {
        console.log("[@vaultzero/api] connected to MongoDB");
      }
    })
    .catch(() => {
      // Never log MONGODB_URI or raw connection error details containing credentials.
      console.warn(
        "[@vaultzero/api] MongoDB is not reachable yet; /health/ready will report degraded until connected.",
      );
    });
}

const server = app.listen(env.port, env.host, () => {
  console.log(
    `[@vaultzero/api] listening on http://${env.host}:${env.port} (${env.nodeEnv})`,
  );
});

async function shutdown(signal: string): Promise<void> {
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
