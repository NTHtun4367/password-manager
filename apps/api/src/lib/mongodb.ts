import mongoose from "mongoose";
import { getEnv } from "../config/env.js";

// Defense-in-depth Mongoose defaults:
// - Reject query filter paths not present in the schema.
// - Strip query-selector operators from untrusted filter objects.
// - Fail fast instead of buffering operations when MongoDB is disconnected.
mongoose.set("strictQuery", "throw");
mongoose.set("sanitizeFilter", true);
mongoose.set("bufferCommands", false);

let connectPromise: Promise<typeof mongoose> | undefined;
let listenersAttached = false;

export interface MongoConnectOptions {
  uri?: string;
  autoIndex?: boolean;
  maxRetries?: number;
  initialRetryDelayMs?: number;
}

/**
 * Strips credentials and query parameters from a MongoDB URI so it is safe to log.
 */
export function redactMongoUri(uri: string): string {
  const match = /^(mongodb(?:\+srv)?):\/\/(?:[^@/?#]+@)?([^/?#]+)(?:\/([^?#]*))?/i.exec(
    uri.trim(),
  );
  if (!match) {
    return "<redacted-mongodb-uri>";
  }
  const scheme = match[1];
  const hosts = match[2];
  const dbPath = match[3] ? `/${match[3]}` : "";
  return `${scheme}://${hosts}${dbPath}`;
}

/**
 * Produces a credential-safe summary of a MongoDB connection error for logs.
 */
export function formatMongoError(error: unknown): string {
  if (!(error instanceof Error)) {
    return "Unknown MongoDB error";
  }
  const code =
    "code" in error && (typeof error.code === "string" || typeof error.code === "number")
      ? ` [${error.code}]`
      : "";
  const scrubbedMessage = error.message
    .replace(/mongodb(?:\+srv)?:\/\/\S+/gi, (match) => redactMongoUri(match))
    .replace(/\s+/g, " ")
    .trim();
  return `${error.name}${code}: ${scrubbedMessage}`;
}

export function getConnectedDatabaseName(): string {
  return mongoose.connection.db?.databaseName ?? mongoose.connection.name ?? "default";
}

export function isDatabaseConnected(): boolean {
  return mongoose.connection.readyState === mongoose.ConnectionStates.connected;
}

function attachConnectionListeners(): void {
  if (listenersAttached) {
    return;
  }
  listenersAttached = true;

  mongoose.connection.on("error", (error) => {
    console.error(
      `[@vaultzero/api] MongoDB connection error: ${formatMongoError(error)}`,
    );
  });

  mongoose.connection.on("disconnected", () => {
    console.warn("[@vaultzero/api] MongoDB disconnected.");
  });

  mongoose.connection.on("reconnected", () => {
    console.log(
      `[@vaultzero/api] MongoDB reconnected (db: ${getConnectedDatabaseName()}).`,
    );
  });
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export async function connectMongoDb(
  options: MongoConnectOptions = {},
): Promise<boolean> {
  const env = getEnv();
  const mongodbUri = options.uri ?? env.mongodbUri;
  if (!mongodbUri) {
    return false;
  }

  attachConnectionListeners();

  if (mongoose.connection.readyState === mongoose.ConnectionStates.connected) {
    return true;
  }

  const maxRetries = options.maxRetries ?? 4;
  const initialDelay = options.initialRetryDelayMs ?? 500;
  const redactedTarget = redactMongoUri(mongodbUri);

  if (!connectPromise) {
    connectPromise = (async () => {
      let attempt = 0;
      let lastError: unknown;

      while (attempt <= maxRetries) {
        try {
          return await mongoose.connect(mongodbUri, {
            autoIndex: options.autoIndex ?? env.nodeEnv !== "production",
            serverSelectionTimeoutMS: 5000,
            connectTimeoutMS: 5000,
          });
        } catch (error) {
          lastError = error;
          if (attempt === maxRetries) {
            break;
          }
          const backoffMs = Math.min(initialDelay * 2 ** attempt, 8_000);
          console.warn(
            `[@vaultzero/api] MongoDB connect attempt ${attempt + 1}/${maxRetries + 1} failed (${redactedTarget}): ${formatMongoError(error)}. Retrying in ${backoffMs}ms...`,
          );
          await delay(backoffMs);
          attempt += 1;
        }
      }

      throw lastError ?? new Error("Failed to connect to MongoDB.");
    })().finally(() => {
      connectPromise = undefined;
    });
  }

  const client = await connectPromise;
  return client.connection.readyState === mongoose.ConnectionStates.connected;
}

export async function checkDatabaseHealth(): Promise<boolean> {
  if (
    mongoose.connection.readyState !== mongoose.ConnectionStates.connected ||
    !mongoose.connection.db
  ) {
    return false;
  }

  try {
    await mongoose.connection.db.admin().ping();
    return true;
  } catch {
    return false;
  }
}

export async function disconnectMongoDb(): Promise<void> {
  if (mongoose.connection.readyState === mongoose.ConnectionStates.disconnected) {
    return;
  }

  await mongoose.disconnect();
}
