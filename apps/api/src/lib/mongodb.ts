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

export interface MongoConnectOptions {
  uri?: string;
  autoIndex?: boolean;
  maxRetries?: number;
  initialRetryDelayMs?: number;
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

  if (mongoose.connection.readyState === mongoose.ConnectionStates.connected) {
    return true;
  }

  const maxRetries = options.maxRetries ?? 4;
  const initialDelay = options.initialRetryDelayMs ?? 500;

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
