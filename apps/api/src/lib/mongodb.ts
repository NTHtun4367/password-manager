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

export async function connectMongoDb(): Promise<boolean> {
  const { mongodbUri, nodeEnv } = getEnv();
  if (!mongodbUri) {
    return false;
  }

  if (mongoose.connection.readyState === mongoose.ConnectionStates.connected) {
    return true;
  }

  if (!connectPromise) {
    connectPromise = mongoose
      .connect(mongodbUri, {
        autoIndex: nodeEnv !== "production",
        serverSelectionTimeoutMS: 5000,
        connectTimeoutMS: 5000,
      })
      .finally(() => {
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
