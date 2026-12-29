import { Router, type Router as ExpressRouter } from "express";
import { healthResponseSchema } from "@vaultzero/shared";
import { checkDatabaseHealth } from "../lib/mongodb.js";

const SERVICE_NAME = "@vaultzero/api";
const SERVICE_VERSION = "0.1.0";

export const healthRouter: ExpressRouter = Router();

healthRouter.get("/health", (_req, res) => {
  const payload = healthResponseSchema.parse({
    status: "ok",
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    timestamp: new Date().toISOString(),
    checks: {
      database: "unchecked",
    },
  });

  res.status(200).json(payload);
});

healthRouter.get("/health/ready", async (_req, res) => {
  const databaseUp = await checkDatabaseHealth();
  const payload = healthResponseSchema.parse({
    status: databaseUp ? "ok" : "degraded",
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    timestamp: new Date().toISOString(),
    checks: {
      database: databaseUp ? "up" : "down",
    },
  });

  res.status(databaseUp ? 200 : 503).json(payload);
});
