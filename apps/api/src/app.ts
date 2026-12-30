import cors from "cors";
import express, { type Express } from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import { API_PREFIX } from "@vaultzero/shared";
import type { AppEnv } from "./config/env.js";
import { errorHandler, notFoundHandler } from "./middleware/error-handler.js";
import { rejectUnsafeMongoKeys } from "./middleware/nosql-sanitize.js";
import { requestIdMiddleware } from "./middleware/request-id.js";
import { createAuthRouter } from "./routes/auth.js";
import { healthRouter } from "./routes/health.js";
import { createSessionsRouter } from "./routes/sessions.js";
import { createVaultRouter } from "./routes/vault.js";

export function createApp(env: AppEnv): Express {
  const app = express();

  app.disable("x-powered-by");
  app.use(requestIdMiddleware);
  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: "cross-origin" },
      hsts:
        env.nodeEnv === "production"
          ? {
              maxAge: 31_536_000,
              includeSubDomains: true,
              preload: true,
            }
          : false,
      referrerPolicy: { policy: "no-referrer" },
    }),
  );
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) {
          callback(null, true);
          return;
        }
        callback(null, env.corsOrigins.has(origin));
      },
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization", "X-Request-Id"],
      exposedHeaders: ["X-Request-Id"],
      credentials: true,
      maxAge: 600,
    }),
  );

  if (!env.disableRateLimit) {
    app.use(
      API_PREFIX,
      rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 300,
        standardHeaders: "draft-8",
        legacyHeaders: false,
      }),
    );
  }

  app.use(API_PREFIX, healthRouter);

  const authRateLimiter = env.disableRateLimit
    ? (_req: express.Request, _res: express.Response, next: express.NextFunction) => next()
    : rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 30,
        standardHeaders: "draft-8",
        legacyHeaders: false,
      });

  const noStoreHeaders: express.RequestHandler = (_req, res, next) => {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    next();
  };

  app.use(
    `${API_PREFIX}/auth`,
    noStoreHeaders,
    authRateLimiter,
    express.json({ limit: "64kb", strict: true }),
    rejectUnsafeMongoKeys,
    createAuthRouter(env),
  );

  app.use(
    `${API_PREFIX}/vault`,
    noStoreHeaders,
    express.json({ limit: "20mb", strict: true }),
    rejectUnsafeMongoKeys,
    createVaultRouter(env),
  );

  app.use(
    `${API_PREFIX}/sessions`,
    noStoreHeaders,
    express.json({ limit: "64kb", strict: true }),
    rejectUnsafeMongoKeys,
    createSessionsRouter(env),
  );

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
