import { randomUUID } from "node:crypto";
import { Router, type Router as ExpressRouter } from "express";
import {
  ARGON2ID_DEFAULTS,
  authSessionResponseSchema,
  loginRequestSchema,
  preloginRequestSchema,
  preloginResponseSchema,
  registerRequestSchema,
  type ApiErrorResponse,
  type LoginRequest,
  type PreloginRequest,
  type RegisterRequest,
} from "@vaultzero/shared";
import type { AppEnv } from "../config/env.js";
import { recordAuditEvent } from "../lib/audit.js";
import {
  deriveDecoyPreloginSalt,
  hashAuthKey,
  verifyAuthKey,
} from "../lib/auth-verifier.js";
import { signAccessToken } from "../lib/tokens.js";
import { validateBody } from "../middleware/validate.js";
import { DeviceSessionModel } from "../models/device-session.model.js";
import { UserAccountModel } from "../models/user-account.model.js";

function getRequestId(locals: Record<string, unknown>): string | undefined {
  const value = locals["requestId"];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function isDuplicateKeyError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === 11000
  );
}

export function createAuthRouter(env: AppEnv): ExpressRouter {
  const router = Router();
  const authVerifierParams = {
    memoryKiB: env.authArgon2MemoryKiB,
    iterations: env.authArgon2Iterations,
  };

  router.post(
    "/prelogin",
    validateBody(preloginRequestSchema),
    async (req, res) => {
      const { email } = req.body as PreloginRequest;
      const account = await UserAccountModel.findOne({
        email,
        status: "active",
      }).lean();

      const payload = account
        ? preloginResponseSchema.parse({
            kdf: account.kdf,
            kdfSalt: account.kdfSalt,
            kdfParams: account.kdfParams,
          })
        : preloginResponseSchema.parse({
            kdf: "argon2id",
            kdfSalt: deriveDecoyPreloginSalt(email, env.jwtSecret),
            kdfParams: { ...ARGON2ID_DEFAULTS },
          });

      res.status(200).json(payload);
    },
  );

  router.post(
    "/register",
    validateBody(registerRequestSchema),
    async (req, res) => {
      const { email, authKey, kdfSalt, kdfParams, deviceName } =
        req.body as RegisterRequest;
      const requestId = getRequestId(res.locals);

      const authVerifier = await hashAuthKey(authKey, authVerifierParams);

      let user;
      try {
        user = await UserAccountModel.create({
          email,
          authVerifier,
          kdf: "argon2id",
          kdfSalt,
          kdfParams,
          status: "active",
        });
      } catch (error) {
        if (isDuplicateKeyError(error)) {
          const body: ApiErrorResponse = {
            error: {
              code: "CONFLICT",
              message: "An account with this email already exists.",
              ...(requestId ? { requestId } : {}),
            },
          };
          res.status(409).json(body);
          return;
        }
        throw error;
      }

      const now = new Date();
      const sessionId = randomUUID();
      const sessionExpiresAt = new Date(
        now.getTime() + env.sessionTtlDays * 24 * 60 * 60 * 1000,
      );
      const session = await DeviceSessionModel.create({
        userId: user._id,
        sessionId,
        deviceName: deviceName ?? "Unknown Device",
        revokedAt: null,
        lastSeenAt: now,
        expiresAt: sessionExpiresAt,
      });

      const { accessToken, expiresAt } = await signAccessToken(
        { userId: user._id.toString(), sessionId },
        env.jwtSecret,
        env.jwtTtlSeconds,
      );

      await recordAuditEvent(user._id, "account.registered", sessionId);

      const response = authSessionResponseSchema.parse({
        accessToken,
        expiresAt: expiresAt.toISOString(),
        user: {
          id: user._id.toString(),
          email: user.email,
        },
        session: {
          id: session.sessionId,
          deviceName: session.deviceName,
          createdAt: session.createdAt.toISOString(),
          lastSeenAt: session.lastSeenAt.toISOString(),
          expiresAt: session.expiresAt.toISOString(),
          current: true,
        },
      });

      res.status(201).json(response);
    },
  );

  router.post(
    "/login",
    validateBody(loginRequestSchema),
    async (req, res) => {
      const { email, authKey, deviceName } = req.body as LoginRequest;
      const requestId = getRequestId(res.locals);

      const user = await UserAccountModel.findOne({
        email,
        status: "active",
      })
        .select("+authVerifier")
        .lean();

      if (!user) {
        // Perform equivalent KDF work to reduce user-enumeration timing signals.
        await hashAuthKey(authKey, authVerifierParams);
        const body: ApiErrorResponse = {
          error: {
            code: "UNAUTHORIZED",
            message: "Invalid email or authentication key.",
            ...(requestId ? { requestId } : {}),
          },
        };
        res.status(401).json(body);
        return;
      }

      const valid = await verifyAuthKey(authKey, user.authVerifier);
      if (!valid) {
        await recordAuditEvent(user._id, "auth.login_failed", null);
        const body: ApiErrorResponse = {
          error: {
            code: "UNAUTHORIZED",
            message: "Invalid email or authentication key.",
            ...(requestId ? { requestId } : {}),
          },
        };
        res.status(401).json(body);
        return;
      }

      const now = new Date();
      const sessionId = randomUUID();
      const sessionExpiresAt = new Date(
        now.getTime() + env.sessionTtlDays * 24 * 60 * 60 * 1000,
      );
      const session = await DeviceSessionModel.create({
        userId: user._id,
        sessionId,
        deviceName: deviceName ?? "Unknown Device",
        revokedAt: null,
        lastSeenAt: now,
        expiresAt: sessionExpiresAt,
      });

      const { accessToken, expiresAt } = await signAccessToken(
        { userId: user._id.toString(), sessionId },
        env.jwtSecret,
        env.jwtTtlSeconds,
      );

      await recordAuditEvent(user._id, "auth.login_succeeded", sessionId);

      const response = authSessionResponseSchema.parse({
        accessToken,
        expiresAt: expiresAt.toISOString(),
        user: {
          id: user._id.toString(),
          email: user.email,
        },
        session: {
          id: session.sessionId,
          deviceName: session.deviceName,
          createdAt: session.createdAt.toISOString(),
          lastSeenAt: session.lastSeenAt.toISOString(),
          expiresAt: session.expiresAt.toISOString(),
          current: true,
        },
      });

      res.status(200).json(response);
    },
  );

  return router;
}
