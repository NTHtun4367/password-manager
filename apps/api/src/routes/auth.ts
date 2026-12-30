import { randomUUID } from "node:crypto";
import { Router, type Request, type Router as ExpressRouter } from "express";
import { trusted } from "mongoose";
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
import {
  REFRESH_COOKIE_NAME,
  clearRefreshCookie,
  generateRefreshToken,
  hashRefreshToken,
  parseCookies,
  parseRefreshCookieValue,
  setRefreshCookie,
  signAccessToken,
  verifyRefreshToken,
} from "../lib/tokens.js";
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

function hasAllowedOrigin(req: Request, env: AppEnv): boolean {
  const origin = req.header("origin");
  if (!origin) {
    return true;
  }
  return env.corsOrigins.has(origin);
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
      const refreshToken = generateRefreshToken();
      const sessionExpiresAt = new Date(
        now.getTime() + env.sessionTtlDays * 24 * 60 * 60 * 1000,
      );
      const session = await DeviceSessionModel.create({
        userId: user._id,
        sessionId,
        deviceName: deviceName ?? "Unknown Device",
        refreshTokenHash: hashRefreshToken(refreshToken),
        revokedAt: null,
        lastSeenAt: now,
        expiresAt: sessionExpiresAt,
      });

      const { accessToken, expiresAt } = await signAccessToken(
        { userId: user._id.toString(), sessionId },
        env.jwtSecret,
        env.jwtTtlSeconds,
      );

      setRefreshCookie(res, env, sessionId, refreshToken);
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
      const refreshToken = generateRefreshToken();
      const sessionExpiresAt = new Date(
        now.getTime() + env.sessionTtlDays * 24 * 60 * 60 * 1000,
      );
      const session = await DeviceSessionModel.create({
        userId: user._id,
        sessionId,
        deviceName: deviceName ?? "Unknown Device",
        refreshTokenHash: hashRefreshToken(refreshToken),
        revokedAt: null,
        lastSeenAt: now,
        expiresAt: sessionExpiresAt,
      });

      const { accessToken, expiresAt } = await signAccessToken(
        { userId: user._id.toString(), sessionId },
        env.jwtSecret,
        env.jwtTtlSeconds,
      );

      setRefreshCookie(res, env, sessionId, refreshToken);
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

  router.post("/refresh", async (req, res) => {
    const requestId = getRequestId(res.locals);
    if (!hasAllowedOrigin(req, env)) {
      const body: ApiErrorResponse = {
        error: {
          code: "FORBIDDEN",
          message: "Cross-origin refresh request denied.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(403).json(body);
      return;
    }

    const cookies = parseCookies(req.header("cookie"));
    const parsedCookie = parseRefreshCookieValue(cookies[REFRESH_COOKIE_NAME]);
    if (!parsedCookie) {
      clearRefreshCookie(res, env);
      const body: ApiErrorResponse = {
        error: {
          code: "UNAUTHORIZED",
          message: "Refresh session missing or invalid.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(401).json(body);
      return;
    }

    const now = new Date();
    const session = await DeviceSessionModel.findOne({
      sessionId: parsedCookie.sessionId,
      revokedAt: null,
      expiresAt: trusted({ $gt: now }),
    })
      .select("+refreshTokenHash")
      .lean();

    if (!session) {
      clearRefreshCookie(res, env);
      const body: ApiErrorResponse = {
        error: {
          code: "UNAUTHORIZED",
          message: "Session expired or revoked.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(401).json(body);
      return;
    }

    if (!verifyRefreshToken(parsedCookie.rawToken, session.refreshTokenHash)) {
      // Refresh token reuse/tampering detected: revoke session immediately.
      await DeviceSessionModel.updateOne(
        { _id: session._id, revokedAt: null },
        { $set: { revokedAt: now, refreshTokenHash: null } },
      );
      await recordAuditEvent(session.userId, "session.revoked", session.sessionId);
      clearRefreshCookie(res, env);
      const body: ApiErrorResponse = {
        error: {
          code: "UNAUTHORIZED",
          message: "Session token invalid or reused; session revoked.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(401).json(body);
      return;
    }

    const nextRefreshToken = generateRefreshToken();
    const nextRefreshHash = hashRefreshToken(nextRefreshToken);
    const rotated = await DeviceSessionModel.findOneAndUpdate(
      {
        _id: session._id,
        revokedAt: null,
        refreshTokenHash: session.refreshTokenHash,
      },
      {
        $set: {
          refreshTokenHash: nextRefreshHash,
          lastSeenAt: now,
        },
      },
      { returnDocument: "after" },
    ).lean();

    if (!rotated) {
      clearRefreshCookie(res, env);
      const body: ApiErrorResponse = {
        error: {
          code: "UNAUTHORIZED",
          message: "Refresh session rotation conflict. Please sign in again.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(401).json(body);
      return;
    }

    const user = await UserAccountModel.findOne({
      _id: session.userId,
      status: "active",
    }).lean();
    if (!user) {
      await DeviceSessionModel.updateOne(
        { _id: session._id },
        { $set: { revokedAt: now, refreshTokenHash: null } },
      );
      clearRefreshCookie(res, env);
      const body: ApiErrorResponse = {
        error: {
          code: "UNAUTHORIZED",
          message: "Account is unavailable.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(401).json(body);
      return;
    }

    const { accessToken, expiresAt } = await signAccessToken(
      { userId: user._id.toString(), sessionId: rotated.sessionId },
      env.jwtSecret,
      env.jwtTtlSeconds,
    );

    setRefreshCookie(res, env, rotated.sessionId, nextRefreshToken);

    const response = authSessionResponseSchema.parse({
      accessToken,
      expiresAt: expiresAt.toISOString(),
      user: {
        id: user._id.toString(),
        email: user.email,
      },
      session: {
        id: rotated.sessionId,
        deviceName: rotated.deviceName,
        createdAt: rotated.createdAt.toISOString(),
        lastSeenAt: rotated.lastSeenAt.toISOString(),
        expiresAt: rotated.expiresAt.toISOString(),
        current: true,
      },
    });

    res.status(200).json(response);
  });

  router.post("/logout", async (req, res) => {
    const requestId = getRequestId(res.locals);
    if (!hasAllowedOrigin(req, env)) {
      const body: ApiErrorResponse = {
        error: {
          code: "FORBIDDEN",
          message: "Cross-origin logout request denied.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(403).json(body);
      return;
    }

    const cookies = parseCookies(req.header("cookie"));
    const parsedCookie = parseRefreshCookieValue(cookies[REFRESH_COOKIE_NAME]);
    if (parsedCookie) {
      const revoked = await DeviceSessionModel.findOneAndUpdate(
        { sessionId: parsedCookie.sessionId, revokedAt: null },
        { $set: { revokedAt: new Date(), refreshTokenHash: null } },
        { returnDocument: "after" },
      ).lean();
      if (revoked) {
        await recordAuditEvent(revoked.userId, "session.revoked", revoked.sessionId);
      }
    }

    clearRefreshCookie(res, env);
    res.status(204).end();
  });

  return router;
}
