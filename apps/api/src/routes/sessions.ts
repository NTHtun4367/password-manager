import { Router, type Router as ExpressRouter } from "express";
import { Types, trusted } from "mongoose";
import {
  listSessionsResponseSchema,
  type ApiErrorResponse,
} from "@vaultzero/shared";
import type { AppEnv } from "../config/env.js";
import { recordAuditEvent } from "../lib/audit.js";
import { clearRefreshCookie } from "../lib/tokens.js";
import {
  requireAuth,
  type AuthenticatedContext,
} from "../middleware/auth.js";
import { DeviceSessionModel } from "../models/device-session.model.js";

function getRequestId(locals: Record<string, unknown>): string | undefined {
  const value = locals["requestId"];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function getAuth(locals: Record<string, unknown>): AuthenticatedContext {
  return locals["auth"] as AuthenticatedContext;
}

export function createSessionsRouter(env: AppEnv): ExpressRouter {
  const router = Router();

  router.use(requireAuth(env));

  router.get("/", async (_req, res) => {
    const auth = getAuth(res.locals);
    const userId = new Types.ObjectId(auth.userId);
    const now = new Date();

    const sessions = await DeviceSessionModel.find({
      userId,
      revokedAt: null,
      expiresAt: trusted({ $gt: now }),
    })
      .sort({ lastSeenAt: -1 })
      .lean();

    const response = listSessionsResponseSchema.parse({
      sessions: sessions.map((session) => ({
        id: session.sessionId,
        deviceName: session.deviceName,
        createdAt: session.createdAt.toISOString(),
        lastSeenAt: session.lastSeenAt.toISOString(),
        expiresAt: session.expiresAt.toISOString(),
        current: session.sessionId === auth.sessionId,
      })),
    });

    res.status(200).json(response);
  });

  router.delete("/:id", async (req, res) => {
    const auth = getAuth(res.locals);
    const requestId = getRequestId(res.locals);
    const userId = new Types.ObjectId(auth.userId);
    const sessionId = req.params["id"];

    if (typeof sessionId !== "string" || sessionId.length === 0 || sessionId.length > 128) {
      const body: ApiErrorResponse = {
        error: {
          code: "BAD_REQUEST",
          message: "Invalid session identifier.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(400).json(body);
      return;
    }

    const revoked = await DeviceSessionModel.findOneAndUpdate(
      { userId, sessionId, revokedAt: null },
      { $set: { revokedAt: new Date(), refreshTokenHash: null } },
      { returnDocument: "after" },
    ).lean();

    if (!revoked) {
      const body: ApiErrorResponse = {
        error: {
          code: "NOT_FOUND",
          message: "Active session not found.",
          ...(requestId ? { requestId } : {}),
        },
      };
      res.status(404).json(body);
      return;
    }

    if (sessionId === auth.sessionId) {
      clearRefreshCookie(res, env);
    }

    await recordAuditEvent(userId, "session.revoked", auth.sessionId);
    res.status(204).end();
  });

  return router;
}
