import type { RequestHandler } from "express";
import { Types, trusted } from "mongoose";
import type { ApiErrorResponse } from "@vaultzero/shared";
import type { AppEnv } from "../config/env.js";
import { verifyAccessToken } from "../lib/tokens.js";
import { DeviceSessionModel } from "../models/device-session.model.js";

export interface AuthenticatedContext {
  userId: string;
  sessionId: string;
}

const LAST_SEEN_REFRESH_INTERVAL_MS = 60_000;

function sendUnauthorized(res: Parameters<RequestHandler>[1]): void {
  const requestId =
    typeof res.locals["requestId"] === "string"
      ? res.locals["requestId"]
      : undefined;
  const body: ApiErrorResponse = {
    error: {
      code: "UNAUTHORIZED",
      message: "Authentication required.",
      ...(requestId ? { requestId } : {}),
    },
  };
  res.status(401).json(body);
}

export function requireAuth(env: AppEnv): RequestHandler {
  return async (req, res, next) => {
    const header = req.header("authorization");
    if (!header || !header.startsWith("Bearer ")) {
      sendUnauthorized(res);
      return;
    }

    const token = header.slice("Bearer ".length).trim();
    if (!token) {
      sendUnauthorized(res);
      return;
    }

    const claims = await verifyAccessToken(token, env.jwtSecret);
    if (!claims || !Types.ObjectId.isValid(claims.userId)) {
      sendUnauthorized(res);
      return;
    }

    const now = new Date();
    const session = await DeviceSessionModel.findOne({
      sessionId: claims.sessionId,
      userId: new Types.ObjectId(claims.userId),
      revokedAt: null,
      expiresAt: trusted({ $gt: now }),
    }).lean();

    if (!session) {
      sendUnauthorized(res);
      return;
    }

    if (now.getTime() - session.lastSeenAt.getTime() > LAST_SEEN_REFRESH_INTERVAL_MS) {
      void DeviceSessionModel.updateOne(
        { _id: session._id },
        { $set: { lastSeenAt: now } },
      ).catch(() => undefined);
    }

    res.locals["auth"] = {
      userId: claims.userId,
      sessionId: claims.sessionId,
    } satisfies AuthenticatedContext;
    next();
  };
}
