import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { CookieOptions, Response } from "express";
import { SignJWT, jwtVerify } from "jose";
import { API_PREFIX } from "@vaultzero/shared";
import type { AppEnv } from "../config/env.js";

const JWT_ISSUER = "vaultzero-api";
const JWT_AUDIENCE = "vaultzero-client";

export const REFRESH_COOKIE_NAME = "vz_refresh";
export const REFRESH_COOKIE_PATH = `${API_PREFIX}/auth`;

export interface AccessTokenClaims {
  userId: string;
  sessionId: string;
}

function getSigningKey(secret: string): Uint8Array {
  return new TextEncoder().encode(secret);
}

export function generateRefreshToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashRefreshToken(rawToken: string): string {
  return createHash("sha256").update(rawToken, "utf8").digest("hex");
}

export function verifyRefreshToken(
  rawToken: string,
  storedHash: string | null | undefined,
): boolean {
  if (!rawToken || !storedHash || !/^[0-9a-f]{64}$/.test(storedHash)) {
    return false;
  }
  const actual = Buffer.from(hashRefreshToken(rawToken), "utf8");
  const expected = Buffer.from(storedHash, "utf8");
  if (actual.byteLength !== expected.byteLength) {
    return false;
  }
  return timingSafeEqual(actual, expected);
}

export function formatRefreshCookieValue(
  sessionId: string,
  rawToken: string,
): string {
  return `${sessionId}.${rawToken}`;
}

export function parseRefreshCookieValue(
  cookieValue: string | undefined,
): { sessionId: string; rawToken: string } | null {
  if (!cookieValue) {
    return null;
  }
  const dotIndex = cookieValue.indexOf(".");
  if (dotIndex <= 0 || dotIndex !== cookieValue.lastIndexOf(".")) {
    return null;
  }
  const sessionId = cookieValue.slice(0, dotIndex);
  const rawToken = cookieValue.slice(dotIndex + 1);
  if (
    sessionId.length === 0 ||
    sessionId.length > 128 ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    return null;
  }
  return { sessionId, rawToken };
}

export function parseCookies(
  cookieHeader: string | undefined,
): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) {
    return cookies;
  }
  for (const part of cookieHeader.split(";")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = part.slice(0, eqIndex).trim();
    const rawValue = part.slice(eqIndex + 1).trim();
    if (!key || key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    try {
      cookies[key] = decodeURIComponent(rawValue);
    } catch {
      cookies[key] = rawValue;
    }
  }
  return cookies;
}

export function getRefreshCookieOptions(env: AppEnv): CookieOptions {
  return {
    httpOnly: true,
    sameSite: "strict",
    secure: env.nodeEnv === "production",
    path: REFRESH_COOKIE_PATH,
    maxAge: env.sessionTtlDays * 24 * 60 * 60 * 1000,
  };
}

export function setRefreshCookie(
  res: Response,
  env: AppEnv,
  sessionId: string,
  rawToken: string,
): void {
  res.cookie(
    REFRESH_COOKIE_NAME,
    formatRefreshCookieValue(sessionId, rawToken),
    getRefreshCookieOptions(env),
  );
}

export function clearRefreshCookie(res: Response, env: AppEnv): void {
  res.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: true,
    sameSite: "strict",
    secure: env.nodeEnv === "production",
    path: REFRESH_COOKIE_PATH,
  });
}

export async function signAccessToken(
  claims: AccessTokenClaims,
  secret: string,
  ttlSeconds: number,
): Promise<{ accessToken: string; expiresAt: Date }> {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const expSeconds = nowSeconds + ttlSeconds;

  const accessToken = await new SignJWT({ sid: claims.sessionId })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setSubject(claims.userId)
    .setIssuedAt(nowSeconds)
    .setExpirationTime(expSeconds)
    .sign(getSigningKey(secret));

  return {
    accessToken,
    expiresAt: new Date(expSeconds * 1000),
  };
}

export async function verifyAccessToken(
  token: string,
  secret: string,
): Promise<AccessTokenClaims | null> {
  try {
    const { payload } = await jwtVerify(token, getSigningKey(secret), {
      algorithms: ["HS256"],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    });
    const userId = payload.sub;
    const sessionId = payload["sid"];
    if (
      typeof userId !== "string" ||
      userId.length === 0 ||
      typeof sessionId !== "string" ||
      sessionId.length === 0
    ) {
      return null;
    }
    return { userId, sessionId };
  } catch {
    return null;
  }
}
