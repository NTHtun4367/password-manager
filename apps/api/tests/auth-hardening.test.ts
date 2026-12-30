import request from "supertest";
import { describe, expect, it } from "vitest";
import { API_PREFIX } from "@vaultzero/shared";
import { createApp } from "../src/app.js";
import type { AppEnv } from "../src/config/env.js";
import {
  REFRESH_COOKIE_PATH,
  formatRefreshCookieValue,
  generateRefreshToken,
  getRefreshCookieOptions,
  hashRefreshToken,
  parseCookies,
  parseRefreshCookieValue,
  verifyRefreshToken,
} from "../src/lib/tokens.js";

function makeEnv(nodeEnv: AppEnv["nodeEnv"]): AppEnv {
  return {
    nodeEnv,
    host: "127.0.0.1",
    port: 0,
    corsOrigins: new Set(["https://vault.example.com", "app://vaultzero"]),
    mongodbUri: undefined,
    jwtSecret: "test-jwt-secret-that-is-well-over-thirty-two-characters-long",
    jwtTtlSeconds: 900,
    sessionTtlDays: 30,
    authArgon2MemoryKiB: 19_456,
    authArgon2Iterations: 2,
    disableRateLimit: true,
  };
}

describe("API auth session & security header hardening", () => {
  it("generates, hashes, formats, parses, and verifies refresh tokens in constant time", () => {
    const raw = generateRefreshToken();
    expect(raw).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const hash = hashRefreshToken(raw);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toBe(raw);
    expect(verifyRefreshToken(raw, hash)).toBe(true);
    expect(verifyRefreshToken(generateRefreshToken(), hash)).toBe(false);
    expect(verifyRefreshToken(raw, null)).toBe(false);

    const cookieVal = formatRefreshCookieValue("sess-abc-123", raw);
    expect(parseRefreshCookieValue(cookieVal)).toEqual({
      sessionId: "sess-abc-123",
      rawToken: raw,
    });
    expect(parseRefreshCookieValue("bad-value")).toBeNull();
    expect(parseRefreshCookieValue("a.b.c")).toBeNull();

    const parsedCookies = parseCookies(
      `theme=dark; vz_refresh=${encodeURIComponent(cookieVal)}; __proto__=evil`,
    );
    expect(parsedCookies["theme"]).toBe("dark");
    expect(parsedCookies["vz_refresh"]).toBe(cookieVal);
    expect(Object.hasOwn(parsedCookies, "__proto__")).toBe(false);

    expect(getRefreshCookieOptions(makeEnv("production"))).toMatchObject({
      httpOnly: true,
      sameSite: "strict",
      secure: true,
      path: REFRESH_COOKIE_PATH,
    });
    expect(getRefreshCookieOptions(makeEnv("development"))).toMatchObject({
      httpOnly: true,
      sameSite: "strict",
      secure: false,
      path: REFRESH_COOKIE_PATH,
    });
  });

  it("sets HSTS in production, Cache-Control: no-store on vault/auth/sessions, and blocks cross-origin refresh/logout", async () => {
    const prodApp = createApp(makeEnv("production"));
    const devApp = createApp(makeEnv("development"));

    // Production emits HSTS; dev omits HSTS so loopback HTTP is never pinned.
    const prodHealth = await request(prodApp).get(`${API_PREFIX}/health`);
    expect(prodHealth.headers["strict-transport-security"]).toContain(
      "max-age=31536000",
    );
    expect(prodHealth.headers["referrer-policy"]).toBe("no-referrer");

    const devHealth = await request(devApp).get(`${API_PREFIX}/health`);
    expect(devHealth.headers["strict-transport-security"]).toBeUndefined();

    // Cache-Control: no-store enforced on /vault, /auth, and /sessions.
    const vaultRes = await request(prodApp).get(`${API_PREFIX}/vault`);
    expect(vaultRes.status).toBe(401);
    expect(vaultRes.headers["cache-control"]).toContain("no-store");

    const sessionsRes = await request(prodApp).get(`${API_PREFIX}/sessions`);
    expect(sessionsRes.status).toBe(401);
    expect(sessionsRes.headers["cache-control"]).toContain("no-store");

    const refreshMissing = await request(prodApp).post(`${API_PREFIX}/auth/refresh`);
    expect(refreshMissing.status).toBe(401);
    expect(refreshMissing.headers["cache-control"]).toContain("no-store");
    const clearCookie = String(refreshMissing.headers["set-cookie"] ?? "");
    expect(clearCookie).toContain("HttpOnly");
    expect(clearCookie).toContain("SameSite=Strict");
    expect(clearCookie).toContain("Secure");

    // Cross-origin refresh/logout denied with 403.
    const evilRefresh = await request(prodApp)
      .post(`${API_PREFIX}/auth/refresh`)
      .set("Origin", "https://attacker.example");
    expect(evilRefresh.status).toBe(403);
    expect(evilRefresh.headers["cache-control"]).toContain("no-store");

    const evilLogout = await request(prodApp)
      .post(`${API_PREFIX}/auth/logout`)
      .set("Origin", "https://attacker.example");
    expect(evilLogout.status).toBe(403);

    const logoutRes = await request(prodApp)
      .post(`${API_PREFIX}/auth/logout`)
      .set("Origin", "https://vault.example.com");
    expect(logoutRes.status).toBe(204);
    expect(logoutRes.headers["cache-control"]).toContain("no-store");
  });
});
