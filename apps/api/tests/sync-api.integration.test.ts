import mongoose from "mongoose";
import { MongoMemoryServer } from "mongodb-memory-server";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  createVaultEnvelope,
  deriveVaultKeysAsync,
  encodeBase64Url,
  randomBytes,
  zeroize,
} from "@vaultzero/crypto";
import { API_PREFIX, type VaultPayload } from "@vaultzero/shared";
import { createApp } from "../src/app.js";
import {
  DEFAULT_DEV_MONGODB_URI,
  ELECTRON_APP_ORIGIN,
  parseEnv,
  type AppEnv,
} from "../src/config/env.js";
import {
  connectMongoDb,
  disconnectMongoDb,
  formatMongoError,
  redactMongoUri,
} from "../src/lib/mongodb.js";
import { errorHandler } from "../src/middleware/error-handler.js";
import {
  AuditEventModel,
  DeviceSessionModel,
  EncryptedVaultModel,
  UserAccountModel,
  VaultMetadataModel,
} from "../src/models/index.js";

let mongoServer: MongoMemoryServer | undefined;

const testEnv: AppEnv = {
  nodeEnv: "test",
  host: "127.0.0.1",
  port: 0,
  corsOrigins: new Set([
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    ELECTRON_APP_ORIGIN,
  ]),
  mongodbUri: undefined,
  jwtSecret: "test-jwt-secret-that-is-well-over-thirty-two-characters-long",
  jwtTtlSeconds: 900,
  sessionTtlDays: 30,
  authArgon2MemoryKiB: ARGON2ID_FAST_TEST_PROFILE.memoryKiB,
  authArgon2Iterations: ARGON2ID_FAST_TEST_PROFILE.iterations,
  disableRateLimit: true,
};

const app = createApp(testEnv);

beforeAll(async () => {
  let uri = process.env["TEST_MONGODB_URI"];
  if (!uri) {
    mongoServer = await MongoMemoryServer.create();
    uri = mongoServer.getUri();
  }
  await connectMongoDb({ uri, autoIndex: true, maxRetries: 2, initialRetryDelayMs: 100 });
  await Promise.all([
    UserAccountModel.syncIndexes(),
    VaultMetadataModel.syncIndexes(),
    EncryptedVaultModel.syncIndexes(),
    DeviceSessionModel.syncIndexes(),
    AuditEventModel.syncIndexes(),
  ]);
});

afterAll(async () => {
  await disconnectMongoDb();
  if (mongoServer) {
    await mongoServer.stop();
  }
});

describe("Zero-knowledge sync API integration (MongoDB)", () => {
  it("registers, blocks enumeration on prelogin, hashes AuthKey with Argon2id, and rejects NoSQL injection", async () => {
    const email = "alice@example.com";
    const masterPassword = "Correct Horse Battery Staple 1!";
    const salt = randomBytes(32);
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    const authKeyB64 = encodeBase64Url(derived.authKey);
    const vekB64 = encodeBase64Url(derived.vaultEncryptionKey);
    const saltB64 = encodeBase64Url(salt);
    zeroize(derived.authKey);
    zeroize(derived.vaultEncryptionKey);

    // Reject extra secret fields (e.g., accidentally sending masterPassword/VEK).
    const rejectedExtra = await request(app)
      .post(`${API_PREFIX}/auth/register`)
      .send({
        email,
        authKey: authKeyB64,
        kdfSalt: saltB64,
        kdfParams: ARGON2ID_FAST_TEST_PROFILE,
        masterPassword,
      });
    expect(rejectedExtra.status).toBe(400);

    // Valid registration.
    const registerRes = await request(app)
      .post(`${API_PREFIX}/auth/register`)
      .send({
        email,
        authKey: authKeyB64,
        kdfSalt: saltB64,
        kdfParams: ARGON2ID_FAST_TEST_PROFILE,
        deviceName: "Laptop A",
      });
    expect(registerRes.status).toBe(201);
    const userId = registerRes.body.user.id as string;
    const tokenA = registerRes.body.accessToken as string;
    expect(tokenA.length).toBeGreaterThan(20);
    expect(registerRes.body.refreshToken).toBeUndefined();
    const registerCookie = String(registerRes.headers["set-cookie"] ?? "");
    expect(registerCookie).toContain("vz_refresh=");
    expect(registerCookie).toContain("HttpOnly");
    expect(registerCookie).toContain("SameSite=Strict");
    expect(registerCookie).toContain(`Path=${API_PREFIX}/auth`);
    expect(registerRes.headers["cache-control"]).toContain("no-store");

    // Verify stored account hashes AuthKey again and never stores raw keys or passwords.
    const rawUser = await UserAccountModel.findById(userId).select("+authVerifier").lean();
    expect(rawUser?.authVerifier).toMatch(/^v1\$argon2id\$/);
    const rawUserJson = JSON.stringify(rawUser);
    expect(rawUserJson).not.toContain(masterPassword);
    expect(rawUserJson).not.toContain(authKeyB64);
    expect(rawUserJson).not.toContain(vekB64);

    // Refresh cookie rotates on /auth/refresh and revokes session on replay.
    const firstCookiePair = registerCookie.split(";")[0]!;
    const refreshRes = await request(app)
      .post(`${API_PREFIX}/auth/refresh`)
      .set("Cookie", firstCookiePair);
    expect(refreshRes.status).toBe(200);
    expect(refreshRes.body.accessToken.length).toBeGreaterThan(20);
    const rotatedCookie = String(refreshRes.headers["set-cookie"] ?? "").split(";")[0]!;
    expect(rotatedCookie).not.toBe(firstCookiePair);

    // Replaying old cookie revokes session immediately (reuse detection).
    const replayRes = await request(app)
      .post(`${API_PREFIX}/auth/refresh`)
      .set("Cookie", firstCookiePair);
    expect(replayRes.status).toBe(401);
    const revokedAfterReplay = await request(app)
      .post(`${API_PREFIX}/auth/refresh`)
      .set("Cookie", rotatedCookie);
    expect(revokedAfterReplay.status).toBe(401);

    // Re-login to get a fresh active session A for subsequent assertions.
    const reloginA = await request(app)
      .post(`${API_PREFIX}/auth/login`)
      .send({ email, authKey: authKeyB64, deviceName: "Laptop A" });
    expect(reloginA.status).toBe(200);
    const activeTokenA = reloginA.body.accessToken as string;

    // Prelogin returns real salt for known user and decoy salt for unknown user.
    const realPrelogin = await request(app)
      .post(`${API_PREFIX}/auth/prelogin`)
      .send({ email });
    expect(realPrelogin.status).toBe(200);
    expect(realPrelogin.body.kdfSalt).toBe(saltB64);

    const decoyPrelogin = await request(app)
      .post(`${API_PREFIX}/auth/prelogin`)
      .send({ email: "nonexistent@example.com" });
    expect(decoyPrelogin.status).toBe(200);
    expect(decoyPrelogin.body.kdfSalt).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // NoSQL injection keys (`$` / `.`) are rejected loudly with 400.
    const injectionRes = await request(app)
      .post(`${API_PREFIX}/auth/login`)
      .send({ email: { $ne: "" }, authKey: authKeyB64 });
    expect(injectionRes.status).toBe(400);

    const dottedRes = await request(app)
      .post(`${API_PREFIX}/auth/login`)
      .send({ email, authKey: authKeyB64, "a.b": 1 });
    expect(dottedRes.status).toBe(400);

    // Wrong authKey returns 401.
    const badLogin = await request(app)
      .post(`${API_PREFIX}/auth/login`)
      .send({ email, authKey: encodeBase64Url(randomBytes(32)) });
    expect(badLogin.status).toBe(401);

    // Second device login succeeds.
    const loginB = await request(app)
      .post(`${API_PREFIX}/auth/login`)
      .send({ email, authKey: authKeyB64, deviceName: "Desktop B" });
    expect(loginB.status).toBe(200);
    const tokenB = loginB.body.accessToken as string;
    const sessionBId = loginB.body.session.id as string;

    // Session list returns both active sessions.
    const listRes = await request(app)
      .get(`${API_PREFIX}/sessions`)
      .set("Authorization", `Bearer ${activeTokenA}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.sessions.length).toBe(2);

    // Revoking Desktop B immediately invalidates its JWT.
    const revokeRes = await request(app)
      .delete(`${API_PREFIX}/sessions/${sessionBId}`)
      .set("Authorization", `Bearer ${activeTokenA}`);
    expect(revokeRes.status).toBe(204);

    const afterRevoke = await request(app)
      .get(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${tokenB}`);
    expect(afterRevoke.status).toBe(401);

    // Confirm TTL index on DeviceSession.expiresAt exists.
    const indexes = await DeviceSessionModel.collection.indexes();
    const ttlIndex = indexes.find(
      (idx) => idx.key?.["expiresAt"] === 1 && idx.expireAfterSeconds === 0,
    );
    expect(ttlIndex).toBeTruthy();
  });

  it("stores only encrypted blobs and atomically rejects stale/concurrent revisions with 409 Conflict", async () => {
    const email = "bob@example.com";
    const masterPassword = "Bob Very Strong Passphrase 2!";
    const salt = randomBytes(32);
    const keys = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    const authKeyB64 = encodeBase64Url(keys.authKey);
    zeroize(keys.authKey);
    zeroize(keys.vaultEncryptionKey);

    const registerRes = await request(app)
      .post(`${API_PREFIX}/auth/register`)
      .send({
        email,
        authKey: authKeyB64,
        kdfSalt: encodeBase64Url(salt),
        kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      });
    expect(registerRes.status).toBe(201);
    const userId = registerRes.body.user.id as string;
    const token = registerRes.body.accessToken as string;

    // Unauthenticated request rejected.
    expect((await request(app).get(`${API_PREFIX}/vault`)).status).toBe(401);

    // Initial GET returns empty revision 0.
    const emptyGet = await request(app)
      .get(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`);
    expect(emptyGet.status).toBe(200);
    expect(emptyGet.body).toEqual({
      vaultId: null,
      revision: 0,
      updatedAt: null,
      envelope: null,
    });

    const vaultId = "vault-bob-primary";
    const secretPayload: VaultPayload = {
      schemaVersion: 1,
      entries: [
        {
          id: "550e8400-e29b-41d4-a716-446655440000",
          kind: "login",
          title: "Primary Bank",
          favorite: true,
          tags: ["finance"],
          username: "bob.bank@example.com",
          password: "ULTRA-SECRET-BANK-PASSWORD-999",
          uris: ["https://bank.example.com"],
          notes: "CONFIDENTIAL-RECOVERY-NOTE",
          createdAt: "2026-12-29T16:30:00.000Z",
          updatedAt: "2026-12-29T16:30:00.000Z",
        },
      ],
    };

    const env1 = await createVaultEnvelope(
      secretPayload,
      masterPassword,
      { accountId: userId, vaultId, revision: 1 },
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    zeroize(env1.vaultEncryptionKey);

    const put1 = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({ vaultId, expectedRevision: 0, envelope: env1.envelope });
    expect(put1.status).toBe(200);
    expect(put1.body.revision).toBe(1);

    // Raw MongoDB document must NEVER contain plaintext credentials.
    const storedVaultDoc = await EncryptedVaultModel.findOne({
      userId: new mongoose.Types.ObjectId(userId),
    }).lean();
    const storedJson = JSON.stringify(storedVaultDoc);
    expect(storedJson).not.toContain("Primary Bank");
    expect(storedJson).not.toContain("bob.bank@example.com");
    expect(storedJson).not.toContain("ULTRA-SECRET-BANK-PASSWORD-999");
    expect(storedJson).not.toContain("CONFIDENTIAL-RECOVERY-NOTE");
    expect(storedJson).not.toContain(masterPassword);

    // Two concurrent updates targeting revision 1: exactly one succeeds (rev 2), one gets 409.
    const env2a = await createVaultEnvelope(
      secretPayload,
      masterPassword,
      { accountId: userId, vaultId, revision: 2 },
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    zeroize(env2a.vaultEncryptionKey);
    const env2b = await createVaultEnvelope(
      secretPayload,
      masterPassword,
      { accountId: userId, vaultId, revision: 2 },
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    zeroize(env2b.vaultEncryptionKey);

    const [resA, resB] = await Promise.all([
      request(app)
        .put(`${API_PREFIX}/vault`)
        .set("Authorization", `Bearer ${token}`)
        .send({ vaultId, expectedRevision: 1, envelope: env2a.envelope }),
      request(app)
        .put(`${API_PREFIX}/vault`)
        .set("Authorization", `Bearer ${token}`)
        .send({ vaultId, expectedRevision: 1, envelope: env2b.envelope }),
    ]);

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    // Stale push targeting revision 1 is deterministically rejected with 409.
    const stale = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({ vaultId, expectedRevision: 1, envelope: env2a.envelope });
    expect(stale.status).toBe(409);
    expect(stale.body.error.details.currentRevision).toEqual(["2"]);

    // Server detects collection rollback when VaultMetadata.currentRevision > EncryptedVault.revision.
    await VaultMetadataModel.updateOne(
      { userId: new mongoose.Types.ObjectId(userId), vaultId },
      { $set: { currentRevision: 5 } },
    );
    const rollbackGet = await request(app)
      .get(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`);
    expect(rollbackGet.status).toBe(409);
    expect(rollbackGet.body.error.message).toContain(
      "Potential vault rollback detected",
    );

    // Privacy check: AuditEvent documents contain no emails, passwords, or ciphertexts.
    const audits = await AuditEventModel.find({
      userId: new mongoose.Types.ObjectId(userId),
    }).lean();
    expect(audits.length).toBeGreaterThanOrEqual(3);
    const auditJson = JSON.stringify(audits);
    expect(auditJson).not.toContain(email);
    expect(auditJson).not.toContain("ULTRA-SECRET-BANK-PASSWORD-999");
    expect(auditJson).not.toContain(env1.envelope.ciphertext);
  });

  it("defaults MONGODB_URI in dev, allows localhost:3000 and app://vaultzero CORS with credentials, and redacts DB secrets", async () => {
    const devEnv = parseEnv({ NODE_ENV: "development" });
    expect(devEnv.mongodbUri).toBe(DEFAULT_DEV_MONGODB_URI);
    expect(devEnv.corsOrigins.has("http://localhost:3000")).toBe(true);
    expect(devEnv.corsOrigins.has("http://127.0.0.1:3000")).toBe(true);
    expect(devEnv.corsOrigins.has("app://vaultzero")).toBe(true);

    expect(() =>
      parseEnv({ NODE_ENV: "development", CORS_ORIGIN: "*" }),
    ).toThrow(/CORS_ORIGIN/);
    expect(() =>
      parseEnv({ NODE_ENV: "development", CORS_ORIGIN: "app://evil.example" }),
    ).toThrow(/CORS_ORIGIN/);

    // Preflight from Next.js dev origin.
    const localhostPreflight = await request(app)
      .options(`${API_PREFIX}/vault`)
      .set("Origin", "http://localhost:3000")
      .set("Access-Control-Request-Method", "PUT")
      .set("Access-Control-Request-Headers", "Authorization, Content-Type");
    expect(localhostPreflight.status).toBe(204);
    expect(localhostPreflight.headers["access-control-allow-origin"]).toBe(
      "http://localhost:3000",
    );
    expect(localhostPreflight.headers["access-control-allow-credentials"]).toBe(
      "true",
    );
    expect(
      localhostPreflight.headers["access-control-allow-headers"],
    ).toContain("Authorization");

    // Preflight from Electron packaged origin.
    const electronPreflight = await request(app)
      .options(`${API_PREFIX}/vault`)
      .set("Origin", "app://vaultzero")
      .set("Access-Control-Request-Method", "GET")
      .set("Access-Control-Request-Headers", "Authorization");
    expect(electronPreflight.status).toBe(204);
    expect(electronPreflight.headers["access-control-allow-origin"]).toBe(
      "app://vaultzero",
    );
    expect(electronPreflight.headers["access-control-allow-credentials"]).toBe(
      "true",
    );
    expect(electronPreflight.headers["cross-origin-resource-policy"]).toBe(
      "cross-origin",
    );

    // Disallowed origin is not echoed.
    const evilRes = await request(app)
      .get(`${API_PREFIX}/health`)
      .set("Origin", "https://evil.example");
    expect(evilRes.headers["access-control-allow-origin"]).toBeUndefined();

    // Redaction never exposes credentials or query secrets.
    expect(
      redactMongoUri(
        "mongodb+srv://secretUser:secretPass123@cluster0.example.mongodb.net/vaultzero?retryWrites=true",
      ),
    ).toBe("mongodb+srv://cluster0.example.mongodb.net/vaultzero");
    const dbErr = new Error(
      "Failed connecting to mongodb://admin:TopSecretPass@127.0.0.1:27017/vaultzero?authSource=admin",
    );
    dbErr.name = "MongoServerSelectionError";
    expect(formatMongoError(dbErr)).not.toContain("TopSecretPass");
    expect(formatMongoError(dbErr)).toContain("127.0.0.1:27017/vaultzero");

    // errorHandler maps database unavailability errors to 503 SERVICE_UNAVAILABLE.
    let statusCode = 0;
    let payload: unknown;
    const mockRes = {
      locals: { requestId: "req-db-down" },
      status(code: number) {
        statusCode = code;
        return this;
      },
      json(body: unknown) {
        payload = body;
        return this;
      },
    };
    errorHandler(
      dbErr,
      {} as Parameters<typeof errorHandler>[1],
      mockRes as unknown as Parameters<typeof errorHandler>[2],
      () => undefined,
    );
    expect(statusCode).toBe(503);
    expect(payload).toMatchObject({
      error: { code: "SERVICE_UNAVAILABLE", requestId: "req-db-down" },
    });
    expect(JSON.stringify(payload)).not.toContain("TopSecretPass");
  });
});
