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
import { ELECTRON_APP_ORIGIN, type AppEnv } from "../src/config/env.js";
import { connectMongoDb, disconnectMongoDb } from "../src/lib/mongodb.js";
import {
  AuditEventModel,
  DeviceSessionModel,
  EncryptedVaultModel,
  UserAccountModel,
  VaultMetadataModel,
} from "../src/models/index.js";

let mongoServer: MongoMemoryServer | undefined;

const baseEnv: AppEnv = {
  nodeEnv: "test",
  host: "127.0.0.1",
  port: 0,
  corsOrigins: new Set([
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    ELECTRON_APP_ORIGIN,
  ]),
  mongodbUri: undefined,
  jwtSecret: "security-test-jwt-secret-that-is-well-over-thirty-two-bytes",
  jwtTtlSeconds: 900,
  sessionTtlDays: 30,
  authArgon2MemoryKiB: ARGON2ID_FAST_TEST_PROFILE.memoryKiB,
  authArgon2Iterations: ARGON2ID_FAST_TEST_PROFILE.iterations,
  disableRateLimit: true,
};

const app = createApp(baseEnv);
const rateLimitedApp = createApp({ ...baseEnv, disableRateLimit: false });

beforeAll(async () => {
  let uri = process.env["TEST_MONGODB_URI"];
  if (!uri) {
    mongoServer = await MongoMemoryServer.create();
    uri = mongoServer.getUri();
  }
  await connectMongoDb({
    uri,
    autoIndex: true,
    maxRetries: 2,
    initialRetryDelayMs: 100,
  });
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

describe("API & database automated attack simulation suite", () => {
  it("blocks NoSQL injection ($ne, $gt, $regex, dotted keys, prototype pollution) across auth and vault endpoints", async () => {
    const email = "victim@example.com";
    const masterPassword = "Victim-Ultra-Strong-Password!1";
    const salt = randomBytes(32);
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    const authKeyB64 = encodeBase64Url(derived.authKey);
    const saltB64 = encodeBase64Url(salt);
    zeroize(derived.authKey);
    zeroize(derived.vaultEncryptionKey);

    const registerRes = await request(app)
      .post(`${API_PREFIX}/auth/register`)
      .send({
        email,
        authKey: authKeyB64,
        kdfSalt: saltB64,
        kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      });
    expect(registerRes.status).toBe(201);
    const token = registerRes.body.accessToken as string;

    const injectionPayloads = [
      { email: { $ne: "" }, authKey: authKeyB64 },
      { email: { $gt: "" }, authKey: { $ne: null } },
      { email: { $regex: ".*" }, authKey: authKeyB64 },
      { email, authKey: authKeyB64, "user.role": "admin" },
      {
        email,
        authKey: authKeyB64,
        nested: { $where: "function(){return true;}" },
      },
      JSON.parse(
        `{"email":"${email}","authKey":"${authKeyB64}","__proto__":{"isAdmin":true}}`,
      ),
      { email, authKey: authKeyB64, constructor: { prototype: { admin: true } } },
    ];

    for (const payload of injectionPayloads) {
      const loginRes = await request(app)
        .post(`${API_PREFIX}/auth/login`)
        .send(payload);
      expect(loginRes.status).toBe(400);
      expect(loginRes.body.accessToken).toBeUndefined();
      expect(loginRes.headers["set-cookie"]).toBeUndefined();

      const regBody = Object.create(null) as Record<string, unknown>;
      for (const [key, value] of Object.entries(payload as Record<string, unknown>)) {
        Object.defineProperty(regBody, key, {
          value,
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
      regBody["kdfSalt"] = saltB64;
      regBody["kdfParams"] = ARGON2ID_FAST_TEST_PROFILE;
      const regRes = await request(app)
        .post(`${API_PREFIX}/auth/register`)
        .set("Content-Type", "application/json")
        .send(JSON.stringify(regBody));
      expect(regRes.status).toBe(400);
      expect(regRes.body.accessToken).toBeUndefined();
    }

    // Prelogin and vault endpoints also reject operator/dotted/query injections.
    const preloginInj = await request(app)
      .post(`${API_PREFIX}/auth/prelogin`)
      .send({ email: { $regex: "^victim" } });
    expect(preloginInj.status).toBe(400);

    const vaultPutInj = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({
        vaultId: "vault-1",
        expectedRevision: 0,
        envelope: {
          version: 1,
          kdf: "argon2id",
          kdfParams: { ...ARGON2ID_FAST_TEST_PROFILE, $gt: 0 },
          salt: saltB64,
          cipher: "aes-256-gcm",
          nonce: encodeBase64Url(randomBytes(12)),
          ciphertext: encodeBase64Url(randomBytes(32)),
          tag: encodeBase64Url(randomBytes(16)),
        },
      });
    expect(vaultPutInj.status).toBe(400);

    const vaultQueryInj = await request(app)
      .get(`${API_PREFIX}/vault?filter[$ne]=1`)
      .set("Authorization", `Bearer ${token}`);
    expect(vaultQueryInj.status).toBe(400);

    const vaultDottedQuery = await request(app)
      .get(`${API_PREFIX}/vault?user.email=victim@example.com`)
      .set("Authorization", `Bearer ${token}`);
    expect(vaultDottedQuery.status).toBe(400);

    expect(({} as Record<string, unknown>)["isAdmin"]).toBeUndefined();
  });

  it("enforces zero-knowledge database storage and rejects stale/rollback revisions with 409 Conflict", async () => {
    const email = "zkaudit@example.com";
    const masterPassword = "ZK-Audit-Master-Password!987654";
    const sentinelTitle = "SENTINEL_VAULT_TITLE_8d4f";
    const sentinelUser = "sentinel.account@corp.internal";
    const sentinelPass = "SENTINEL_CREDENTIAL_SECRET_c2b1";
    const sentinelNote = "SENTINEL_RECOVERY_PHRASE_a9e0";

    const salt = randomBytes(32);
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    const authKeyB64 = encodeBase64Url(derived.authKey);
    const vekB64 = encodeBase64Url(derived.vaultEncryptionKey);
    zeroize(derived.authKey);
    zeroize(derived.vaultEncryptionKey);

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
    const rawCookie = String(registerRes.headers["set-cookie"] ?? "").split(";")[0] ?? "";
    const rawRefreshToken = rawCookie.split(".")[1] ?? "";

    const vaultId = "vault-zk-audit-1";
    const payload: VaultPayload = {
      schemaVersion: 1,
      entries: [
        {
          id: "550e8400-e29b-41d4-a716-446655440000",
          kind: "login",
          title: sentinelTitle,
          favorite: true,
          tags: ["audit"],
          username: sentinelUser,
          password: sentinelPass,
          uris: ["https://vault-audit.example.com"],
          notes: sentinelNote,
          createdAt: "2026-12-30T00:00:00.000Z",
          updatedAt: "2026-12-30T00:00:00.000Z",
        },
      ],
    };

    const env1 = await createVaultEnvelope(
      payload,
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

    const env2 = await createVaultEnvelope(
      payload,
      masterPassword,
      { accountId: userId, vaultId, revision: 2 },
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    zeroize(env2.vaultEncryptionKey);

    const put2 = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({ vaultId, expectedRevision: 1, envelope: env2.envelope });
    expect(put2.status).toBe(200);
    expect(put2.body.revision).toBe(2);

    // Zero-knowledge audit across raw MongoDB documents.
    const objectId = new mongoose.Types.ObjectId(userId);
    const [rawUser, rawVault, rawAudits, rawMeta, rawSessions] = await Promise.all([
      UserAccountModel.findById(objectId).select("+authVerifier").lean(),
      EncryptedVaultModel.findOne({ userId: objectId }).lean(),
      AuditEventModel.find({ userId: objectId }).lean(),
      VaultMetadataModel.findOne({ userId: objectId }).lean(),
      DeviceSessionModel.find({ userId: objectId }).select("+refreshTokenHash").lean(),
    ]);

    const userJson = JSON.stringify(rawUser);
    expect(userJson).not.toContain(masterPassword);
    expect(userJson).not.toContain(authKeyB64);
    expect(userJson).not.toContain(vekB64);
    expect(rawUser?.authVerifier).toMatch(/^v1\$argon2id\$/);

    const vaultJson = JSON.stringify(rawVault);
    for (const secret of [
      masterPassword,
      authKeyB64,
      vekB64,
      sentinelTitle,
      sentinelUser,
      sentinelPass,
      sentinelNote,
      email,
    ]) {
      expect(vaultJson).not.toContain(secret);
    }

    const auditJson = JSON.stringify(rawAudits);
    for (const secret of [
      masterPassword,
      authKeyB64,
      vekB64,
      sentinelTitle,
      sentinelUser,
      sentinelPass,
      sentinelNote,
      email,
      env2.envelope.ciphertext,
    ]) {
      expect(auditJson).not.toContain(secret);
    }

    const metaJson = JSON.stringify(rawMeta);
    expect(metaJson).not.toContain(sentinelPass);
    expect(metaJson).not.toContain(email);

    const sessionJson = JSON.stringify(rawSessions);
    if (rawRefreshToken) {
      expect(sessionJson).not.toContain(rawRefreshToken);
    }
    expect(rawSessions[0]?.refreshTokenHash).toMatch(/^[0-9a-f]{64}$/);

    // Stale revision (1 when server is at 2) and reset (0) are rejected with 409 Conflict.
    const stalePut = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({ vaultId, expectedRevision: 1, envelope: env1.envelope });
    expect(stalePut.status).toBe(409);
    expect(stalePut.body.error.details.currentRevision).toEqual(["2"]);

    const resetPut = await request(app)
      .put(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`)
      .send({ vaultId, expectedRevision: 0, envelope: env1.envelope });
    expect(resetPut.status).toBe(409);
    expect(resetPut.body.error.details.currentRevision).toEqual(["2"]);

    // Simulated backend collection rollback caught by GET /api/v1/vault.
    await VaultMetadataModel.updateOne(
      { userId: objectId, vaultId },
      { $set: { currentRevision: 9 } },
    );
    const rolledBackGet = await request(app)
      .get(`${API_PREFIX}/vault`)
      .set("Authorization", `Bearer ${token}`);
    expect(rolledBackGet.status).toBe(409);
    expect(rolledBackGet.body.error.message).toContain(
      "Potential vault rollback detected",
    );
  });

  it("rate limits brute-force login attempts with 429 Too Many Requests", async () => {
    const fakeAuthKey = encodeBase64Url(randomBytes(32));
    const statuses: number[] = [];

    for (let i = 0; i < 31; i += 1) {
      const res = await request(rateLimitedApp)
        .post(`${API_PREFIX}/auth/login`)
        .send({ email: "bruteforce@example.com", authKey: fakeAuthKey });
      statuses.push(res.status);
    }

    expect(statuses.slice(0, 30).every((code) => code === 401)).toBe(true);
    expect(statuses[30]).toBe(429);
  }, 60_000);
});
