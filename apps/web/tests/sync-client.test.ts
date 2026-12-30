import { describe, expect, it, vi } from "vitest";
import { ARGON2ID_FAST_TEST_PROFILE } from "@vaultzero/crypto";
import {
  ZeroKnowledgeSyncClient,
  resolveApiBaseUrl,
} from "../src/lib/sync-client.js";

describe("ZeroKnowledgeSyncClient", () => {
  it("sends only derived AuthKey (never masterPassword) and handles offline and 409 conflict cleanly", async () => {
    const capturedBodies: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (typeof init?.body === "string") {
        capturedBodies.push(init.body);
      }

      if (url.endsWith("/auth/register")) {
        return new Response(
          JSON.stringify({
            accessToken: "jwt-token-value",
            expiresAt: "2026-12-29T18:00:00.000Z",
            user: { id: "user-1", email: "alice@example.com" },
            session: {
              id: "sess-1",
              deviceName: "Web",
              createdAt: "2026-12-29T17:00:00.000Z",
              lastSeenAt: "2026-12-29T17:00:00.000Z",
              expiresAt: "2027-01-28T17:00:00.000Z",
              current: true,
            },
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/vault")) {
        return new Response(
          JSON.stringify({
            error: {
              code: "CONFLICT",
              message: "Vault revision conflict.",
              details: { currentRevision: ["5"] },
            },
          }),
          { status: 409, headers: { "Content-Type": "application/json" } },
        );
      }

      throw new TypeError("Failed to fetch");
    });

    const client = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      fetchImpl: fetchMock,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    const reg = await client.register(
      "alice@example.com",
      "NeverSentMasterPassword!",
      "Web",
    );
    expect(reg.status).toBe("ok");
    expect(capturedBodies[0]).not.toContain("NeverSentMasterPassword!");

    const parsedBody = JSON.parse(capturedBodies[0]!) as Record<string, unknown>;
    expect(typeof parsedBody["authKey"]).toBe("string");
    expect(parsedBody["vaultEncryptionKey"]).toBeUndefined();

    const conflict = await client.pushVault("jwt-token-value", "vault-1", 2, {
      version: 1,
      kdf: "argon2id",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      salt: Buffer.alloc(32, 0x11).toString("base64url"),
      cipher: "aes-256-gcm",
      nonce: Buffer.alloc(12, 0x22).toString("base64url"),
      ciphertext: Buffer.alloc(24, 0x33).toString("base64url"),
      tag: Buffer.alloc(16, 0x44).toString("base64url"),
    });
    expect(conflict.status).toBe("conflict");
    if (conflict.status === "conflict") {
      expect(conflict.currentRevision).toBe(5);
    }

    // Offline network error degrades gracefully.
    const offlineClient = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      fetchImpl: vi.fn<typeof fetch>(async () => {
        throw new TypeError("Network offline");
      }),
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    const offline = await offlineClient.pullVault("jwt-token-value");
    expect(offline.status).toBe("offline");
  });

  it("normalizes NEXT_PUBLIC_API_URL, sends credentials: include, and surfaces 503 messages", async () => {
    const prevApiUrl = process.env.NEXT_PUBLIC_API_URL;
    const prevBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL;
    delete process.env.NEXT_PUBLIC_API_URL;
    delete process.env.NEXT_PUBLIC_API_BASE_URL;
    try {
      expect(resolveApiBaseUrl()).toBe("http://localhost:4000/api/v1");
      process.env.NEXT_PUBLIC_API_URL = "http://localhost:4500/";
      expect(resolveApiBaseUrl()).toBe("http://localhost:4500/api/v1");
      expect(resolveApiBaseUrl("https://sync.example.com/api/v1/")).toBe(
        "https://sync.example.com/api/v1",
      );
    } finally {
      if (prevApiUrl === undefined) delete process.env.NEXT_PUBLIC_API_URL;
      else process.env.NEXT_PUBLIC_API_URL = prevApiUrl;
      if (prevBaseUrl === undefined) delete process.env.NEXT_PUBLIC_API_BASE_URL;
      else process.env.NEXT_PUBLIC_API_BASE_URL = prevBaseUrl;
    }

    let seenCredentials: RequestCredentials | undefined;
    const client = new ZeroKnowledgeSyncClient({
      baseUrl: "http://localhost:4000",
      fetchImpl: vi.fn<typeof fetch>(async (_input, init) => {
        seenCredentials = init?.credentials;
        return new Response(
          JSON.stringify({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Database is temporarily unavailable.",
            },
          }),
          { status: 503, headers: { "Content-Type": "application/json" } },
        );
      }),
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    expect(client.baseUrl).toBe("http://localhost:4000/api/v1");
    const res = await client.pullVault("jwt-token");
    expect(seenCredentials).toBe("include");
    expect(res).toEqual({
      status: "error",
      message: "Database is temporarily unavailable.",
    });
  });

  it("rejects KDF downgrade on prelogin/vault pull, detects server rollback, and uses HttpOnly cookie refresh/logout", async () => {
    const validEnvelope = {
      version: 1,
      kdf: "argon2id",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      salt: Buffer.alloc(32, 0x11).toString("base64url"),
      cipher: "aes-256-gcm",
      nonce: Buffer.alloc(12, 0x22).toString("base64url"),
      ciphertext: Buffer.alloc(24, 0x33).toString("base64url"),
      tag: Buffer.alloc(16, 0x44).toString("base64url"),
    };

    // 1. Downgraded prelogin kdfParams rejected with KDF downgrade message.
    const downgradedPreloginClient = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      fetchImpl: vi.fn<typeof fetch>(async () =>
        new Response(
          JSON.stringify({
            kdf: "argon2id",
            kdfSalt: Buffer.alloc(32, 0x11).toString("base64url"),
            kdfParams: { memoryKiB: 1_024, iterations: 1, parallelism: 1 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      ),
    });
    const preloginResult = await downgradedPreloginClient.login(
      "alice@example.com",
      "StrongMasterPassword!",
      "Web",
    );
    expect(preloginResult.status).toBe("error");
    if (preloginResult.status === "error") {
      expect(preloginResult.message).toMatch(/KDF downgrade rejected/i);
    }

    // 2. Downgraded remote vault envelope rejected before parsing/decryption.
    const downgradedVaultClient = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      fetchImpl: vi.fn<typeof fetch>(async () =>
        new Response(
          JSON.stringify({
            vaultId: "vault-1",
            revision: 3,
            updatedAt: "2026-12-30T00:00:00.000Z",
            envelope: {
              ...validEnvelope,
              kdfParams: { memoryKiB: 4_096, iterations: 2, parallelism: 1 },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      ),
    });
    const downgradedPull = await downgradedVaultClient.pullVault("jwt-token");
    expect(downgradedPull.status).toBe("error");
    if (downgradedPull.status === "error") {
      expect(downgradedPull.message).toMatch(/KDF downgrade rejected/i);
    }

    // 3. Rollback detection rejects lower server revision (including 0).
    let serverRevision = 4;
    const rollbackClient = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      fetchImpl: vi.fn<typeof fetch>(async () =>
        new Response(
          JSON.stringify({
            vaultId: serverRevision === 0 ? null : "vault-1",
            revision: serverRevision,
            updatedAt: serverRevision === 0 ? null : "2026-12-30T00:00:00.000Z",
            envelope: serverRevision === 0 ? null : validEnvelope,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      ),
    });
    rollbackClient.recordVerifiedRevision("user-1", 5);
    const rolledBack = await rollbackClient.pullVault("jwt-token", {
      accountId: "user-1",
    });
    expect(rolledBack.status).toBe("rollback");
    if (rolledBack.status === "rollback") {
      expect(rolledBack.message).toContain("Potential vault rollback detected");
      expect(rolledBack.currentRevision).toBe(4);
      expect(rolledBack.expectedMinRevision).toBe(5);
    }

    serverRevision = 0;
    const deletedRollback = await rollbackClient.pullVault("jwt-token", {
      accountId: "user-1",
    });
    expect(deletedRollback.status).toBe("rollback");

    // 4. Refresh and logout send credentials: "include" with no Authorization token required.
    const seenCalls: Array<{ url: string; credentials?: RequestCredentials; auth?: string | null }> = [];
    const sessionClient = new ZeroKnowledgeSyncClient({
      baseUrl: "http://127.0.0.1:4000/api/v1",
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      fetchImpl: vi.fn<typeof fetch>(async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        seenCalls.push({
          url,
          ...(init?.credentials ? { credentials: init.credentials } : {}),
          auth: headers.get("authorization"),
        });
        if (url.endsWith("/auth/refresh")) {
          return new Response(
            JSON.stringify({
              accessToken: "fresh-memory-access-token",
              expiresAt: "2026-12-30T00:15:00.000Z",
              user: { id: "user-1", email: "alice@example.com" },
              session: {
                id: "sess-1",
                deviceName: "Web",
                createdAt: "2026-12-29T17:00:00.000Z",
                lastSeenAt: "2026-12-30T00:00:00.000Z",
                expiresAt: "2027-01-28T17:00:00.000Z",
                current: true,
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(null, { status: 204 });
      }),
    });

    const refreshed = await sessionClient.refreshSession();
    expect(refreshed.status).toBe("ok");
    const loggedOut = await sessionClient.logout();
    expect(loggedOut.status).toBe("ok");
    expect(seenCalls).toEqual([
      {
        url: "http://127.0.0.1:4000/api/v1/auth/refresh",
        credentials: "include",
        auth: null,
      },
      {
        url: "http://127.0.0.1:4000/api/v1/auth/logout",
        credentials: "include",
        auth: null,
      },
    ]);
  });
});
