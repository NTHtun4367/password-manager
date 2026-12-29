import { describe, expect, it, vi } from "vitest";
import { ARGON2ID_FAST_TEST_PROFILE } from "@vaultzero/crypto";
import { ZeroKnowledgeSyncClient } from "../src/lib/sync-client.js";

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
});
