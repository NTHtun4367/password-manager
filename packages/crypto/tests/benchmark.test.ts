import { describe, expect, it } from "vitest";
import type { VaultEntry, VaultPayload } from "@vaultzero/shared";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  ARGON2ID_PRODUCTION_PROFILE,
  decryptVaultEnvelope,
  deriveMasterKeyAsync,
  encryptVaultEnvelope,
  randomBytes,
  zeroize,
  type VaultAadContext,
} from "../src/index.js";

function buildEntries(count: number): VaultEntry[] {
  const now = "2026-12-29T16:30:00.000Z";
  const entries: VaultEntry[] = [];
  for (let i = 0; i < count; i += 1) {
    entries.push({
      id: `550e8400-e29b-41d4-a716-${String(i).padStart(12, "0")}`,
      kind: "login",
      title: `Entry ${i}`,
      favorite: false,
      tags: ["bench"],
      username: `user${i}@example.com`,
      password: `P@ssword-${i}-example-secret`,
      uris: [`https://service-${i}.example.com`],
      createdAt: now,
      updatedAt: now,
    });
  }
  return entries;
}

describe("KDF and vault size performance benchmark", () => {
  it("benchmarks production Argon2id profile and fast-profile encrypt/decrypt across vault sizes", async () => {
    const context: VaultAadContext = {
      accountId: "acct_bench",
      vaultId: "vault_bench",
      revision: 1,
    };

    const salt = randomBytes(32);
    const kdfStart = performance.now();
    const prodKey = await deriveMasterKeyAsync(
      "benchmark-master-password",
      salt,
      ARGON2ID_PRODUCTION_PROFILE,
    );
    const prodKdfMs = performance.now() - kdfStart;
    zeroize(prodKey);
    expect(prodKdfMs).toBeGreaterThanOrEqual(0);
    console.info(
      `[bench] Argon2id production (64MiB, t=3, p=1): ${prodKdfMs.toFixed(1)} ms`,
    );

    for (const size of [1, 100, 1_000]) {
      const payload: VaultPayload = {
        schemaVersion: 1,
        entries: buildEntries(size),
      };

      const encStart = performance.now();
      const envelope = await encryptVaultEnvelope(
        payload,
        "benchmark-master-password",
        context,
        { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
      );
      const encMs = performance.now() - encStart;

      const decStart = performance.now();
      const decrypted = await decryptVaultEnvelope(
        envelope,
        "benchmark-master-password",
        context,
      );
      const decMs = performance.now() - decStart;

      expect(decrypted.entries.length).toBe(size);
      console.info(
        `[bench] vault size=${size} entries | encrypt=${encMs.toFixed(1)} ms | decrypt=${decMs.toFixed(1)} ms | ciphertextB64Len=${envelope.ciphertext.length}`,
      );
    }
  });
});
