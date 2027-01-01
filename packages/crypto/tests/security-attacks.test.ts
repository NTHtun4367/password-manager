import { describe, expect, it } from "vitest";
import type { VaultPayload } from "@vaultzero/shared";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  CryptoAuthenticationError,
  CryptoValidationError,
  KdfDowngradeError,
  buildVaultAad,
  decodeBase64Url,
  decryptBackup,
  decryptVaultEnvelope,
  deriveMasterKey,
  deriveMasterKeyAsync,
  encodeBase64Url,
  encryptBackup,
  encryptVaultEnvelope,
  openVaultEnvelope,
  randomBytes,
  type VaultAadContext,
} from "../src/index.js";

const SENTINEL_SECRET = "SUPER_SECRET_SENTINEL_PLAINTEXT_9f3a";

const baseContext: VaultAadContext = {
  accountId: "user-alice-001",
  vaultId: "vault-primary-001",
  revision: 3,
};

const samplePayload: VaultPayload = {
  schemaVersion: 1,
  entries: [
    {
      id: "550e8400-e29b-41d4-a716-446655440000",
      kind: "login",
      title: "Production Root Account",
      favorite: true,
      tags: ["critical"],
      username: "root@example.com",
      password: SENTINEL_SECRET,
      uris: ["https://admin.example.com"],
      createdAt: "2026-12-30T00:00:00.000Z",
      updatedAt: "2026-12-30T00:00:00.000Z",
    },
  ],
};

function flipSingleBit(encoded: string, byteIndex: number, bitIndex: number): string {
  const bytes = decodeBase64Url(encoded);
  bytes[byteIndex] = (bytes[byteIndex] ?? 0) ^ (1 << bitIndex);
  return encodeBase64Url(bytes);
}

function truncateEncoded(encoded: string, remainingBytes: number): string {
  const bytes = decodeBase64Url(encoded);
  return encodeBase64Url(bytes.subarray(0, remainingBytes));
}

function assertNoSecretLeak(error: unknown): void {
  const message = error instanceof Error ? error.message : String(error);
  expect(message).not.toContain(SENTINEL_SECRET);
  expect(message).not.toContain("root@example.com");
  expect(message).not.toContain("Production Root Account");
}

describe("Cryptographic attack simulation suite", () => {
  it("blocks KDF downgrade attacks across derivation, vault envelopes, and backups", async () => {
    const masterPassword = "Attack-Sim-Master-Password!1";
    const validSalt = randomBytes(32);

    const weakProfiles = [
      { memoryKiB: 4_096, iterations: 3, parallelism: 1 },
      { memoryKiB: 19_455, iterations: 2, parallelism: 1 },
      { memoryKiB: 0, iterations: 3, parallelism: 1 },
      { memoryKiB: -1, iterations: 3, parallelism: 1 },
      { memoryKiB: 65_536, iterations: 1, parallelism: 1 },
      { memoryKiB: 65_536, iterations: 0, parallelism: 1 },
      { memoryKiB: 65_536, iterations: 2, parallelism: 0 },
    ];

    for (const profile of weakProfiles) {
      expect(() => deriveMasterKey(masterPassword, validSalt, profile)).toThrow(
        KdfDowngradeError,
      );
      await expect(
        deriveMasterKeyAsync(masterPassword, validSalt, profile),
      ).rejects.toThrow(KdfDowngradeError);
    }

    for (const shortLen of [0, 8, 15]) {
      expect(() =>
        deriveMasterKey(
          masterPassword,
          randomBytes(shortLen),
          ARGON2ID_FAST_TEST_PROFILE,
        ),
      ).toThrow(KdfDowngradeError);
    }

    const envelope = await encryptVaultEnvelope(
      samplePayload,
      masterPassword,
      baseContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    const backup = await encryptBackup(samplePayload, masterPassword, {
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    for (const profile of weakProfiles) {
      await expect(
        decryptVaultEnvelope(
          { ...envelope, kdfParams: profile },
          masterPassword,
          baseContext,
        ),
      ).rejects.toThrow(KdfDowngradeError);
      await expect(
        openVaultEnvelope(
          { ...envelope, kdfParams: profile },
          masterPassword,
          baseContext,
        ),
      ).rejects.toThrow(KdfDowngradeError);
      await expect(
        decryptBackup(
          { ...backup, envelope: { ...backup.envelope, kdfParams: profile } },
          masterPassword,
        ),
      ).rejects.toThrow(KdfDowngradeError);
    }

    // Weak algorithm substitution and short salt in remote envelope/backup rejected.
    await expect(
      decryptVaultEnvelope(
        { ...envelope, kdf: "pbkdf2" },
        masterPassword,
        baseContext,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    await expect(
      decryptVaultEnvelope(
        { ...envelope, salt: encodeBase64Url(randomBytes(8)) },
        masterPassword,
        baseContext,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    // Test-only override is strictly disallowed in production runtime.
    const prevNodeEnv = process.env["NODE_ENV"];
    process.env["NODE_ENV"] = "production";
    try {
      expect(() =>
        deriveMasterKey(
          masterPassword,
          validSalt,
          { memoryKiB: 32, iterations: 1, parallelism: 1 },
          { allowUnsafeLowCostForTesting: true },
        ),
      ).toThrow(KdfDowngradeError);
    } finally {
      if (prevNodeEnv === undefined) delete process.env["NODE_ENV"];
      else process.env["NODE_ENV"] = prevNodeEnv;
    }
  });

  it("blocks cross-revision, cross-account, cross-vault, and uint32-wraparound replay attacks", async () => {
    const masterPassword = "Replay-Test-Master-Password!2";
    const envelope = await encryptVaultEnvelope(
      samplePayload,
      masterPassword,
      baseContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );

    const forgedContexts: VaultAadContext[] = [
      { ...baseContext, revision: baseContext.revision + 1 }, // N -> N+1
      { ...baseContext, revision: baseContext.revision - 1 }, // N -> N-1 (rollback)
      { ...baseContext, accountId: "user-mallory-999" }, // cross-account replay
      { ...baseContext, vaultId: "vault-other-999" }, // cross-vault replay
    ];

    for (const forged of forgedContexts) {
      await expect(
        decryptVaultEnvelope(envelope, masterPassword, forged),
      ).rejects.toThrow(CryptoAuthenticationError);
      await expect(
        openVaultEnvelope(envelope, masterPassword, forged),
      ).rejects.toThrow(CryptoAuthenticationError);
    }

    // Uint32 overflow revisions cannot wrap around to bypass AAD binding.
    const header = {
      version: 1 as const,
      kdf: "argon2id" as const,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      salt: decodeBase64Url(envelope.salt),
      cipher: "aes-256-gcm" as const,
    };
    expect(() =>
      buildVaultAad(header, { ...baseContext, revision: 0x1_0000_0000 }),
    ).toThrow(CryptoValidationError);
    expect(() =>
      buildVaultAad(header, { ...baseContext, revision: 0x1_0000_0003 }),
    ).toThrow(CryptoValidationError);
  });

  it("rejects single-bit flips and truncation in nonce, ciphertext, tag, and salt without leaking plaintext", async () => {
    const masterPassword = "BitFlip-Test-Master-Password!3";
    const envelope = await encryptVaultEnvelope(
      samplePayload,
      masterPassword,
      baseContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );

    const nonceLen = decodeBase64Url(envelope.nonce).byteLength;
    const ctLen = decodeBase64Url(envelope.ciphertext).byteLength;
    const tagLen = decodeBase64Url(envelope.tag).byteLength;

    // 1-bit flip across multiple offsets and every bit position (0..7) in nonce, ciphertext, and tag.
    const targetedFlips = [
      { field: "nonce" as const, offsets: [0, Math.floor(nonceLen / 2), nonceLen - 1] },
      { field: "ciphertext" as const, offsets: [0, Math.floor(ctLen / 2), ctLen - 1] },
      { field: "tag" as const, offsets: [0, Math.floor(tagLen / 2), tagLen - 1] },
    ];

    for (const { field, offsets } of targetedFlips) {
      for (const byteOffset of offsets) {
        for (let bit = 0; bit < 8; bit += 1) {
          const mutated = {
            ...envelope,
            [field]: flipSingleBit(envelope[field], byteOffset, bit),
          };
          let caught: unknown;
          try {
            await decryptVaultEnvelope(mutated, masterPassword, baseContext);
          } catch (error) {
            caught = error;
          }
          expect(caught).toBeInstanceOf(CryptoAuthenticationError);
          assertNoSecretLeak(caught);
        }
      }
    }

    // Truncation attacks across nonce, ciphertext, tag, and salt.
    const truncatedPayloads = [
      { ...envelope, nonce: truncateEncoded(envelope.nonce, 11) },
      { ...envelope, nonce: "" },
      { ...envelope, ciphertext: truncateEncoded(envelope.ciphertext, ctLen - 1) },
      { ...envelope, ciphertext: "" },
      { ...envelope, tag: truncateEncoded(envelope.tag, 15) },
      { ...envelope, tag: truncateEncoded(envelope.tag, 8) },
      { ...envelope, tag: "" },
      { ...envelope, salt: truncateEncoded(envelope.salt, 31) },
      { ...envelope, salt: truncateEncoded(envelope.salt, 15) },
    ];

    for (const tampered of truncatedPayloads) {
      let caught: unknown;
      try {
        await decryptVaultEnvelope(tampered, masterPassword, baseContext);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeDefined();
      assertNoSecretLeak(caught);
      expect(
        caught instanceof CryptoAuthenticationError ||
          caught instanceof CryptoValidationError,
      ).toBe(true);
    }
  });
});
