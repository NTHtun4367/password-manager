import { argon2id } from "@noble/hashes/argon2.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  ARGON2ID_PRODUCTION_PROFILE,
  CryptoValidationError,
  KdfDowngradeError,
  constantTimeEqual,
  decryptBackup,
  decryptVaultEnvelope,
  deriveBackupKey,
  deriveBackupKeyFromMasterKey,
  deriveMasterKey,
  deriveMasterKeyAsync,
  deriveSubkeysFromMasterKey,
  deriveVaultKeys,
  deriveVaultKeysAsync,
  encodeBase64Url,
  encryptBackup,
  encryptVaultEnvelope,
  openVaultEnvelope,
  randomBytes,
  zeroizeAll,
} from "../src/index.js";
import { bytesToHex, hexToBytes } from "./helpers.js";

describe("Argon2id & HKDF cryptographic test vectors and key separation", () => {
  it("matches official RFC 9106 Section 5.3 Argon2id v1.3 test vector", () => {
    const password = new Uint8Array(32).fill(0x01);
    const salt = new Uint8Array(16).fill(0x02);
    const secret = new Uint8Array(8).fill(0x03);
    const associatedData = new Uint8Array(12).fill(0x04);

    const tag = argon2id(password, salt, {
      t: 3,
      m: 32,
      p: 4,
      version: 0x13,
      key: secret,
      personalization: associatedData,
      dkLen: 32,
    });

    expect(bytesToHex(tag)).toBe(
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    );
  });

  it("matches official RFC 5869 Appendix A.1 HKDF-SHA-256 Test Case 1", () => {
    const ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");

    const prk = extract(sha256, ikm, salt);
    expect(bytesToHex(prk)).toBe(
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    );

    const okm = expand(sha256, prk, info, 42);
    expect(bytesToHex(okm)).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });

  it("separates VEK, Auth Key, and Backup Key deterministically via HKDF", () => {
    const masterKey = randomBytes(32);
    const { vaultEncryptionKey, authKey } = deriveSubkeysFromMasterKey(masterKey);
    const backupKey = deriveBackupKeyFromMasterKey(masterKey);

    try {
      expect(vaultEncryptionKey.byteLength).toBe(32);
      expect(authKey.byteLength).toBe(32);
      expect(backupKey.byteLength).toBe(32);
      expect(constantTimeEqual(vaultEncryptionKey, authKey)).toBe(false);
      expect(constantTimeEqual(vaultEncryptionKey, backupKey)).toBe(false);
      expect(constantTimeEqual(authKey, backupKey)).toBe(false);

      // Re-deriving with identical Master Key produces identical subkeys.
      const again = deriveSubkeysFromMasterKey(masterKey);
      expect(constantTimeEqual(vaultEncryptionKey, again.vaultEncryptionKey)).toBe(true);
      expect(constantTimeEqual(authKey, again.authKey)).toBe(true);
      zeroizeAll(again.vaultEncryptionKey, again.authKey);
    } finally {
      zeroizeAll(masterKey, vaultEncryptionKey, authKey, backupKey);
    }
  });

  it("produces identical keys across sync and async Argon2id derivation", async () => {
    const salt = randomBytes(32);
    const syncMk = deriveMasterKey("correct horse battery staple", salt, ARGON2ID_FAST_TEST_PROFILE);
    const asyncMk = await deriveMasterKeyAsync(
      "correct horse battery staple",
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    expect(constantTimeEqual(syncMk, asyncMk)).toBe(true);

    const syncKeys = deriveVaultKeys("correct horse battery staple", salt, ARGON2ID_FAST_TEST_PROFILE);
    const asyncKeys = await deriveVaultKeysAsync(
      "correct horse battery staple",
      salt,
      ARGON2ID_FAST_TEST_PROFILE,
    );
    expect(constantTimeEqual(syncKeys.vaultEncryptionKey, asyncKeys.vaultEncryptionKey)).toBe(true);
    expect(constantTimeEqual(syncKeys.authKey, asyncKeys.authKey)).toBe(true);

    const backupKey = deriveBackupKey("correct horse battery staple", salt, ARGON2ID_FAST_TEST_PROFILE);
    expect(constantTimeEqual(backupKey, syncKeys.vaultEncryptionKey)).toBe(false);

    zeroizeAll(
      syncMk,
      asyncMk,
      syncKeys.vaultEncryptionKey,
      syncKeys.authKey,
      asyncKeys.vaultEncryptionKey,
      asyncKeys.authKey,
      backupKey,
    );
  });

  it("enforces production defaults, parameter floors, DoS ceilings, and exact salt length", () => {
    expect(ARGON2ID_PRODUCTION_PROFILE).toEqual({
      memoryKiB: 65_536,
      iterations: 3,
      parallelism: 1,
    });

    const validSalt = randomBytes(32);
    expect(() =>
      deriveMasterKey("pw", validSalt, {
        memoryKiB: 4_096,
        iterations: 3,
        parallelism: 1,
      }),
    ).toThrow(KdfDowngradeError);

    expect(() =>
      deriveMasterKey("pw", validSalt, {
        memoryKiB: 65_536,
        iterations: 1,
        parallelism: 1,
      }),
    ).toThrow(KdfDowngradeError);

    expect(() =>
      deriveMasterKey("pw", validSalt, {
        memoryKiB: 65_536,
        iterations: 2,
        parallelism: 0,
      }),
    ).toThrow(KdfDowngradeError);

    expect(() =>
      deriveMasterKey("pw", randomBytes(12), ARGON2ID_FAST_TEST_PROFILE),
    ).toThrow(KdfDowngradeError);

    expect(() =>
      deriveMasterKey("pw", validSalt, {
        memoryKiB: 2_097_152,
        iterations: 3,
        parallelism: 1,
      }),
    ).toThrow(CryptoValidationError);

    expect(() =>
      deriveMasterKey("pw", randomBytes(16), ARGON2ID_FAST_TEST_PROFILE),
    ).toThrow(CryptoValidationError);
  });

  it("rejects downgraded remote envelopes and backups with KdfDowngradeError while isolating test-only override", async () => {
    const validSalt = randomBytes(32);
    // Test-only override works outside production for direct derivation helpers.
    const lowCostKey = deriveMasterKey(
      "pw",
      validSalt,
      { memoryKiB: 32, iterations: 1, parallelism: 1 },
      { allowUnsafeLowCostForTesting: true },
    );
    expect(lowCostKey.byteLength).toBe(32);
    zeroizeAll(lowCostKey);

    // Override is strictly rejected when NODE_ENV === "production".
    const prevEnv = process.env["NODE_ENV"];
    process.env["NODE_ENV"] = "production";
    try {
      expect(() =>
        deriveMasterKey(
          "pw",
          validSalt,
          { memoryKiB: 32, iterations: 1, parallelism: 1 },
          { allowUnsafeLowCostForTesting: true },
        ),
      ).toThrow(KdfDowngradeError);
    } finally {
      if (prevEnv === undefined) delete process.env["NODE_ENV"];
      else process.env["NODE_ENV"] = prevEnv;
    }

    const context = { accountId: "acct-1", vaultId: "vault-1", revision: 1 };
    const envelope = await encryptVaultEnvelope(
      { schemaVersion: 1, entries: [] },
      "strong-master-password",
      context,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );

    await expect(
      decryptVaultEnvelope(
        {
          ...envelope,
          kdfParams: { memoryKiB: 4_096, iterations: 3, parallelism: 1 },
        },
        "strong-master-password",
        context,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    await expect(
      openVaultEnvelope(
        {
          ...envelope,
          kdfParams: { memoryKiB: 65_536, iterations: 1, parallelism: 1 },
        },
        "strong-master-password",
        context,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    await expect(
      decryptVaultEnvelope(
        { ...envelope, kdf: "pbkdf2" },
        "strong-master-password",
        context,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    await expect(
      decryptVaultEnvelope(
        { ...envelope, salt: encodeBase64Url(randomBytes(8)) },
        "strong-master-password",
        context,
      ),
    ).rejects.toThrow(KdfDowngradeError);

    const backup = await encryptBackup(
      { schemaVersion: 1, entries: [] },
      "strong-backup-password",
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    await expect(
      decryptBackup(
        {
          ...backup,
          envelope: {
            ...backup.envelope,
            kdfParams: { memoryKiB: 1_024, iterations: 1, parallelism: 1 },
          },
        },
        "strong-backup-password",
      ),
    ).rejects.toThrow(KdfDowngradeError);
  });
});
