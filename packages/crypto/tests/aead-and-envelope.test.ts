import { describe, expect, it } from "vitest";
import type { VaultPayload } from "@vaultzero/shared";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  CryptoAuthenticationError,
  CryptoUnsupportedVersionError,
  CryptoValidationError,
  buildVaultAad,
  createVaultEnvelope,
  decodeBase64Url,
  decryptAes256Gcm,
  decryptBackup,
  decryptVaultEnvelope,
  encodeBase64Url,
  encryptAes256Gcm,
  encryptBackup,
  encryptVaultEnvelope,
  openVaultEnvelope,
  randomBytes,
  sealVaultEnvelopeWithKey,
  utf8Encode,
  verifyVaultMasterPassword,
  zeroize,
  type VaultAadContext,
} from "../src/index.js";
import { bytesToHex, hexToBytes } from "./helpers.js";

function flipByte(encodedBase64Url: string, byteIndex: number): string {
  const bytes = decodeBase64Url(encodedBase64Url);
  bytes[byteIndex] = (bytes[byteIndex] ?? 0) ^ 0x01;
  return encodeBase64Url(bytes);
}

const sampleContext: VaultAadContext = {
  accountId: "acct_01JXYZABCDEF",
  vaultId: "vault_01JXYZ123456",
  revision: 7,
};

const samplePayload: VaultPayload = {
  schemaVersion: 1,
  exportedAt: "2026-12-29T16:30:00.000Z",
  entries: [
    {
      id: "550e8400-e29b-41d4-a716-446655440000",
      kind: "login",
      title: "Example Service",
      favorite: true,
      tags: ["work", "primary"],
      username: "alice@example.com",
      password: "S3cure-Example-Password!",
      uris: ["https://example.com/login"],
      createdAt: "2026-12-29T16:30:00.000Z",
      updatedAt: "2026-12-29T16:30:00.000Z",
    },
    {
      id: "660e8400-e29b-41d4-a716-446655440001",
      kind: "secure_note",
      title: "Recovery Checklist",
      favorite: false,
      tags: [],
      body: "Keep offline encrypted backup in a physical safe.",
      createdAt: "2026-12-29T16:30:00.000Z",
      updatedAt: "2026-12-29T16:30:00.000Z",
    },
  ],
};

describe("AES-256-GCM test vectors, roundtrips, tampering, and nonce uniqueness", () => {
  it("matches NIST SP 800-38D Test Case 15 (AES-256-GCM, empty AAD)", async () => {
    const key = hexToBytes(
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    );
    const iv = hexToBytes("cafebabefacedbaddecaf888");
    const expectedPt = hexToBytes(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    );
    const expectedCt = hexToBytes(
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
    );
    const expectedTag = hexToBytes("b094dac5d93471bdec1a502270e3cc6c");
    const aad = new Uint8Array(0);

    const decrypted = await decryptAes256Gcm(key, expectedCt, expectedTag, iv, aad);
    expect(bytesToHex(decrypted)).toBe(bytesToHex(expectedPt));

    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      key,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    const encrypted = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        cryptoKey,
        expectedPt,
      ),
    );
    expect(bytesToHex(encrypted.subarray(0, expectedCt.byteLength))).toBe(
      bytesToHex(expectedCt),
    );
    expect(bytesToHex(encrypted.subarray(expectedCt.byteLength))).toBe(
      bytesToHex(expectedTag),
    );
  });

  it("matches NIST SP 800-38D Test Case 16 (AES-256-GCM, non-empty AAD)", async () => {
    const key = hexToBytes(
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    );
    const iv = hexToBytes("cafebabefacedbaddecaf888");
    const aad = hexToBytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    const expectedPt = hexToBytes(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    const expectedCt = hexToBytes(
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );
    const expectedTag = hexToBytes("76fc6ece0f4e1768cddf8853bb2d551b");

    const decrypted = await decryptAes256Gcm(key, expectedCt, expectedTag, iv, aad);
    expect(bytesToHex(decrypted)).toBe(bytesToHex(expectedPt));

    const wrongAad = new Uint8Array(aad);
    wrongAad[0] = (wrongAad[0] ?? 0) ^ 0x01;
    await expect(
      decryptAes256Gcm(key, expectedCt, expectedTag, iv, wrongAad),
    ).rejects.toThrow(CryptoAuthenticationError);
  });

  it("encrypts and decrypts vault envelopes and rejects wrong password or tampering", async () => {
    const masterPassword = "correct horse battery staple";
    const envelope = await encryptVaultEnvelope(
      samplePayload,
      masterPassword,
      sampleContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );

    const decrypted = await decryptVaultEnvelope(envelope, masterPassword, sampleContext);
    expect(decrypted).toEqual(samplePayload);

    // Wrong master password fails closed with generic auth error.
    await expect(
      decryptVaultEnvelope(envelope, "wrong master password", sampleContext),
    ).rejects.toThrow(CryptoAuthenticationError);

    // Tampered ciphertext.
    await expect(
      decryptVaultEnvelope(
        { ...envelope, ciphertext: flipByte(envelope.ciphertext, 0) },
        masterPassword,
        sampleContext,
      ),
    ).rejects.toThrow(CryptoAuthenticationError);

    // Tampered authentication tag.
    await expect(
      decryptVaultEnvelope(
        { ...envelope, tag: flipByte(envelope.tag, 0) },
        masterPassword,
        sampleContext,
      ),
    ).rejects.toThrow(CryptoAuthenticationError);

    // Tampered nonce.
    await expect(
      decryptVaultEnvelope(
        { ...envelope, nonce: flipByte(envelope.nonce, 0) },
        masterPassword,
        sampleContext,
      ),
    ).rejects.toThrow(CryptoAuthenticationError);

    // Tampered AAD context (cross-account swap, vaultId swap, revision rollback).
    await expect(
      decryptVaultEnvelope(envelope, masterPassword, {
        ...sampleContext,
        accountId: "acct_ATTACKER",
      }),
    ).rejects.toThrow(CryptoAuthenticationError);
    await expect(
      decryptVaultEnvelope(envelope, masterPassword, {
        ...sampleContext,
        vaultId: "vault_OTHER",
      }),
    ).rejects.toThrow(CryptoAuthenticationError);
    await expect(
      decryptVaultEnvelope(envelope, masterPassword, {
        ...sampleContext,
        revision: 6,
      }),
    ).rejects.toThrow(CryptoAuthenticationError);

    // Unsupported version fails closed before KDF.
    await expect(
      decryptVaultEnvelope({ ...envelope, version: 2 }, masterPassword, sampleContext),
    ).rejects.toThrow(CryptoUnsupportedVersionError);

    // Extra field fails strict schema check.
    await expect(
      decryptVaultEnvelope({ ...envelope, injected: true }, masterPassword, sampleContext),
    ).rejects.toThrow(CryptoValidationError);
  });

  it("encrypts and decrypts backups independently and rejects tampered backup headers", async () => {
    const backupPassphrase = "paper-safe-recovery-passphrase";
    const createdAt = "2026-12-29T16:30:00.000Z";
    const backup = await encryptBackup(samplePayload, backupPassphrase, {
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      createdAt,
    });

    expect(backup.format).toBe("vaultzero-backup");
    expect(backup.entryCount).toBe(samplePayload.entries.length);
    expect(backup.envelopeSha256).toMatch(/^[0-9a-f]{64}$/);

    const restored = await decryptBackup(backup, backupPassphrase);
    expect(restored).toEqual(samplePayload);

    // Wrong passphrase fails closed.
    await expect(decryptBackup(backup, "wrong-backup-passphrase")).rejects.toThrow(
      CryptoAuthenticationError,
    );

    // Tampered checksum or envelope fails closed before KDF.
    await expect(
      decryptBackup(
        {
          ...backup,
          envelopeSha256:
            backup.envelopeSha256[0] === "0"
              ? `1${backup.envelopeSha256.slice(1)}`
              : `0${backup.envelopeSha256.slice(1)}`,
        },
        backupPassphrase,
      ),
    ).rejects.toThrow(CryptoValidationError);

    await expect(
      decryptBackup(
        {
          ...backup,
          envelope: {
            ...backup.envelope,
            ciphertext: flipByte(backup.envelope.ciphertext, 0),
          },
        },
        backupPassphrase,
      ),
    ).rejects.toThrow(CryptoValidationError);

    // Tampered header metadata invalidates backup AAD.
    await expect(
      decryptBackup({ ...backup, entryCount: backup.entryCount + 1 }, backupPassphrase),
    ).rejects.toThrow(CryptoAuthenticationError);

    await expect(
      decryptBackup(
        { ...backup, createdAt: "2026-12-29T16:30:01.000Z" },
        backupPassphrase,
      ),
    ).rejects.toThrow(CryptoAuthenticationError);
  });

  it("prevents delimiter-injection collisions in canonical length-prefixed AAD", () => {
    const salt = randomBytes(32);
    const header = {
      version: 1 as const,
      kdf: "argon2id" as const,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      salt,
      cipher: "aes-256-gcm" as const,
    };

    const aadA = buildVaultAad(header, { accountId: "ab", vaultId: "c", revision: 1 });
    const aadB = buildVaultAad(header, { accountId: "a", vaultId: "bc", revision: 1 });
    expect(bytesToHex(aadA)).not.toBe(bytesToHex(aadB));

    // Prevent silent uint32 wraparound of revision (which would enable replay).
    expect(() =>
      buildVaultAad(header, { accountId: "ab", vaultId: "c", revision: 0x1_0000_0001 }),
    ).toThrow(CryptoValidationError);
  });

  it("generates unique 96-bit nonces across repeated encryptions", async () => {
    const key = randomBytes(32);
    const aad = utf8Encode("nonce-uniqueness-check");
    const plaintext = utf8Encode('{"secret":"value"}');
    const seen = new Set<string>();
    const iterations = 250;

    try {
      for (let i = 0; i < iterations; i += 1) {
        const result = await encryptAes256Gcm(key, plaintext, aad);
        expect(result.nonce.byteLength).toBe(12);
        expect(result.tag.byteLength).toBe(16);
        const nonceHex = bytesToHex(result.nonce);
        expect(seen.has(nonceHex)).toBe(false);
        seen.add(nonceHex);
      }
      expect(seen.size).toBe(iterations);
    } finally {
      zeroize(key);
    }
  });

  it("supports create/open/re-seal session helpers without retaining master password", async () => {
    const masterPassword = "session-helper-master-password";
    const created = await createVaultEnvelope(
      samplePayload,
      masterPassword,
      sampleContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );

    try {
      expect(created.vaultEncryptionKey.byteLength).toBe(32);

      const opened = await openVaultEnvelope(
        created.envelope,
        masterPassword,
        sampleContext,
      );
      try {
        expect(opened.payload).toEqual(samplePayload);
        expect(opened.vaultEncryptionKey).toEqual(created.vaultEncryptionKey);

        const nextContext: VaultAadContext = {
          ...sampleContext,
          revision: sampleContext.revision + 1,
        };
        const resealed = await sealVaultEnvelopeWithKey(
          { schemaVersion: 1, entries: [] },
          opened.vaultEncryptionKey,
          opened.salt,
          opened.kdfParams,
          nextContext,
        );
        expect(resealed.nonce).not.toBe(created.envelope.nonce);

        const reopened = await decryptVaultEnvelope(
          resealed,
          masterPassword,
          nextContext,
        );
        expect(reopened.entries).toEqual([]);
      } finally {
        zeroize(opened.vaultEncryptionKey);
      }

      // Wrong password must fail closed.
      await expect(
        openVaultEnvelope(created.envelope, "wrong-password", sampleContext),
      ).rejects.toThrow(CryptoAuthenticationError);
    } finally {
      zeroize(created.vaultEncryptionKey);
    }
  });

  it("verifies master password locally against active envelope and fails closed on mismatch or tampering", async () => {
    const masterPassword = "reprompt-verify-master-password";
    const created = await createVaultEnvelope(
      samplePayload,
      masterPassword,
      sampleContext,
      { kdfParams: ARGON2ID_FAST_TEST_PROFILE },
    );
    zeroize(created.vaultEncryptionKey);

    expect(
      await verifyVaultMasterPassword(created.envelope, masterPassword, sampleContext),
    ).toBe(true);
    expect(
      await verifyVaultMasterPassword(created.envelope, "wrong-password", sampleContext),
    ).toBe(false);
    expect(
      await verifyVaultMasterPassword(created.envelope, "", sampleContext),
    ).toBe(false);
    expect(
      await verifyVaultMasterPassword(created.envelope, masterPassword, {
        ...sampleContext,
        revision: sampleContext.revision + 1,
      }),
    ).toBe(false);
    expect(
      await verifyVaultMasterPassword(
        { ...created.envelope, tag: flipByte(created.envelope.tag, 0) },
        masterPassword,
        sampleContext,
      ),
    ).toBe(false);
    expect(
      await verifyVaultMasterPassword({ invalid: true }, masterPassword, sampleContext),
    ).toBe(false);
  });
});
