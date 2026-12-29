import { argon2id, argon2idAsync } from "@noble/hashes/argon2.js";
import { expand as hkdfExpand, extract as hkdfExtract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ARGON2ID_DEFAULTS,
  ARGON2ID_LIMITS,
  CRYPTO_BYTE_LENGTHS,
  HKDF_INFO_LABELS,
  argon2idParamsSchema,
  type Argon2idParams,
} from "@vaultzero/shared";
import { normalizePasswordToUtf8, utf8Encode } from "./encoding.js";
import { CryptoValidationError } from "./errors.js";
import { zeroize, zeroizeAll } from "./memory.js";
import type { DerivedVaultKeys } from "./types.js";

const ARGON2_VERSION_13 = 0x13;
const ARGON2_MAXMEM_BYTES = ARGON2ID_LIMITS.maxMemoryKiB * 1024;
const ZERO_HKDF_SALT_32 = new Uint8Array(32);

const VEK_INFO = utf8Encode(HKDF_INFO_LABELS.vaultEncryptionKey);
const AUTH_KEY_INFO = utf8Encode(HKDF_INFO_LABELS.authKey);
const BACKUP_KEY_INFO = utf8Encode(HKDF_INFO_LABELS.backupEncryptionKey);

/**
 * Production Argon2id defaults matching docs/crypto-spec.md Section 3.
 */
export const ARGON2ID_PRODUCTION_PROFILE: Argon2idParams = {
  ...ARGON2ID_DEFAULTS,
};

/**
 * Fast Argon2id profile for automated tests.
 * Intentionally stays at or above the strict OWASP schema floor so it can be
 * used across full envelope/backup schema validation without bypassing checks.
 */
export const ARGON2ID_FAST_TEST_PROFILE: Argon2idParams = {
  memoryKiB: ARGON2ID_LIMITS.minMemoryKiB,
  iterations: ARGON2ID_LIMITS.minIterations,
  parallelism: ARGON2ID_LIMITS.minParallelism,
};

export function validateArgon2idParams(
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Argon2idParams {
  const parsed = argon2idParamsSchema.safeParse(params);
  if (!parsed.success) {
    throw new CryptoValidationError(
      `Invalid Argon2id parameters: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  return parsed.data;
}

function assertSaltLength(salt: Uint8Array): void {
  if (salt.byteLength !== CRYPTO_BYTE_LENGTHS.salt) {
    throw new CryptoValidationError(
      `Salt must be exactly ${CRYPTO_BYTE_LENGTHS.salt} bytes (received ${salt.byteLength}).`,
    );
  }
}

function assertMasterKeyLength(masterKey: Uint8Array): void {
  if (masterKey.byteLength !== CRYPTO_BYTE_LENGTHS.masterKey) {
    throw new CryptoValidationError(
      `Master key must be exactly ${CRYPTO_BYTE_LENGTHS.masterKey} bytes (received ${masterKey.byteLength}).`,
    );
  }
}

/**
 * Synchronous Argon2id Master Key derivation (RFC 9106 v1.3).
 * Prefer deriveMasterKeyAsync in interactive UI threads.
 */
export function deriveMasterKey(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Uint8Array<ArrayBuffer> {
  const validated = validateArgon2idParams(params);
  assertSaltLength(salt);
  const passwordBytes = normalizePasswordToUtf8(password);

  try {
    return argon2id(passwordBytes, salt, {
      t: validated.iterations,
      m: validated.memoryKiB,
      p: validated.parallelism,
      version: ARGON2_VERSION_13,
      dkLen: CRYPTO_BYTE_LENGTHS.masterKey,
      maxmem: ARGON2_MAXMEM_BYTES,
    });
  } finally {
    zeroize(passwordBytes);
  }
}

/**
 * Asynchronous Argon2id Master Key derivation (RFC 9106 v1.3).
 * Yields periodically so browser/renderer event loops remain responsive.
 */
export async function deriveMasterKeyAsync(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Promise<Uint8Array<ArrayBuffer>> {
  const validated = validateArgon2idParams(params);
  assertSaltLength(salt);
  const passwordBytes = normalizePasswordToUtf8(password);

  try {
    return await argon2idAsync(passwordBytes, salt, {
      t: validated.iterations,
      m: validated.memoryKiB,
      p: validated.parallelism,
      version: ARGON2_VERSION_13,
      dkLen: CRYPTO_BYTE_LENGTHS.masterKey,
      maxmem: ARGON2_MAXMEM_BYTES,
    });
  } finally {
    zeroize(passwordBytes);
  }
}

/**
 * HKDF-SHA-256 key separation from Master Key into independent 32-byte subkeys:
 * - vaultEncryptionKey (client-only)
 * - authKey (sent over TLS for authentication only)
 */
export function deriveSubkeysFromMasterKey(
  masterKey: Uint8Array,
): DerivedVaultKeys {
  assertMasterKeyLength(masterKey);
  const prk = hkdfExtract(sha256, masterKey, ZERO_HKDF_SALT_32);

  try {
    const vaultEncryptionKey = hkdfExpand(
      sha256,
      prk,
      VEK_INFO,
      CRYPTO_BYTE_LENGTHS.subkey,
    );
    const authKey = hkdfExpand(
      sha256,
      prk,
      AUTH_KEY_INFO,
      CRYPTO_BYTE_LENGTHS.subkey,
    );
    return { vaultEncryptionKey, authKey };
  } finally {
    zeroize(prk);
  }
}

/**
 * HKDF-SHA-256 backup key derivation under an independent domain-separation label.
 */
export function deriveBackupKeyFromMasterKey(
  backupMasterKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  assertMasterKeyLength(backupMasterKey);
  const prk = hkdfExtract(sha256, backupMasterKey, ZERO_HKDF_SALT_32);

  try {
    return hkdfExpand(sha256, prk, BACKUP_KEY_INFO, CRYPTO_BYTE_LENGTHS.subkey);
  } finally {
    zeroize(prk);
  }
}

export function deriveVaultKeys(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): DerivedVaultKeys {
  const masterKey = deriveMasterKey(password, salt, params);
  try {
    return deriveSubkeysFromMasterKey(masterKey);
  } finally {
    zeroize(masterKey);
  }
}

export async function deriveVaultKeysAsync(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Promise<DerivedVaultKeys> {
  const masterKey = await deriveMasterKeyAsync(password, salt, params);
  try {
    return deriveSubkeysFromMasterKey(masterKey);
  } finally {
    zeroizeAll(masterKey);
  }
}

export function deriveBackupKey(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Uint8Array<ArrayBuffer> {
  const backupMasterKey = deriveMasterKey(passphrase, salt, params);
  try {
    return deriveBackupKeyFromMasterKey(backupMasterKey);
  } finally {
    zeroize(backupMasterKey);
  }
}

export async function deriveBackupKeyAsync(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
): Promise<Uint8Array<ArrayBuffer>> {
  const backupMasterKey = await deriveMasterKeyAsync(passphrase, salt, params);
  try {
    return deriveBackupKeyFromMasterKey(backupMasterKey);
  } finally {
    zeroize(backupMasterKey);
  }
}
