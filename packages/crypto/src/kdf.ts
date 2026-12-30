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
import { CryptoValidationError, KdfDowngradeError } from "./errors.js";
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

export interface KdfValidationOptions {
  /**
   * Explicit unit-test-only override permitting sub-floor Argon2id costs on
   * direct master-key derivation helpers. Rejected at runtime when
   * NODE_ENV === "production", and never accepted by envelope/backup decryption.
   */
  allowUnsafeLowCostForTesting?: boolean;
}

function isProductionRuntime(): boolean {
  if (typeof globalThis === "undefined" || !("process" in globalThis)) {
    return false;
  }
  const proc = (
    globalThis as { process?: { env?: Record<string, string | undefined> } }
  ).process;
  return proc?.env?.["NODE_ENV"] === "production";
}

function assertTestOverrideAllowed(options?: KdfValidationOptions): boolean {
  if (!options?.allowUnsafeLowCostForTesting) {
    return false;
  }
  if (isProductionRuntime()) {
    throw new KdfDowngradeError(
      "Test-only low-cost KDF override is forbidden in production.",
    );
  }
  return true;
}

/**
 * Checks raw KDF parameters against OWASP minimum Argon2id floors before
 * running key derivation or schema parsing, returning a human-readable violation
 * message when downgraded (or null when acceptable).
 */
export function checkArgon2idDowngrade(rawParams: unknown): string | null {
  if (typeof rawParams !== "object" || rawParams === null) {
    return null;
  }
  const candidate = rawParams as Record<string, unknown>;
  const memoryKiB = candidate["memoryKiB"];
  const iterations = candidate["iterations"];
  const parallelism = candidate["parallelism"];

  if (
    typeof memoryKiB === "number" &&
    Number.isFinite(memoryKiB) &&
    memoryKiB < ARGON2ID_LIMITS.minMemoryKiB
  ) {
    return `memoryKiB (${memoryKiB}) is below the minimum floor of ${ARGON2ID_LIMITS.minMemoryKiB} KiB (19 MiB).`;
  }
  if (
    typeof iterations === "number" &&
    Number.isFinite(iterations) &&
    iterations < ARGON2ID_LIMITS.minIterations
  ) {
    return `iterations (${iterations}) is below the minimum floor of ${ARGON2ID_LIMITS.minIterations}.`;
  }
  if (
    typeof parallelism === "number" &&
    Number.isFinite(parallelism) &&
    parallelism < ARGON2ID_LIMITS.minParallelism
  ) {
    return `parallelism (${parallelism}) is below the minimum floor of ${ARGON2ID_LIMITS.minParallelism}.`;
  }
  return null;
}

/**
 * Throws KdfDowngradeError if the provided Argon2id parameters fall below the
 * OWASP minimum floor (memory >= 19 MiB, iterations >= 2, parallelism >= 1).
 */
export function assertArgon2idMinimumFloor(rawParams: unknown): void {
  const violation = checkArgon2idDowngrade(rawParams);
  if (violation !== null) {
    throw new KdfDowngradeError(violation);
  }
}

export function validateArgon2idParams(
  params: Argon2idParams = ARGON2ID_PRODUCTION_PROFILE,
  options?: KdfValidationOptions,
): Argon2idParams {
  const allowLowCost = assertTestOverrideAllowed(options);

  if (!allowLowCost) {
    assertArgon2idMinimumFloor(params);
    const parsed = argon2idParamsSchema.safeParse(params);
    if (!parsed.success) {
      throw new CryptoValidationError(
        `Invalid Argon2id parameters: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
      );
    }
    return parsed.data;
  }

  // Test-only override still enforces integer bounds, DoS ceilings, and RFC 9106 m >= 8*p.
  if (
    typeof params !== "object" ||
    params === null ||
    !Number.isInteger(params.memoryKiB) ||
    !Number.isInteger(params.iterations) ||
    !Number.isInteger(params.parallelism)
  ) {
    throw new CryptoValidationError("Argon2id parameters must be integers.");
  }
  if (
    params.memoryKiB < 8 ||
    params.memoryKiB > ARGON2ID_LIMITS.maxMemoryKiB ||
    params.iterations < 1 ||
    params.iterations > ARGON2ID_LIMITS.maxIterations ||
    params.parallelism < 1 ||
    params.parallelism > ARGON2ID_LIMITS.maxParallelism ||
    params.memoryKiB < 8 * params.parallelism
  ) {
    throw new CryptoValidationError(
      "Test Argon2id parameters violate RFC 9106 or safety bounds.",
    );
  }
  return {
    memoryKiB: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
  };
}

function assertSaltLength(
  salt: Uint8Array,
  options?: KdfValidationOptions,
): void {
  const allowLowCost = assertTestOverrideAllowed(options);
  if (!allowLowCost && salt.byteLength < ARGON2ID_LIMITS.minSaltBytes) {
    throw new KdfDowngradeError(
      `salt length (${salt.byteLength} bytes) is below the minimum floor of ${ARGON2ID_LIMITS.minSaltBytes} bytes.`,
    );
  }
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
  options?: KdfValidationOptions,
): Uint8Array<ArrayBuffer> {
  const validated = validateArgon2idParams(params, options);
  assertSaltLength(salt, options);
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
  options?: KdfValidationOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  const validated = validateArgon2idParams(params, options);
  assertSaltLength(salt, options);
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
