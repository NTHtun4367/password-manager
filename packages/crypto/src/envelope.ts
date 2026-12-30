import { sha256 } from "@noble/hashes/sha2.js";
import {
  ARGON2ID_LIMITS,
  BACKUP_FORMAT,
  CRYPTO_BYTE_LENGTHS,
  CRYPTO_VERSION,
  encryptedBackupSchema,
  encryptedVaultEnvelopeSchema,
  vaultPayloadSchema,
  type Argon2idParams,
  type EncryptedBackup,
  type EncryptedVaultEnvelope,
  type VaultPayload,
} from "@vaultzero/shared";
import { buildBackupAad, buildVaultAad } from "./aad.js";
import { decryptAes256Gcm, encryptAes256Gcm } from "./aead.js";
import {
  decodeBase64Url,
  encodeBase64Url,
  randomBytes,
  utf8Decode,
  utf8Encode,
} from "./encoding.js";
import {
  CryptoAuthenticationError,
  CryptoUnsupportedVersionError,
  CryptoValidationError,
  KdfDowngradeError,
} from "./errors.js";
import {
  ARGON2ID_PRODUCTION_PROFILE,
  assertArgon2idMinimumFloor,
  deriveBackupKeyAsync,
  deriveVaultKeysAsync,
  validateArgon2idParams,
} from "./kdf.js";
import { constantTimeEqual, zeroizeAll } from "./memory.js";
import type { VaultAadContext } from "./types.js";

export interface EncryptEnvelopeOptions {
  kdfParams?: Argon2idParams;
}

export interface EncryptBackupOptions {
  kdfParams?: Argon2idParams;
  createdAt?: string;
}

export interface VaultSessionMaterial {
  payload: VaultPayload;
  /** Client-only 256-bit key held strictly in memory; caller MUST zeroize on lock. */
  vaultEncryptionKey: Uint8Array<ArrayBuffer>;
  salt: Uint8Array<ArrayBuffer>;
  kdfParams: Argon2idParams;
}

export interface CreatedVaultResult extends VaultSessionMaterial {
  envelope: EncryptedVaultEnvelope;
}

function validateVaultPayloadInput(payload: VaultPayload): VaultPayload {
  const parsed = vaultPayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new CryptoValidationError(
      `Invalid vault payload: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  return parsed.data;
}

/**
 * Inspects an untrusted envelope or prelogin KDF header and throws
 * KdfDowngradeError if the KDF algorithm, Argon2id parameters, or salt length
 * fall below the OWASP minimum floor before any key derivation executes.
 */
export function assertEnvelopeMeetsKdfFloor(rawEnvelope: unknown): void {
  if (typeof rawEnvelope !== "object" || rawEnvelope === null) {
    return;
  }
  const candidate = rawEnvelope as Record<string, unknown>;
  if ("kdf" in candidate && candidate["kdf"] !== "argon2id") {
    throw new KdfDowngradeError(
      `unsupported KDF algorithm "${String(candidate["kdf"])}" (expected "argon2id").`,
    );
  }
  if ("kdfParams" in candidate) {
    assertArgon2idMinimumFloor(candidate["kdfParams"]);
  }
  if (typeof candidate["salt"] === "string") {
    let decodedLength: number;
    try {
      decodedLength = decodeBase64Url(candidate["salt"]).byteLength;
    } catch {
      return;
    }
    if (decodedLength < ARGON2ID_LIMITS.minSaltBytes) {
      throw new KdfDowngradeError(
        `salt length (${decodedLength} bytes) is below the minimum floor of ${ARGON2ID_LIMITS.minSaltBytes} bytes.`,
      );
    }
  }
}

function parseEnvelopeStrict(raw: unknown): EncryptedVaultEnvelope {
  if (
    typeof raw === "object" &&
    raw !== null &&
    "version" in raw &&
    raw.version !== CRYPTO_VERSION
  ) {
    throw new CryptoUnsupportedVersionError(raw.version);
  }

  assertEnvelopeMeetsKdfFloor(raw);

  const parsed = encryptedVaultEnvelopeSchema.safeParse(raw);
  if (!parsed.success) {
    throw new CryptoValidationError(
      `Invalid encrypted vault envelope: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  return parsed.data;
}

function parseBackupStrict(raw: unknown): EncryptedBackup {
  if (
    typeof raw === "object" &&
    raw !== null &&
    "version" in raw &&
    raw.version !== CRYPTO_VERSION
  ) {
    throw new CryptoUnsupportedVersionError(raw.version);
  }

  if (typeof raw === "object" && raw !== null && "envelope" in raw) {
    assertEnvelopeMeetsKdfFloor((raw as { envelope: unknown }).envelope);
  }

  const parsed = encryptedBackupSchema.safeParse(raw);
  if (!parsed.success) {
    throw new CryptoValidationError(
      `Invalid encrypted backup format: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  return parsed.data;
}

/**
 * Encrypts a validated VaultPayload into a versioned EncryptedVaultEnvelope.
 * Uses Argon2id -> HKDF-SHA-256 (VEK) -> AES-256-GCM with fresh salt, nonce, and canonical AAD.
 */
export async function encryptVaultEnvelope(
  payload: VaultPayload,
  masterPassword: string,
  context: VaultAadContext,
  options: EncryptEnvelopeOptions = {},
): Promise<EncryptedVaultEnvelope> {
  const validPayload = validateVaultPayloadInput(payload);
  const kdfParams = validateArgon2idParams(
    options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE,
  );
  const salt = randomBytes(CRYPTO_BYTE_LENGTHS.salt);
  const header = {
    version: CRYPTO_VERSION,
    kdf: "argon2id" as const,
    kdfParams,
    salt,
    cipher: "aes-256-gcm" as const,
  };
  const aad = buildVaultAad(header, context);
  const plaintextBytes = utf8Encode(JSON.stringify(validPayload));

  let vaultEncryptionKey: Uint8Array | undefined;
  let authKey: Uint8Array | undefined;
  try {
    const derived = await deriveVaultKeysAsync(masterPassword, salt, kdfParams);
    vaultEncryptionKey = derived.vaultEncryptionKey;
    authKey = derived.authKey;
    // Auth key is not needed during encryption; zeroize immediately.
    zeroizeAll(authKey);
    authKey = undefined;

    const { nonce, ciphertext, tag } = await encryptAes256Gcm(
      vaultEncryptionKey,
      plaintextBytes,
      aad,
    );

    const envelope: EncryptedVaultEnvelope = {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams,
      salt: encodeBase64Url(salt),
      cipher: "aes-256-gcm",
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(ciphertext),
      tag: encodeBase64Url(tag),
    };

    return parseEnvelopeStrict(envelope);
  } finally {
    zeroizeAll(plaintextBytes, vaultEncryptionKey, authKey);
  }
}

/**
 * Fail-closed decryption procedure following docs/crypto-spec.md Section 7.
 */
export async function decryptVaultEnvelope(
  rawEnvelope: unknown,
  masterPassword: string,
  context: VaultAadContext,
): Promise<VaultPayload> {
  // Step 1: Strictly validate schema and parameters before invoking Argon2id.
  const envelope = parseEnvelopeStrict(rawEnvelope);

  // Step 2: Strictly decode canonical unpadded base64url fields.
  const salt = decodeBase64Url(envelope.salt);
  const nonce = decodeBase64Url(envelope.nonce);
  const ciphertext = decodeBase64Url(envelope.ciphertext);
  const tag = decodeBase64Url(envelope.tag);

  // Step 3: Reconstruct canonical length-prefixed AAD.
  const aad = buildVaultAad(
    {
      version: envelope.version,
      kdf: envelope.kdf,
      kdfParams: envelope.kdfParams,
      salt,
      cipher: envelope.cipher,
    },
    context,
  );

  // Step 4-5: Derive VEK, discard AK immediately, authenticate & decrypt.
  let vaultEncryptionKey: Uint8Array | undefined;
  let authKey: Uint8Array | undefined;
  let plaintextBytes: Uint8Array | undefined;
  try {
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      envelope.kdfParams,
    );
    vaultEncryptionKey = derived.vaultEncryptionKey;
    authKey = derived.authKey;
    zeroizeAll(authKey);
    authKey = undefined;

    plaintextBytes = await decryptAes256Gcm(
      vaultEncryptionKey,
      ciphertext,
      tag,
      nonce,
      aad,
    );

    // Step 6: Parse JSON and strictly validate payload schema before returning.
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(utf8Decode(plaintextBytes));
    } catch {
      throw new CryptoAuthenticationError();
    }

    const validated = vaultPayloadSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new CryptoValidationError(
        `Decrypted vault payload failed validation: ${validated.error.issues.map((i) => i.message).join("; ")}`,
      );
    }

    return validated.data;
  } finally {
    zeroizeAll(vaultEncryptionKey, authKey, plaintextBytes);
  }
}

/**
 * Creates a new encrypted vault envelope and returns the derived Vault Encryption Key
 * for an in-memory session (zeroizing the Auth Key immediately and never retaining
 * the master password). Caller MUST zeroize vaultEncryptionKey on lock.
 */
export async function createVaultEnvelope(
  payload: VaultPayload,
  masterPassword: string,
  context: VaultAadContext,
  options: EncryptEnvelopeOptions = {},
): Promise<CreatedVaultResult> {
  const validPayload = validateVaultPayloadInput(payload);
  const kdfParams = validateArgon2idParams(
    options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE,
  );
  const salt = randomBytes(CRYPTO_BYTE_LENGTHS.salt);
  const aad = buildVaultAad(
    {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams,
      salt,
      cipher: "aes-256-gcm",
    },
    context,
  );
  const plaintextBytes = utf8Encode(JSON.stringify(validPayload));

  let vaultEncryptionKey: Uint8Array<ArrayBuffer> | undefined;
  let authKey: Uint8Array | undefined;
  try {
    const derived = await deriveVaultKeysAsync(masterPassword, salt, kdfParams);
    vaultEncryptionKey = derived.vaultEncryptionKey;
    authKey = derived.authKey;
    zeroizeAll(authKey);
    authKey = undefined;

    const { nonce, ciphertext, tag } = await encryptAes256Gcm(
      vaultEncryptionKey,
      plaintextBytes,
      aad,
    );

    const envelope = parseEnvelopeStrict({
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams,
      salt: encodeBase64Url(salt),
      cipher: "aes-256-gcm",
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(ciphertext),
      tag: encodeBase64Url(tag),
    });

    return {
      envelope,
      payload: validPayload,
      vaultEncryptionKey,
      salt,
      kdfParams,
    };
  } catch (error) {
    zeroizeAll(vaultEncryptionKey);
    throw error;
  } finally {
    zeroizeAll(plaintextBytes, authKey);
  }
}

/**
 * Opens an encrypted vault envelope and returns both the validated payload and
 * the derived Vault Encryption Key for in-memory session use.
 * Zeroizes the Auth Key immediately and wipes vaultEncryptionKey on any failure.
 * Caller MUST zeroize vaultEncryptionKey on lock.
 */
export async function openVaultEnvelope(
  rawEnvelope: unknown,
  masterPassword: string,
  context: VaultAadContext,
): Promise<VaultSessionMaterial> {
  const envelope = parseEnvelopeStrict(rawEnvelope);
  const salt = decodeBase64Url(envelope.salt);
  const nonce = decodeBase64Url(envelope.nonce);
  const ciphertext = decodeBase64Url(envelope.ciphertext);
  const tag = decodeBase64Url(envelope.tag);

  const aad = buildVaultAad(
    {
      version: envelope.version,
      kdf: envelope.kdf,
      kdfParams: envelope.kdfParams,
      salt,
      cipher: envelope.cipher,
    },
    context,
  );

  let vaultEncryptionKey: Uint8Array<ArrayBuffer> | undefined;
  let authKey: Uint8Array | undefined;
  let plaintextBytes: Uint8Array | undefined;
  try {
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      envelope.kdfParams,
    );
    vaultEncryptionKey = derived.vaultEncryptionKey;
    authKey = derived.authKey;
    zeroizeAll(authKey);
    authKey = undefined;

    plaintextBytes = await decryptAes256Gcm(
      vaultEncryptionKey,
      ciphertext,
      tag,
      nonce,
      aad,
    );

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(utf8Decode(plaintextBytes));
    } catch {
      throw new CryptoAuthenticationError();
    }

    const validated = vaultPayloadSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new CryptoValidationError(
        `Decrypted vault payload failed validation: ${validated.error.issues.map((i) => i.message).join("; ")}`,
      );
    }

    return {
      payload: validated.data,
      vaultEncryptionKey,
      salt,
      kdfParams: envelope.kdfParams,
    };
  } catch (error) {
    zeroizeAll(vaultEncryptionKey);
    throw error;
  } finally {
    zeroizeAll(authKey, plaintextBytes);
  }
}

/**
 * Verifies a candidate master password locally against the active encrypted vault
 * envelope by re-deriving VEK with the envelope's salt/Argon2id parameters and
 * authenticating the AES-256-GCM tag and canonical AAD.
 *
 * Security invariants:
 * - Zeroizes authKey immediately after HKDF derivation.
 * - Zeroizes vaultEncryptionKey and decrypted plaintext buffer in finally.
 * - Fails closed (returns false) for empty passwords, authentication failures,
 *   or invalid envelopes without retaining or throwing sensitive data.
 */
export async function verifyVaultMasterPassword(
  rawEnvelope: unknown,
  candidatePassword: string,
  context: VaultAadContext,
): Promise<boolean> {
  if (candidatePassword.length === 0) {
    return false;
  }

  let envelope: EncryptedVaultEnvelope;
  try {
    envelope = parseEnvelopeStrict(rawEnvelope);
  } catch {
    return false;
  }

  const salt = decodeBase64Url(envelope.salt);
  const nonce = decodeBase64Url(envelope.nonce);
  const ciphertext = decodeBase64Url(envelope.ciphertext);
  const tag = decodeBase64Url(envelope.tag);

  const aad = buildVaultAad(
    {
      version: envelope.version,
      kdf: envelope.kdf,
      kdfParams: envelope.kdfParams,
      salt,
      cipher: envelope.cipher,
    },
    context,
  );

  let vaultEncryptionKey: Uint8Array<ArrayBuffer> | undefined;
  let authKey: Uint8Array | undefined;
  let plaintextBytes: Uint8Array | undefined;
  try {
    const derived = await deriveVaultKeysAsync(
      candidatePassword,
      salt,
      envelope.kdfParams,
    );
    vaultEncryptionKey = derived.vaultEncryptionKey;
    authKey = derived.authKey;
    zeroizeAll(authKey);
    authKey = undefined;

    plaintextBytes = await decryptAes256Gcm(
      vaultEncryptionKey,
      ciphertext,
      tag,
      nonce,
      aad,
    );
    return true;
  } catch {
    return false;
  } finally {
    zeroizeAll(vaultEncryptionKey, authKey, plaintextBytes);
  }
}

/**
 * Re-encrypts a validated VaultPayload using an already-derived in-memory
 * Vault Encryption Key and a fresh 96-bit CSPRNG nonce.
 */
export async function sealVaultEnvelopeWithKey(
  payload: VaultPayload,
  vaultEncryptionKey: Uint8Array,
  salt: Uint8Array,
  kdfParams: Argon2idParams,
  context: VaultAadContext,
): Promise<EncryptedVaultEnvelope> {
  const validPayload = validateVaultPayloadInput(payload);
  const validParams = validateArgon2idParams(kdfParams);
  if (salt.byteLength !== CRYPTO_BYTE_LENGTHS.salt) {
    throw new CryptoValidationError(
      `Salt must be exactly ${CRYPTO_BYTE_LENGTHS.salt} bytes.`,
    );
  }
  const aad = buildVaultAad(
    {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams: validParams,
      salt,
      cipher: "aes-256-gcm",
    },
    context,
  );
  const plaintextBytes = utf8Encode(JSON.stringify(validPayload));

  try {
    const { nonce, ciphertext, tag } = await encryptAes256Gcm(
      vaultEncryptionKey,
      plaintextBytes,
      aad,
    );
    return parseEnvelopeStrict({
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams: validParams,
      salt: encodeBase64Url(salt),
      cipher: "aes-256-gcm",
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(ciphertext),
      tag: encodeBase64Url(tag),
    });
  } finally {
    zeroizeAll(plaintextBytes);
  }
}

function toLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Computes the canonical SHA-256 integrity digest of an encrypted vault envelope
 * using a fixed key order so verification is invariant to JSON whitespace or key order.
 */
export function computeEnvelopeSha256(envelope: EncryptedVaultEnvelope): string {
  const canonical = JSON.stringify({
    version: envelope.version,
    kdf: envelope.kdf,
    kdfParams: {
      memoryKiB: envelope.kdfParams.memoryKiB,
      iterations: envelope.kdfParams.iterations,
      parallelism: envelope.kdfParams.parallelism,
    },
    salt: envelope.salt,
    cipher: envelope.cipher,
    nonce: envelope.nonce,
    ciphertext: envelope.ciphertext,
    tag: envelope.tag,
  });
  return toLowerHex(sha256(utf8Encode(canonical)));
}

/**
 * Verifies a backup's outer SHA-256 integrity checksum in constant time before
 * invoking expensive Argon2id key derivation.
 */
export function verifyBackupChecksum(backup: EncryptedBackup): boolean {
  const expected = utf8Encode(computeEnvelopeSha256(backup.envelope));
  const actual = utf8Encode(backup.envelopeSha256);
  return constantTimeEqual(expected, actual);
}

/**
 * Encrypts a VaultPayload into an offline EncryptedBackup using an independent
 * salt and HKDF context ("vaultzero/v1/backup-encryption-key").
 */
export async function encryptBackup(
  payload: VaultPayload,
  backupPassphrase: string,
  options: EncryptBackupOptions = {},
): Promise<EncryptedBackup> {
  const validPayload = validateVaultPayloadInput(payload);
  const kdfParams = validateArgon2idParams(
    options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE,
  );
  const createdAt = options.createdAt ?? new Date().toISOString();
  const entryCount = validPayload.entries.length;
  const salt = randomBytes(CRYPTO_BYTE_LENGTHS.salt);

  const aad = buildBackupAad(
    {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams,
      salt,
      cipher: "aes-256-gcm",
    },
    {
      format: BACKUP_FORMAT,
      version: CRYPTO_VERSION,
      createdAt,
      entryCount,
    },
  );

  const plaintextBytes = utf8Encode(JSON.stringify(validPayload));
  let backupKey: Uint8Array | undefined;
  try {
    backupKey = await deriveBackupKeyAsync(backupPassphrase, salt, kdfParams);
    const { nonce, ciphertext, tag } = await encryptAes256Gcm(
      backupKey,
      plaintextBytes,
      aad,
    );

    const envelope: EncryptedVaultEnvelope = {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams,
      salt: encodeBase64Url(salt),
      cipher: "aes-256-gcm",
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(ciphertext),
      tag: encodeBase64Url(tag),
    };

    const backup: EncryptedBackup = {
      format: BACKUP_FORMAT,
      version: CRYPTO_VERSION,
      createdAt,
      entryCount,
      envelopeSha256: computeEnvelopeSha256(envelope),
      envelope,
    };

    return parseBackupStrict(backup);
  } finally {
    zeroizeAll(plaintextBytes, backupKey);
  }
}

/**
 * Decrypts and strictly verifies an offline EncryptedBackup:
 * schema -> SHA-256 checksum -> AAD + AES-256-GCM tag -> payload schema & entryCount.
 */
export async function decryptBackup(
  rawBackup: unknown,
  backupPassphrase: string,
): Promise<VaultPayload> {
  const backup = parseBackupStrict(rawBackup);

  if (!verifyBackupChecksum(backup)) {
    throw new CryptoValidationError(
      "Backup integrity checksum mismatch: file appears corrupted or tampered with.",
    );
  }

  const { envelope } = backup;

  const salt = decodeBase64Url(envelope.salt);
  const nonce = decodeBase64Url(envelope.nonce);
  const ciphertext = decodeBase64Url(envelope.ciphertext);
  const tag = decodeBase64Url(envelope.tag);

  const aad = buildBackupAad(
    {
      version: envelope.version,
      kdf: envelope.kdf,
      kdfParams: envelope.kdfParams,
      salt,
      cipher: envelope.cipher,
    },
    {
      format: backup.format,
      version: backup.version,
      createdAt: backup.createdAt,
      entryCount: backup.entryCount,
    },
  );

  let backupKey: Uint8Array | undefined;
  let plaintextBytes: Uint8Array | undefined;
  try {
    backupKey = await deriveBackupKeyAsync(
      backupPassphrase,
      salt,
      envelope.kdfParams,
    );
    plaintextBytes = await decryptAes256Gcm(
      backupKey,
      ciphertext,
      tag,
      nonce,
      aad,
    );

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(utf8Decode(plaintextBytes));
    } catch {
      throw new CryptoAuthenticationError();
    }

    const validated = vaultPayloadSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new CryptoValidationError(
        `Decrypted backup payload failed validation: ${validated.error.issues.map((i) => i.message).join("; ")}`,
      );
    }

    if (validated.data.entries.length !== backup.entryCount) {
      throw new CryptoValidationError(
        "Backup entryCount header does not match decrypted entry count.",
      );
    }

    return validated.data;
  } finally {
    zeroizeAll(backupKey, plaintextBytes);
  }
}
