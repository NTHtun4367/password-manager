import {
  BACKUP_FORMAT,
  CRYPTO_BYTE_LENGTHS,
  type Argon2idParams,
  type CipherAlgorithm,
  type CryptoVersion,
  type KdfAlgorithm,
} from "@vaultzero/shared";
import { concatBytes, uint32Be, utf8Encode } from "./encoding.js";
import { CryptoValidationError } from "./errors.js";
import type { VaultAadContext } from "./types.js";

const AAD_DOMAIN_PREFIX = utf8Encode("VZ-AAD-v1");

export interface EnvelopeAadHeader {
  version: CryptoVersion;
  kdf: KdfAlgorithm;
  kdfParams: Argon2idParams;
  salt: Uint8Array;
  cipher: CipherAlgorithm;
}

export interface BackupAadMetadata {
  format: typeof BACKUP_FORMAT;
  version: CryptoVersion;
  createdAt: string;
  entryCount: number;
}

function lengthPrefix(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return concatBytes(uint32Be(bytes.byteLength), bytes);
}

function requireNonEmptyString(value: string, fieldName: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new CryptoValidationError(`${fieldName} must be a non-empty string.`);
  }
}

function buildCanonicalAad(
  purpose: "vault" | "backup",
  header: EnvelopeAadHeader,
  contextBytes: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (header.salt.byteLength !== CRYPTO_BYTE_LENGTHS.salt) {
    throw new CryptoValidationError(
      `AAD salt must be exactly ${CRYPTO_BYTE_LENGTHS.salt} bytes.`,
    );
  }

  return concatBytes(
    AAD_DOMAIN_PREFIX,
    lengthPrefix(utf8Encode(purpose)),
    uint32Be(header.version),
    lengthPrefix(utf8Encode(header.kdf)),
    uint32Be(header.kdfParams.memoryKiB),
    uint32Be(header.kdfParams.iterations),
    uint32Be(header.kdfParams.parallelism),
    lengthPrefix(header.salt),
    lengthPrefix(utf8Encode(header.cipher)),
    lengthPrefix(contextBytes),
  );
}

/**
 * Builds canonical length-prefixed AAD for a synced vault envelope
 * per docs/crypto-spec.md Section 5.
 */
export function buildVaultAad(
  header: EnvelopeAadHeader,
  context: VaultAadContext,
): Uint8Array<ArrayBuffer> {
  requireNonEmptyString(context.accountId, "accountId");
  requireNonEmptyString(context.vaultId, "vaultId");
  if (
    !Number.isInteger(context.revision) ||
    context.revision < 1 ||
    context.revision > 0xffff_ffff
  ) {
    throw new CryptoValidationError(
      "revision must be an integer between 1 and 4294967295.",
    );
  }

  const contextBytes = concatBytes(
    lengthPrefix(utf8Encode(context.accountId)),
    lengthPrefix(utf8Encode(context.vaultId)),
    uint32Be(context.revision),
  );

  return buildCanonicalAad("vault", header, contextBytes);
}

/**
 * Builds canonical length-prefixed AAD for an offline encrypted backup
 * per docs/crypto-spec.md Section 5.
 */
export function buildBackupAad(
  header: EnvelopeAadHeader,
  metadata: BackupAadMetadata,
): Uint8Array<ArrayBuffer> {
  if (metadata.format !== BACKUP_FORMAT) {
    throw new CryptoValidationError(`Backup format must be "${BACKUP_FORMAT}".`);
  }
  requireNonEmptyString(metadata.createdAt, "createdAt");
  if (
    !Number.isInteger(metadata.version) ||
    metadata.version < 1 ||
    metadata.version > 0xffff_ffff
  ) {
    throw new CryptoValidationError(
      "version must be an integer between 1 and 4294967295.",
    );
  }
  if (
    !Number.isInteger(metadata.entryCount) ||
    metadata.entryCount < 0 ||
    metadata.entryCount > 0xffff_ffff
  ) {
    throw new CryptoValidationError(
      "entryCount must be an integer between 0 and 4294967295.",
    );
  }

  const contextBytes = concatBytes(
    lengthPrefix(utf8Encode(metadata.format)),
    uint32Be(metadata.version),
    lengthPrefix(utf8Encode(metadata.createdAt)),
    uint32Be(metadata.entryCount),
  );

  return buildCanonicalAad("backup", header, contextBytes);
}
