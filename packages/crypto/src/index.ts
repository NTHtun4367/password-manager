/**
 * @vaultzero/crypto — Pure TypeScript client-side zero-knowledge cryptography engine.
 * Implements docs/crypto-spec.md (v1):
 * - Argon2id (RFC 9106 v1.3 via @noble/hashes)
 * - HKDF-SHA-256 key separation (VEK vs. Auth Key vs. Backup Key)
 * - AES-256-GCM authenticated encryption (Web Crypto API, fresh 96-bit CSPRNG nonces, detached 128-bit tags)
 * - Canonical length-prefixed AAD binding
 * - Rejection-sampled CSPRNG password generator
 * - Memory hygiene helpers
 */
export { buildBackupAad, buildVaultAad, type BackupAadMetadata, type EnvelopeAadHeader } from "./aad.js";
export { decryptAes256Gcm, encryptAes256Gcm } from "./aead.js";
export {
  concatBytes,
  decodeBase64Url,
  encodeBase64Url,
  normalizePasswordToUtf8,
  randomBytes,
  utf8Decode,
  utf8Encode,
} from "./encoding.js";
export {
  assertEnvelopeMeetsKdfFloor,
  computeEnvelopeSha256,
  createVaultEnvelope,
  decryptBackup,
  decryptVaultEnvelope,
  encryptBackup,
  encryptVaultEnvelope,
  openVaultEnvelope,
  sealVaultEnvelopeWithKey,
  verifyBackupChecksum,
  verifyVaultMasterPassword,
  type CreatedVaultResult,
  type EncryptBackupOptions,
  type EncryptEnvelopeOptions,
  type VaultSessionMaterial,
} from "./envelope.js";
export {
  CryptoAuthenticationError,
  CryptoError,
  CryptoUnsupportedVersionError,
  CryptoValidationError,
  KdfDowngradeError,
} from "./errors.js";
export {
  ARGON2ID_FAST_TEST_PROFILE,
  ARGON2ID_PRODUCTION_PROFILE,
  assertArgon2idMinimumFloor,
  checkArgon2idDowngrade,
  deriveBackupKey,
  deriveBackupKeyAsync,
  deriveBackupKeyFromMasterKey,
  deriveMasterKey,
  deriveMasterKeyAsync,
  deriveSubkeysFromMasterKey,
  deriveVaultKeys,
  deriveVaultKeysAsync,
  validateArgon2idParams,
  type KdfValidationOptions,
} from "./kdf.js";
export { constantTimeEqual, withZeroized, zeroize, zeroizeAll } from "./memory.js";
export {
  DEFAULT_PASSWORD_GENERATOR_OPTIONS,
  PASSWORD_CHARSETS,
  generatePassword,
  secureRandomInt,
} from "./password-generator.js";
export {
  CRYPTO_MODULE_STATUS,
  type AesGcmEncryptionResult,
  type CryptoModuleStatus,
  type DerivedVaultKeys,
  type PasswordGeneratorOptions,
  type RandomBytesSource,
  type VaultAadContext,
} from "./types.js";
