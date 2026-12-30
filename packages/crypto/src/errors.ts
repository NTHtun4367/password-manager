/**
 * Base class for all @vaultzero/crypto errors.
 */
export class CryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoError";
  }
}

/**
 * Raised when authentication fails during AES-256-GCM decryption.
 * Deliberately generic to avoid acting as an oracle distinguishing
 * wrong passwords from tampered ciphertext, nonce, tag, or AAD.
 */
export class CryptoAuthenticationError extends CryptoError {
  constructor() {
    super("Authentication failed: invalid credentials or tampered data.");
    this.name = "CryptoAuthenticationError";
  }
}

/**
 * Raised when inputs, parameters, encodings, or schemas violate docs/crypto-spec.md.
 */
export class CryptoValidationError extends CryptoError {
  constructor(message: string) {
    super(message);
    this.name = "CryptoValidationError";
  }
}

/**
 * Raised when an envelope, backup, prelogin response, or caller supplies
 * Argon2id parameters, algorithm, or salt length below the OWASP minimum floor.
 * Extends CryptoValidationError for backward compatibility.
 */
export class KdfDowngradeError extends CryptoValidationError {
  public readonly reason: string;

  constructor(reason: string) {
    super(`KDF downgrade rejected: ${reason}`);
    this.name = "KdfDowngradeError";
    this.reason = reason;
  }
}

/**
 * Raised when an envelope or backup declares an unsupported protocol version.
 */
export class CryptoUnsupportedVersionError extends CryptoError {
  public readonly version: unknown;

  constructor(version: unknown) {
    super(`Unsupported cryptographic format version: ${String(version)}.`);
    this.name = "CryptoUnsupportedVersionError";
    this.version = version;
  }
}
