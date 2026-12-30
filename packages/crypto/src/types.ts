/**
 * Architectural status marker for the zero-knowledge cryptography package.
 * Pure TypeScript with zero Node-only runtime dependencies so it executes
 * identically in browsers, Web Workers, Electron renderers, and Node.js.
 */
export const CRYPTO_MODULE_STATUS = "implemented" as const;

export type CryptoModuleStatus = typeof CRYPTO_MODULE_STATUS;

export interface DerivedVaultKeys {
  /** Client-only 256-bit key for AES-256-GCM vault encryption/decryption. */
  vaultEncryptionKey: Uint8Array<ArrayBuffer>;
  /** Separate 256-bit key sent over TLS for server authentication only. */
  authKey: Uint8Array<ArrayBuffer>;
}

export interface AesGcmEncryptionResult {
  nonce: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  tag: Uint8Array<ArrayBuffer>;
}

export interface VaultAadContext {
  /** Synced user ID (or local-only account UUID before first sync). */
  accountId: string;
  /** Unique vault identifier bound into AES-256-GCM AAD. */
  vaultId: string;
  /** Monotonic positive uint32 revision bound into AES-256-GCM AAD. */
  revision: number;
}

export interface PasswordGeneratorOptions {
  length?: number;
  uppercase?: boolean;
  lowercase?: boolean;
  digits?: boolean;
  symbols?: boolean;
  excludeAmbiguous?: boolean;
  requireEachSet?: boolean;
  customAlphabet?: string;
}

export type RandomBytesSource = (length: number) => Uint8Array;
