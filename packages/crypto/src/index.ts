/**
 * @vaultzero/crypto — Pure TypeScript boundary for client-side zero-knowledge cryptography.
 *
 * Step 0 intentionally contains NO cryptographic implementations, key derivation,
 * hashing, randomness wrappers, or vault encryption routines.
 */
export { CryptoNotImplementedError } from "./errors.js";
export { CRYPTO_MODULE_STATUS, type CryptoModuleStatus } from "./types.js";
