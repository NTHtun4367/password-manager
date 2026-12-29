/**
 * Architectural status marker for the zero-knowledge cryptography package.
 * This package must remain pure TypeScript with no DOM or Node-only runtime dependencies
 * so it can execute safely across web, desktop renderer/worker, and test environments.
 */
export const CRYPTO_MODULE_STATUS = "scaffold" as const;

export type CryptoModuleStatus = typeof CRYPTO_MODULE_STATUS;
