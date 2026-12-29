import {
  ARGON2ID_PRODUCTION_PROFILE,
  CryptoAuthenticationError,
  createVaultEnvelope,
  openVaultEnvelope,
  zeroize,
  type CreatedVaultResult,
  type EncryptEnvelopeOptions,
  type VaultAadContext,
  type VaultSessionMaterial,
} from "@vaultzero/crypto";
import {
  CRYPTO_VERSION,
  LOCAL_VAULT_FORMAT,
  type Argon2idParams,
  type LocalVaultRecord,
  type SystemLockReason,
  type VaultPayload,
} from "@vaultzero/shared";
import type { VaultStorageAdapter, VaultStorageMode } from "./vault-storage";

export const DEFAULT_AUTO_LOCK_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes
export const MIN_MASTER_PASSWORD_LENGTH = 12;

export type VaultSessionStatus =
  | "initializing"
  | "needs_setup"
  | "locked"
  | "unlocked"
  | "error";

export type VaultLockReason = "manual" | "inactivity" | "pagehide" | SystemLockReason;

/**
 * Safe public snapshot exposed to React via useSyncExternalStore.
 * NEVER contains the Vault Encryption Key, master password, or decrypted entries.
 */
export interface VaultSessionSnapshot {
  status: VaultSessionStatus;
  storageMode: VaultStorageMode;
  isBusy: boolean;
  error: string | null;
  lastLockReason: VaultLockReason | null;
  entryCount: number;
  revision: number | null;
  autoLockTimeoutMs: number;
}

export interface VaultCryptoOperations {
  createVaultEnvelope: (
    payload: VaultPayload,
    masterPassword: string,
    context: VaultAadContext,
    options?: EncryptEnvelopeOptions,
  ) => Promise<CreatedVaultResult>;
  openVaultEnvelope: (
    rawEnvelope: unknown,
    masterPassword: string,
    context: VaultAadContext,
  ) => Promise<VaultSessionMaterial>;
}

export interface VaultSessionManagerOptions {
  storage: VaultStorageAdapter;
  autoLockTimeoutMs?: number;
  kdfParams?: Argon2idParams;
  subscribeSystemLock?: (listener: (reason: SystemLockReason) => void) => () => void;
  cryptoOps?: VaultCryptoOperations;
}

const GENERIC_UNLOCK_ERROR =
  "Unable to unlock vault. Please check your master password.";
const GENERIC_STORAGE_ERROR = "Unable to access encrypted vault storage.";

/**
 * In-memory zero-knowledge vault session manager.
 *
 * Security invariants:
 * - Holds ONLY the derived 256-bit Vault Encryption Key in a private class field
 *   while unlocked; never retains the master password string.
 * - Never reads or writes localStorage or sessionStorage.
 * - Immediately zeroizes the key buffer and clears decrypted state on manual lock,
 *   inactivity timeout, pagehide, or Electron system suspend/lock-screen events.
 */
export class VaultSessionManager {
  readonly #storage: VaultStorageAdapter;
  readonly #autoLockTimeoutMs: number;
  readonly #kdfParams: Argon2idParams;
  readonly #cryptoOps: VaultCryptoOperations;
  readonly #listeners = new Set<() => void>();
  #unsubscribeSystemLock: (() => void) | null = null;
  #inactivityTimer: ReturnType<typeof setTimeout> | null = null;

  #status: VaultSessionStatus = "initializing";
  #isBusy = false;
  #error: string | null = null;
  #lastLockReason: VaultLockReason | null = null;
  #vaultExists = false;
  #vaultEncryptionKey: Uint8Array<ArrayBuffer> | null = null;
  #decryptedPayload: VaultPayload | null = null;
  #revision: number | null = null;
  #snapshot: VaultSessionSnapshot;

  constructor(options: VaultSessionManagerOptions) {
    this.#storage = options.storage;
    this.#autoLockTimeoutMs =
      options.autoLockTimeoutMs ?? DEFAULT_AUTO_LOCK_TIMEOUT_MS;
    this.#kdfParams = options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE;
    this.#cryptoOps = options.cryptoOps ?? {
      createVaultEnvelope,
      openVaultEnvelope,
    };

    if (options.subscribeSystemLock) {
      this.#unsubscribeSystemLock = options.subscribeSystemLock((reason) => {
        this.lock(reason);
      });
    }

    this.#snapshot = this.#buildSnapshot();
  }

  #buildSnapshot(): VaultSessionSnapshot {
    return Object.freeze({
      status: this.#status,
      storageMode: this.#storage.mode,
      isBusy: this.#isBusy,
      error: this.#error,
      lastLockReason: this.#lastLockReason,
      entryCount: this.#decryptedPayload ? this.#decryptedPayload.entries.length : 0,
      revision: this.#revision,
      autoLockTimeoutMs: this.#autoLockTimeoutMs,
    });
  }

  #emit(): void {
    this.#snapshot = this.#buildSnapshot();
    for (const listener of this.#listeners) {
      listener();
    }
  }

  #clearInactivityTimer(): void {
    if (this.#inactivityTimer !== null) {
      clearTimeout(this.#inactivityTimer);
      this.#inactivityTimer = null;
    }
  }

  #scheduleInactivityTimer(): void {
    this.#clearInactivityTimer();
    if (this.#status !== "unlocked" || this.#autoLockTimeoutMs <= 0) {
      return;
    }
    this.#inactivityTimer = setTimeout(() => {
      this.lock("inactivity");
    }, this.#autoLockTimeoutMs);
  }

  #wipeSecrets(): void {
    this.#clearInactivityTimer();
    if (this.#vaultEncryptionKey !== null) {
      zeroize(this.#vaultEncryptionKey);
      this.#vaultEncryptionKey = null;
    }
    this.#decryptedPayload = null;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  };

  getSnapshot = (): VaultSessionSnapshot => this.#snapshot;

  async initialize(): Promise<void> {
    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    try {
      const exists = await this.#storage.exists();
      this.#vaultExists = exists;
      this.#status = exists ? "locked" : "needs_setup";
    } catch {
      this.#status = "error";
      this.#error = GENERIC_STORAGE_ERROR;
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  async createVault(
    masterPassword: string,
    confirmPassword: string,
    acknowledgedNoRecovery: boolean,
  ): Promise<boolean> {
    if (this.#isBusy) {
      return false;
    }

    if (!acknowledgedNoRecovery) {
      this.#error =
        "Please acknowledge that a forgotten master password cannot be recovered.";
      this.#emit();
      return false;
    }
    if (masterPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
      this.#error = `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters long.`;
      this.#emit();
      return false;
    }
    if (masterPassword !== confirmPassword) {
      this.#error = "Master password confirmation does not match.";
      this.#emit();
      return false;
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    const accountId = `local-${globalThis.crypto.randomUUID()}`;
    const vaultId = `vault-${globalThis.crypto.randomUUID()}`;
    const revision = 1;
    const now = new Date().toISOString();
    const initialPayload: VaultPayload = {
      schemaVersion: CRYPTO_VERSION,
      entries: [],
    };

    let createdKey: Uint8Array<ArrayBuffer> | null = null;
    try {
      const created = await this.#cryptoOps.createVaultEnvelope(
        initialPayload,
        masterPassword,
        { accountId, vaultId, revision },
        { kdfParams: this.#kdfParams },
      );
      createdKey = created.vaultEncryptionKey;

      const record: LocalVaultRecord = {
        format: LOCAL_VAULT_FORMAT,
        version: CRYPTO_VERSION,
        accountId,
        vaultId,
        revision,
        updatedAt: now,
        envelope: created.envelope,
      };

      await this.#storage.writeEncrypted(record);

      this.#wipeSecrets();
      this.#vaultEncryptionKey = createdKey;
      createdKey = null;
      this.#decryptedPayload = created.payload;
      this.#vaultExists = true;
      this.#revision = revision;
      this.#lastLockReason = null;
      this.#status = "unlocked";
      this.#scheduleInactivityTimer();
      return true;
    } catch {
      if (createdKey !== null) {
        zeroize(createdKey);
      }
      this.#error = "Failed to create encrypted vault.";
      return false;
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  async unlockVault(masterPassword: string): Promise<boolean> {
    if (this.#isBusy) {
      return false;
    }

    if (masterPassword.length === 0) {
      this.#error = GENERIC_UNLOCK_ERROR;
      this.#emit();
      return false;
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    let derivedKey: Uint8Array<ArrayBuffer> | null = null;
    try {
      const record = await this.#storage.readEncrypted();
      if (!record) {
        this.#vaultExists = false;
        this.#status = "needs_setup";
        this.#error = "No encrypted vault was found on this device.";
        return false;
      }

      const opened = await this.#cryptoOps.openVaultEnvelope(
        record.envelope,
        masterPassword,
        {
          accountId: record.accountId,
          vaultId: record.vaultId,
          revision: record.revision,
        },
      );
      derivedKey = opened.vaultEncryptionKey;

      this.#wipeSecrets();
      this.#vaultEncryptionKey = derivedKey;
      derivedKey = null;
      this.#decryptedPayload = opened.payload;
      this.#vaultExists = true;
      this.#revision = record.revision;
      this.#lastLockReason = null;
      this.#status = "unlocked";
      this.#scheduleInactivityTimer();
      return true;
    } catch (error) {
      if (derivedKey !== null) {
        zeroize(derivedKey);
      }
      this.#wipeSecrets();
      this.#status = "locked";
      this.#error =
        error instanceof CryptoAuthenticationError
          ? GENERIC_UNLOCK_ERROR
          : GENERIC_UNLOCK_ERROR;
      return false;
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  /**
   * Immediately wipes the in-memory Vault Encryption Key and decrypted state.
   * Safe to call repeatedly (idempotent).
   */
  lock(reason: VaultLockReason = "manual"): void {
    const hadSessionOrKey =
      this.#vaultEncryptionKey !== null ||
      this.#decryptedPayload !== null ||
      this.#status === "unlocked";

    this.#wipeSecrets();

    if (this.#vaultExists) {
      this.#status = "locked";
    }
    this.#error = null;
    if (hadSessionOrKey) {
      this.#lastLockReason = reason;
    }
    this.#emit();
  }

  recordActivity(): void {
    if (this.#status === "unlocked") {
      this.#scheduleInactivityTimer();
    }
  }

  dispose(): void {
    this.#wipeSecrets();
    if (this.#unsubscribeSystemLock) {
      this.#unsubscribeSystemLock();
      this.#unsubscribeSystemLock = null;
    }
    this.#listeners.clear();
  }
}
