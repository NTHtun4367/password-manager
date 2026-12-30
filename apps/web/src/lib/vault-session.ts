import {
  ARGON2ID_PRODUCTION_PROFILE,
  CryptoAuthenticationError,
  CryptoUnsupportedVersionError,
  CryptoValidationError,
  KdfDowngradeError,
  createVaultEnvelope,
  decryptBackup,
  encryptBackup,
  openVaultEnvelope,
  sealVaultEnvelopeWithKey,
  verifyVaultMasterPassword,
  zeroize,
  type CreatedVaultResult,
  type EncryptBackupOptions,
  type EncryptEnvelopeOptions,
  type VaultAadContext,
  type VaultSessionMaterial,
} from "@vaultzero/crypto";
import {
  CRYPTO_VERSION,
  LOCAL_VAULT_FORMAT,
  localVaultRecordSchema,
  vaultPayloadSchema,
  type Argon2idParams,
  type EncryptedBackup,
  type EncryptedVaultEnvelope,
  type LocalVaultRecord,
  type SystemLockReason,
  type VaultEntry,
  type VaultPayload,
  type VerifiedSyncRevision,
} from "@vaultzero/shared";
import { mergeVaultEntries, parseAndValidateBackupJson } from "./backup";
import {
  buildLoginVaultEntry,
  type VaultLoginEntryInput,
} from "./vault-entries";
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

const EMPTY_ENTRIES: ReadonlyArray<VaultEntry> = Object.freeze([]);

/**
 * Safe public snapshot exposed to React via useSyncExternalStore.
 * NEVER contains the Vault Encryption Key or master password.
 * Decrypted entries are exposed ONLY while status === "unlocked".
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
  entries: ReadonlyArray<VaultEntry>;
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
  sealVaultEnvelopeWithKey: (
    payload: VaultPayload,
    vaultEncryptionKey: Uint8Array,
    salt: Uint8Array,
    kdfParams: Argon2idParams,
    context: VaultAadContext,
  ) => Promise<EncryptedVaultEnvelope>;
  encryptBackup: (
    payload: VaultPayload,
    backupPassphrase: string,
    options?: EncryptBackupOptions,
  ) => Promise<EncryptedBackup>;
  decryptBackup: (
    rawBackup: unknown,
    backupPassphrase: string,
  ) => Promise<VaultPayload>;
  verifyVaultMasterPassword?: (
    rawEnvelope: unknown,
    candidatePassword: string,
    context: VaultAadContext,
  ) => Promise<boolean>;
}

export type RestoreBackupMode = "replace" | "merge";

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
 * - Every entry mutation re-encrypts the entire payload with a fresh 96-bit nonce
 *   and incremented revision AAD, then persists atomically before updating state.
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
  #salt: Uint8Array<ArrayBuffer> | null = null;
  #activeKdfParams: Argon2idParams | null = null;
  #accountId: string | null = null;
  #vaultId: string | null = null;
  #decryptedPayload: VaultPayload | null = null;
  #revision: number | null = null;
  #verifiedSyncRevisions = new Map<string, number>();
  #mutationSeq = 0;
  #snapshot: VaultSessionSnapshot;

  constructor(options: VaultSessionManagerOptions) {
    this.#storage = options.storage;
    this.#autoLockTimeoutMs =
      options.autoLockTimeoutMs ?? DEFAULT_AUTO_LOCK_TIMEOUT_MS;
    this.#kdfParams = options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE;
    this.#cryptoOps = options.cryptoOps ?? {
      createVaultEnvelope,
      openVaultEnvelope,
      sealVaultEnvelopeWithKey,
      encryptBackup,
      decryptBackup,
      verifyVaultMasterPassword,
    };

    if (options.subscribeSystemLock) {
      this.#unsubscribeSystemLock = options.subscribeSystemLock((reason) => {
        this.lock(reason);
      });
    }

    this.#snapshot = this.#buildSnapshot();
  }

  #buildSnapshot(): VaultSessionSnapshot {
    const entries =
      this.#status === "unlocked" && this.#decryptedPayload
        ? Object.freeze([...this.#decryptedPayload.entries])
        : EMPTY_ENTRIES;

    return Object.freeze({
      status: this.#status,
      storageMode: this.#storage.mode,
      isBusy: this.#isBusy,
      error: this.#error,
      lastLockReason: this.#lastLockReason,
      entryCount: entries.length,
      revision: this.#revision,
      autoLockTimeoutMs: this.#autoLockTimeoutMs,
      entries,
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
    this.#salt = null;
    this.#activeKdfParams = null;
    this.#accountId = null;
    this.#vaultId = null;
    this.#decryptedPayload = null;
  }

  #loadVerifiedSyncRevisions(record: LocalVaultRecord | null): void {
    if (!record?.verifiedSyncRevisions) {
      return;
    }
    for (const entry of record.verifiedSyncRevisions) {
      const prev = this.#verifiedSyncRevisions.get(entry.accountId) ?? 0;
      if (entry.revision > prev) {
        this.#verifiedSyncRevisions.set(entry.accountId, entry.revision);
      }
    }
  }

  #recordVerifiedSyncRevision(accountId: string, revision: number): void {
    if (!accountId || !Number.isInteger(revision) || revision < 0) {
      return;
    }
    const prev = this.#verifiedSyncRevisions.get(accountId) ?? 0;
    if (revision > prev) {
      this.#verifiedSyncRevisions.set(accountId, revision);
    }
  }

  #exportVerifiedSyncRevisions(): VerifiedSyncRevision[] | undefined {
    if (this.#verifiedSyncRevisions.size === 0) {
      return undefined;
    }
    return Array.from(this.#verifiedSyncRevisions.entries())
      .map(([accountId, revision]) => ({ accountId, revision }))
      .sort((a, b) => b.revision - a.revision)
      .slice(0, 32);
  }

  getVerifiedSyncRevision(accountId: string): number {
    return this.#verifiedSyncRevisions.get(accountId) ?? 0;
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
      if (exists) {
        const record = await this.#storage.readEncrypted();
        this.#loadVerifiedSyncRevisions(record);
      }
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
      this.#salt = created.salt;
      this.#activeKdfParams = created.kdfParams;
      this.#accountId = accountId;
      this.#vaultId = vaultId;
      this.#decryptedPayload = created.payload;
      this.#vaultExists = true;
      this.#revision = revision;
      this.#mutationSeq += 1;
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
      this.#loadVerifiedSyncRevisions(record);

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
      this.#salt = opened.salt;
      this.#activeKdfParams = opened.kdfParams;
      this.#accountId = record.accountId;
      this.#vaultId = record.vaultId;
      this.#decryptedPayload = opened.payload;
      this.#vaultExists = true;
      this.#revision = record.revision;
      this.#mutationSeq += 1;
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
        error instanceof KdfDowngradeError
          ? error.message
          : error instanceof CryptoAuthenticationError
            ? GENERIC_UNLOCK_ERROR
            : GENERIC_UNLOCK_ERROR;
      return false;
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  async #commitEntries(
    nextEntries: VaultEntry[],
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    if (
      this.#status !== "unlocked" ||
      !this.#vaultEncryptionKey ||
      !this.#salt ||
      !this.#activeKdfParams ||
      !this.#accountId ||
      !this.#vaultId ||
      this.#revision === null
    ) {
      return { ok: false, error: "Unlock the vault before modifying entries." };
    }
    if (this.#isBusy) {
      return { ok: false, error: "Another vault operation is in progress." };
    }

    const parsedPayload = vaultPayloadSchema.safeParse({
      schemaVersion: CRYPTO_VERSION,
      entries: nextEntries,
    });
    if (!parsedPayload.success) {
      return {
        ok: false,
        error: "Vault entries failed validation and were not saved.",
      };
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    const nextRevision = this.#revision + 1;
    const context: VaultAadContext = {
      accountId: this.#accountId,
      vaultId: this.#vaultId,
      revision: nextRevision,
    };

    try {
      const envelope = await this.#cryptoOps.sealVaultEnvelopeWithKey(
        parsedPayload.data,
        this.#vaultEncryptionKey,
        this.#salt,
        this.#activeKdfParams,
        context,
      );

      const verifiedSyncRevisions = this.#exportVerifiedSyncRevisions();
      const record: LocalVaultRecord = {
        format: LOCAL_VAULT_FORMAT,
        version: CRYPTO_VERSION,
        accountId: this.#accountId,
        vaultId: this.#vaultId,
        revision: nextRevision,
        updatedAt: new Date().toISOString(),
        envelope,
        ...(verifiedSyncRevisions ? { verifiedSyncRevisions } : {}),
      };

      await this.#storage.writeEncrypted(record);

      // Only commit in-memory state if the vault was not locked mid-operation.
      if (this.#status === "unlocked" && this.#vaultEncryptionKey) {
        this.#decryptedPayload = parsedPayload.data;
        this.#revision = nextRevision;
        this.#mutationSeq += 1;
        this.#scheduleInactivityTimer();
      }

      return { ok: true };
    } catch {
      this.#error = "Failed to encrypt and save vault changes.";
      return { ok: false, error: this.#error };
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  async addEntry(
    input: VaultLoginEntryInput,
  ): Promise<{ ok: true; id: string } | { ok: false; error: string }> {
    const built = buildLoginVaultEntry(input);
    if (!built.ok) {
      return built;
    }

    const currentEntries = this.#decryptedPayload?.entries ?? [];
    const committed = await this.#commitEntries([...currentEntries, built.entry]);
    if (!committed.ok) {
      return committed;
    }
    return { ok: true, id: built.entry.id };
  }

  async updateEntry(
    id: string,
    input: VaultLoginEntryInput,
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    const currentEntries = this.#decryptedPayload?.entries ?? [];
    const existing = currentEntries.find((entry) => entry.id === id);
    if (!existing || existing.kind !== "login") {
      return { ok: false, error: "Entry not found." };
    }

    const built = buildLoginVaultEntry(input, existing);
    if (!built.ok) {
      return built;
    }

    const nextEntries = currentEntries.map((entry) =>
      entry.id === id ? built.entry : entry,
    );
    return this.#commitEntries(nextEntries);
  }

  async deleteEntry(
    id: string,
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    const currentEntries = this.#decryptedPayload?.entries ?? [];
    if (!currentEntries.some((entry) => entry.id === id)) {
      return { ok: false, error: "Entry not found." };
    }

    const nextEntries = currentEntries.filter((entry) => entry.id !== id);
    return this.#commitEntries(nextEntries);
  }

  /**
   * Produces a versioned, checksummed EncryptedBackup using an independent salt
   * and HKDF backup key context. Never writes or returns plaintext exports.
   */
  async exportBackup(
    backupPassphrase: string,
    confirmPassphrase: string,
  ): Promise<{ ok: true; backup: EncryptedBackup } | { ok: false; error: string }> {
    if (this.#status !== "unlocked" || !this.#decryptedPayload) {
      return { ok: false, error: "Unlock the vault before exporting a backup." };
    }
    if (this.#isBusy) {
      return { ok: false, error: "Another vault operation is in progress." };
    }
    if (backupPassphrase.length < MIN_MASTER_PASSWORD_LENGTH) {
      return {
        ok: false,
        error: `Backup password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters long.`,
      };
    }
    if (backupPassphrase !== confirmPassphrase) {
      return { ok: false, error: "Backup password confirmation does not match." };
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    try {
      const backup = await this.#cryptoOps.encryptBackup(
        this.#decryptedPayload,
        backupPassphrase,
        { kdfParams: this.#kdfParams },
      );
      this.#scheduleInactivityTimer();
      return { ok: true, backup };
    } catch {
      return { ok: false, error: "Failed to create encrypted backup." };
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  /**
   * Validates and decrypts a `.pmvault.json` backup before modifying the active vault.
   * - When unlocked: merges or replaces entries under the active Vault Encryption Key.
   * - When locked or needs_setup: replaces the local vault encrypted under backupPassphrase.
   * Corrupted files, unsupported versions, checksum mismatches, and wrong passwords
   * leave the existing vault untouched.
   */
  async restoreFromBackup(
    rawJson: string,
    backupPassphrase: string,
    mode: RestoreBackupMode,
  ): Promise<{ ok: true; restoredCount: number } | { ok: false; error: string }> {
    if (this.#isBusy) {
      return { ok: false, error: "Another vault operation is in progress." };
    }

    const parsed = parseAndValidateBackupJson(rawJson);
    if (!parsed.ok) {
      return parsed;
    }
    if (backupPassphrase.length === 0) {
      return { ok: false, error: "Enter the backup password to verify and restore." };
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    let restoredPayload: VaultPayload;
    try {
      restoredPayload = await this.#cryptoOps.decryptBackup(
        parsed.backup,
        backupPassphrase,
      );
    } catch (error) {
      this.#isBusy = false;
      this.#emit();
      if (error instanceof CryptoUnsupportedVersionError) {
        return { ok: false, error: error.message };
      }
      if (error instanceof CryptoValidationError) {
        return { ok: false, error: error.message };
      }
      if (error instanceof CryptoAuthenticationError) {
        return {
          ok: false,
          error:
            "Unable to decrypt backup. Please check the backup password or file integrity.",
        };
      }
      return {
        ok: false,
        error:
          "Unable to decrypt backup. Please check the backup password or file integrity.",
      };
    }

    // Unlocked flow: merge or replace under the active in-memory Vault Encryption Key.
    if (this.#status === "unlocked" && this.#decryptedPayload && this.#vaultEncryptionKey) {
      this.#isBusy = false;
      this.#emit();

      let nextEntries: VaultEntry[];
      if (mode === "merge") {
        const merged = mergeVaultEntries(
          this.#decryptedPayload.entries,
          restoredPayload.entries,
        );
        if (!merged.ok) {
          return merged;
        }
        nextEntries = merged.entries;
      } else {
        nextEntries = restoredPayload.entries;
      }

      const committed = await this.#commitEntries(nextEntries);
      if (!committed.ok) {
        return committed;
      }
      return { ok: true, restoredCount: restoredPayload.entries.length };
    }

    // Locked / setup recovery flow: replace local vault encrypted under backupPassphrase.
    let createdKey: Uint8Array<ArrayBuffer> | null = null;
    try {
      const existingRecord = await this.#storage.readEncrypted();
      const accountId =
        existingRecord?.accountId ?? `local-${globalThis.crypto.randomUUID()}`;
      const vaultId =
        existingRecord?.vaultId ?? `vault-${globalThis.crypto.randomUUID()}`;
      const nextRevision = existingRecord ? existingRecord.revision + 1 : 1;

      const created = await this.#cryptoOps.createVaultEnvelope(
        restoredPayload,
        backupPassphrase,
        { accountId, vaultId, revision: nextRevision },
        { kdfParams: this.#kdfParams },
      );
      createdKey = created.vaultEncryptionKey;

      const verifiedSyncRevisions = this.#exportVerifiedSyncRevisions();
      const record: LocalVaultRecord = {
        format: LOCAL_VAULT_FORMAT,
        version: CRYPTO_VERSION,
        accountId,
        vaultId,
        revision: nextRevision,
        updatedAt: new Date().toISOString(),
        envelope: created.envelope,
        ...(verifiedSyncRevisions ? { verifiedSyncRevisions } : {}),
      };

      await this.#storage.writeEncrypted(record);

      this.#wipeSecrets();
      this.#vaultEncryptionKey = createdKey;
      createdKey = null;
      this.#salt = created.salt;
      this.#activeKdfParams = created.kdfParams;
      this.#accountId = accountId;
      this.#vaultId = vaultId;
      this.#decryptedPayload = created.payload;
      this.#vaultExists = true;
      this.#revision = nextRevision;
      this.#mutationSeq += 1;
      this.#lastLockReason = null;
      this.#status = "unlocked";
      this.#scheduleInactivityTimer();
      return { ok: true, restoredCount: restoredPayload.entries.length };
    } catch {
      if (createdKey !== null) {
        zeroize(createdKey);
      }
      return {
        ok: false,
        error: "Failed to save restored vault. Your existing vault was not changed.",
      };
    } finally {
      this.#isBusy = false;
      this.#emit();
    }
  }

  /**
   * Re-verifies the user's Master Password strictly on the client against the
   * active encrypted vault envelope without storing the password or calling any server.
   * Zeroizes all temporary key/plaintext buffers immediately after checking.
   *
   * Returns false ONLY for an empty or incorrect master password.
   * Throws a descriptive Error if the vault is locked or storage/crypto fails so
   * the UI never misreports a runtime/HMR/storage error as an incorrect password.
   */
  async verifyMasterPassword(candidatePassword: string): Promise<boolean> {
    if (candidatePassword.length === 0) {
      return false;
    }

    if (this.#status !== "unlocked" || !this.#vaultEncryptionKey) {
      throw new Error("Vault is locked. Unlock your vault and try again.");
    }

    let record: LocalVaultRecord | null;
    try {
      record = await this.#storage.readEncrypted();
    } catch {
      throw new Error("Unable to read encrypted vault from local storage.");
    }

    if (!record) {
      throw new Error("No encrypted vault record found. Please lock and unlock again.");
    }
    if (this.#status !== "unlocked" || !this.#vaultEncryptionKey) {
      throw new Error("Vault is locked. Unlock your vault and try again.");
    }

    const context: VaultAadContext = {
      accountId: record.accountId,
      vaultId: record.vaultId,
      revision: record.revision,
    };

    const verifier = this.#cryptoOps.verifyVaultMasterPassword;

    let ok = false;
    if (typeof verifier === "function") {
      ok = await verifier(record.envelope, candidatePassword, context);
    } else {
      // Fallback if a running dev server cached an older @vaultzero/crypto barrel
      // before verifyVaultMasterPassword was compiled into dist/.
      let openedKey: Uint8Array<ArrayBuffer> | null = null;
      try {
        const opened = await this.#cryptoOps.openVaultEnvelope(
          record.envelope,
          candidatePassword,
          context,
        );
        openedKey = opened.vaultEncryptionKey;
        ok = true;
      } catch (error) {
        if (error instanceof CryptoAuthenticationError) {
          ok = false;
        } else {
          throw new Error(
            "Unable to verify master password. Please restart the dev server and try again.",
          );
        }
      } finally {
        if (openedKey !== null) {
          zeroize(openedKey);
        }
      }
    }

    // Fail closed if the vault locked while Argon2id was running.
    if (this.#status !== "unlocked" || !this.#vaultEncryptionKey) {
      throw new Error("Vault locked while verifying. Unlock your vault and try again.");
    }

    if (ok) {
      this.#scheduleInactivityTimer();
    }
    return ok;
  }

  /**
   * Reads the currently persisted encrypted record (never plaintext) for sync push.
   */
  async getEncryptedRecord(): Promise<LocalVaultRecord | null> {
    return this.#storage.readEncrypted();
  }

  getMutationSeq(): number {
    return this.#mutationSeq;
  }

  /**
   * Re-seals the current in-memory decrypted payload with a fresh 96-bit nonce
   * bound to the target sync accountId and server revision AAD, without mutating
   * local storage until the server confirms the PUT succeeded.
   */
  async sealForSync(
    accountId: string,
    targetRevision: number,
  ): Promise<
    | { ok: true; record: LocalVaultRecord; mutationSeq: number }
    | { ok: false; error: string }
  > {
    if (
      this.#status !== "unlocked" ||
      !this.#vaultEncryptionKey ||
      !this.#salt ||
      !this.#activeKdfParams ||
      !this.#vaultId ||
      !this.#decryptedPayload
    ) {
      return { ok: false, error: "Unlock the vault before syncing." };
    }
    if (!accountId || accountId.trim().length === 0) {
      return { ok: false, error: "Missing sync account identifier." };
    }
    if (!Number.isInteger(targetRevision) || targetRevision < 1) {
      return { ok: false, error: "Invalid target sync revision." };
    }

    const mutationSeq = this.#mutationSeq;
    const vaultId = this.#vaultId;

    try {
      const envelope = await this.#cryptoOps.sealVaultEnvelopeWithKey(
        this.#decryptedPayload,
        this.#vaultEncryptionKey,
        this.#salt,
        this.#activeKdfParams,
        {
          accountId,
          vaultId,
          revision: targetRevision,
        },
      );

      const record = localVaultRecordSchema.parse({
        format: LOCAL_VAULT_FORMAT,
        version: CRYPTO_VERSION,
        accountId,
        vaultId,
        revision: targetRevision,
        updatedAt: new Date().toISOString(),
        envelope,
      });

      return { ok: true, record, mutationSeq };
    } catch {
      return { ok: false, error: "Failed to encrypt vault for sync." };
    }
  }

  /**
   * Persists a server-confirmed synced encrypted record so local storage stays
   * aligned with the remote AAD context ({ accountId, vaultId, revision }).
   * Skips overwriting if a newer local mutation happened while the PUT was in flight.
   */
  async commitSyncedRecord(
    record: LocalVaultRecord,
    expectedMutationSeq: number,
  ): Promise<boolean> {
    if (this.#status !== "unlocked" || this.#mutationSeq !== expectedMutationSeq) {
      return false;
    }

    const validated = localVaultRecordSchema.parse(record);
    this.#recordVerifiedSyncRevision(validated.accountId, validated.revision);
    const verifiedSyncRevisions = this.#exportVerifiedSyncRevisions();
    const recordToPersist: LocalVaultRecord = {
      ...validated,
      ...(verifiedSyncRevisions ? { verifiedSyncRevisions } : {}),
    };
    await this.#storage.writeEncrypted(recordToPersist);

    if (this.#status === "unlocked" && this.#mutationSeq === expectedMutationSeq) {
      this.#accountId = recordToPersist.accountId;
      this.#vaultId = recordToPersist.vaultId;
      this.#revision = recordToPersist.revision;
      this.#vaultExists = true;
      this.#emit();
      return true;
    }

    return false;
  }

  /**
   * Persists a pulled remote encrypted envelope locally only after verifying
   * monotonic server revision (rollback defense), KDF minimum floor, and
   * AES-256-GCM decryption + AAD binding against the supplied master password.
   */
  async applyRemoteVault(
    remote: {
      accountId: string;
      vaultId: string;
      revision: number;
      updatedAt: string;
      envelope: EncryptedVaultEnvelope;
    },
    masterPassword: string,
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    if (this.#isBusy) {
      return { ok: false, error: "Another vault operation is in progress." };
    }

    const prevVerified = this.getVerifiedSyncRevision(remote.accountId);
    if (remote.revision < prevVerified) {
      const rollbackMessage = `Potential vault rollback detected: server returned revision ${remote.revision}, which is lower than the last verified revision ${prevVerified}.`;
      this.#error = rollbackMessage;
      this.#emit();
      return { ok: false, error: rollbackMessage };
    }

    this.#isBusy = true;
    this.#error = null;
    this.#emit();

    let openedKey: Uint8Array<ArrayBuffer> | null = null;
    try {
      const opened = await this.#cryptoOps.openVaultEnvelope(
        remote.envelope,
        masterPassword,
        {
          accountId: remote.accountId,
          vaultId: remote.vaultId,
          revision: remote.revision,
        },
      );
      openedKey = opened.vaultEncryptionKey;

      this.#recordVerifiedSyncRevision(remote.accountId, remote.revision);
      const verifiedSyncRevisions = this.#exportVerifiedSyncRevisions();
      const record: LocalVaultRecord = {
        format: LOCAL_VAULT_FORMAT,
        version: CRYPTO_VERSION,
        accountId: remote.accountId,
        vaultId: remote.vaultId,
        revision: remote.revision,
        updatedAt: remote.updatedAt,
        envelope: remote.envelope,
        ...(verifiedSyncRevisions ? { verifiedSyncRevisions } : {}),
      };
      await this.#storage.writeEncrypted(record);

      this.#wipeSecrets();
      this.#vaultEncryptionKey = openedKey;
      openedKey = null;
      this.#salt = opened.salt;
      this.#activeKdfParams = opened.kdfParams;
      this.#accountId = remote.accountId;
      this.#vaultId = remote.vaultId;
      this.#decryptedPayload = opened.payload;
      this.#vaultExists = true;
      this.#revision = remote.revision;
      this.#mutationSeq += 1;
      this.#lastLockReason = null;
      this.#status = "unlocked";
      this.#scheduleInactivityTimer();
      return { ok: true };
    } catch (error) {
      if (openedKey !== null) {
        zeroize(openedKey);
      }
      if (error instanceof KdfDowngradeError) {
        return { ok: false, error: error.message };
      }
      return {
        ok: false,
        error: "Unable to decrypt pulled remote vault. Check your master password.",
      };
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
