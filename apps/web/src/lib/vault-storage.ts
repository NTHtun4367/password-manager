import {
  localVaultRecordSchema,
  type DesktopBridge,
  type LocalVaultRecord,
} from "@vaultzero/shared";

export type VaultStorageMode = "electron-userdata" | "memory-only";

export interface VaultStorageAdapter {
  readonly mode: VaultStorageMode;
  exists: () => Promise<boolean>;
  readEncrypted: () => Promise<LocalVaultRecord | null>;
  writeEncrypted: (record: LocalVaultRecord) => Promise<void>;
}

/**
 * Production desktop storage backed by Electron's atomic userData file bridge.
 * Only encrypted envelopes cross IPC or touch disk.
 */
export function createDesktopVaultStorage(
  bridge: DesktopBridge,
): VaultStorageAdapter {
  return {
    mode: "electron-userdata",
    exists: () => bridge.vault.exists(),
    readEncrypted: async () => {
      const record = await bridge.vault.readEncrypted();
      return record ? localVaultRecordSchema.parse(record) : null;
    },
    writeEncrypted: async (record: LocalVaultRecord) => {
      const validated = localVaultRecordSchema.parse(record);
      await bridge.vault.writeEncrypted(validated);
    },
  };
}

/**
 * Ephemeral in-memory adapter for standalone browser previews without Electron.
 * Never persists anything to localStorage, sessionStorage, or IndexedDB.
 */
export function createMemoryVaultStorage(): VaultStorageAdapter {
  let storedRecord: LocalVaultRecord | null = null;

  return {
    mode: "memory-only",
    exists: async () => storedRecord !== null,
    readEncrypted: async () =>
      storedRecord ? localVaultRecordSchema.parse(storedRecord) : null,
    writeEncrypted: async (record: LocalVaultRecord) => {
      storedRecord = localVaultRecordSchema.parse(record);
    },
  };
}
