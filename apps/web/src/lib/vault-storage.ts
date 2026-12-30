import {
  localVaultRecordSchema,
  type DesktopBridge,
  type LocalVaultRecord,
} from "@vaultzero/shared";

export type VaultStorageMode =
  | "electron-userdata"
  | "browser-indexeddb"
  | "memory-only";

export interface VaultStorageAdapter {
  readonly mode: VaultStorageMode;
  exists: () => Promise<boolean>;
  readEncrypted: () => Promise<LocalVaultRecord | null>;
  writeEncrypted: (record: LocalVaultRecord) => Promise<void>;
}

const INDEXED_DB_NAME = "vaultzero-encrypted-vault";
const INDEXED_DB_VERSION = 1;
const INDEXED_DB_STORE = "vault";
const INDEXED_DB_RECORD_KEY = "primary";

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

function openVaultIndexedDb(indexedDbFactory: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDbFactory.open(INDEXED_DB_NAME, INDEXED_DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(INDEXED_DB_STORE)) {
        db.createObjectStore(INDEXED_DB_STORE);
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        db.close();
      };
      resolve(db);
    };

    request.onerror = () => {
      reject(request.error ?? new Error("Failed to open IndexedDB vault store."));
    };

    request.onblocked = () => {
      reject(new Error("IndexedDB vault store is blocked by another open tab."));
    };
  });
}

async function runIndexedDbTransaction<T>(
  indexedDbFactory: IDBFactory,
  mode: IDBTransactionMode,
  operation: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openVaultIndexedDb(indexedDbFactory);
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(INDEXED_DB_STORE, mode);
      const store = tx.objectStore(INDEXED_DB_STORE);
      const req = operation(store);

      let result: T;
      let hasResult = false;

      req.onsuccess = () => {
        result = req.result;
        hasResult = true;
      };
      req.onerror = () => {
        reject(req.error ?? new Error("IndexedDB vault request failed."));
      };

      tx.oncomplete = () => {
        if (hasResult) {
          resolve(result);
        } else {
          resolve(undefined as T);
        }
      };
      tx.onerror = () => {
        reject(tx.error ?? new Error("IndexedDB vault transaction failed."));
      };
      tx.onabort = () => {
        reject(tx.error ?? new Error("IndexedDB vault transaction was aborted."));
      };
    });
  } finally {
    db.close();
  }
}

/**
 * Browser fallback storage backed by IndexedDB.
 * Security invariant: stores ONLY a strictly validated LocalVaultRecord
 * containing the encrypted AES-256-GCM envelope and non-secret AAD metadata.
 * Plaintext credentials, master passwords, VEKs, and JWTs are NEVER stored here.
 */
export function createIndexedDbVaultStorage(
  indexedDbFactory: IDBFactory = globalThis.indexedDB,
): VaultStorageAdapter {
  return {
    mode: "browser-indexeddb",
    exists: async () => {
      const value = await runIndexedDbTransaction<unknown>(
        indexedDbFactory,
        "readonly",
        (store) => store.get(INDEXED_DB_RECORD_KEY),
      );
      return value !== undefined && value !== null;
    },
    readEncrypted: async () => {
      const value = await runIndexedDbTransaction<unknown>(
        indexedDbFactory,
        "readonly",
        (store) => store.get(INDEXED_DB_RECORD_KEY),
      );
      if (value === undefined || value === null) {
        return null;
      }
      return localVaultRecordSchema.parse(value);
    },
    writeEncrypted: async (record: LocalVaultRecord) => {
      const validated = localVaultRecordSchema.parse(record);
      await runIndexedDbTransaction<IDBValidKey>(
        indexedDbFactory,
        "readwrite",
        (store) => store.put(validated, INDEXED_DB_RECORD_KEY),
      );
    },
  };
}

/**
 * Ephemeral in-memory adapter for environments without Electron or IndexedDB.
 * Never persists anything to localStorage or sessionStorage.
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

/**
 * Selects the strongest available encrypted-only vault storage adapter:
 * Electron atomic userData file -> browser IndexedDB -> ephemeral memory fallback.
 */
export function createBrowserVaultStorage(
  desktopBridge?: DesktopBridge,
): VaultStorageAdapter {
  if (desktopBridge) {
    return createDesktopVaultStorage(desktopBridge);
  }
  if (typeof globalThis.indexedDB !== "undefined" && globalThis.indexedDB !== null) {
    return createIndexedDbVaultStorage(globalThis.indexedDB);
  }
  return createMemoryVaultStorage();
}
