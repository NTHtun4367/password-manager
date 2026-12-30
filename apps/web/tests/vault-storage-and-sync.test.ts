import { describe, expect, it } from "vitest";
import { ARGON2ID_FAST_TEST_PROFILE } from "@vaultzero/crypto";
import type { LocalVaultRecord } from "@vaultzero/shared";
import { VaultSessionManager } from "../src/lib/vault-session.js";
import {
  createIndexedDbVaultStorage,
  createMemoryVaultStorage,
} from "../src/lib/vault-storage.js";

function createFakeIndexedDbFactory() {
  const stores = new Map<string, Map<IDBValidKey, unknown>>();

  const makeRequest = <T>(executor: () => T) => {
    const req = {
      result: undefined as T,
      error: null as DOMException | null,
      onsuccess: null as ((this: IDBRequest<T>, ev: Event) => unknown) | null,
      onerror: null as ((this: IDBRequest<T>, ev: Event) => unknown) | null,
    };
    queueMicrotask(() => {
      try {
        req.result = executor();
        req.onsuccess?.call(req as unknown as IDBRequest<T>, new Event("success"));
      } catch (err) {
        req.error = err as DOMException;
        req.onerror?.call(req as unknown as IDBRequest<T>, new Event("error"));
      }
    });
    return req as unknown as IDBRequest<T>;
  };

  const factory = {
    open() {
      const db = {
        objectStoreNames: {
          contains: (storeName: string) => stores.has(storeName),
        },
        createObjectStore: (storeName: string) => {
          const map = new Map<IDBValidKey, unknown>();
          stores.set(storeName, map);
          return {} as IDBObjectStore;
        },
        onversionchange: null as ((ev: Event) => unknown) | null,
        close: () => undefined,
        transaction: (storeName: string) => {
          const storeData = stores.get(storeName);
          if (!storeData) {
            throw new Error(`Missing object store: ${storeName}`);
          }
          const tx = {
            error: null as DOMException | null,
            oncomplete: null as (() => void) | null,
            onerror: null as (() => void) | null,
            onabort: null as (() => void) | null,
            objectStore: () => ({
              get: (key: IDBValidKey) => makeRequest(() => storeData.get(key)),
              put: (value: unknown, key: IDBValidKey) =>
                makeRequest(() => {
                  storeData.set(key, structuredClone(value));
                  return key;
                }),
            }),
          };
          queueMicrotask(() => {
            queueMicrotask(() => {
              tx.oncomplete?.();
            });
          });
          return tx as unknown as IDBTransaction;
        },
      };

      const openReq = {
        result: db,
        error: null as DOMException | null,
        onupgradeneeded: null as (() => void) | null,
        onsuccess: null as (() => void) | null,
        onerror: null as (() => void) | null,
        onblocked: null as (() => void) | null,
      };

      queueMicrotask(() => {
        if (!stores.has("vault")) {
          openReq.onupgradeneeded?.();
        }
        openReq.onsuccess?.();
      });

      return openReq as unknown as IDBOpenDBRequest;
    },
  };

  return { factory: factory as unknown as IDBFactory, stores };
}

describe("IndexedDB encrypted browser storage and sync AAD rebinding", () => {
  it("persists only encrypted vault envelope across simulated browser refresh and locks on reload", async () => {
    const { factory, stores } = createFakeIndexedDbFactory();
    const masterPassword = "Browser-Refresh-Master-Password!";

    // Session 1: Create vault and add credentials.
    const storage1 = createIndexedDbVaultStorage(factory);
    const manager1 = new VaultSessionManager({
      storage: storage1,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager1.initialize();
    expect(manager1.getSnapshot().status).toBe("needs_setup");
    expect(manager1.getSnapshot().storageMode).toBe("browser-indexeddb");

    expect(await manager1.createVault(masterPassword, masterPassword, true)).toBe(true);
    const added = await manager1.addEntry({
      title: "Acme Cloud",
      username: "dev@acme.example.com",
      password: "ULTRA-SECRET-CREDENTIAL-777",
      url: "https://cloud.acme.example.com",
      notes: "Sensitive note",
      category: "Work",
      favorite: true,
    });
    expect(added.ok).toBe(true);
    manager1.dispose();

    // Inspect raw persisted IndexedDB object: ZERO plaintext secrets or passwords.
    const rawPersisted = stores.get("vault")?.get("primary");
    expect(rawPersisted).toBeTruthy();
    const rawJson = JSON.stringify(rawPersisted);
    expect(rawJson).not.toContain("Acme Cloud");
    expect(rawJson).not.toContain("dev@acme.example.com");
    expect(rawJson).not.toContain("ULTRA-SECRET-CREDENTIAL-777");
    expect(rawJson).not.toContain("Sensitive note");
    expect(rawJson).not.toContain(masterPassword);

    // Attempting to write plaintext/extra fields is rejected by strict Zod schema.
    await expect(
      storage1.writeEncrypted({
        ...(rawPersisted as LocalVaultRecord),
        plaintextLeak: "oops",
      } as unknown as LocalVaultRecord),
    ).rejects.toThrow();

    // Session 2: Simulate browser refresh (brand new manager, fresh memory).
    const storage2 = createIndexedDbVaultStorage(factory);
    const manager2 = new VaultSessionManager({
      storage: storage2,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager2.initialize();
    expect(manager2.getSnapshot().status).toBe("locked");
    expect(manager2.getSnapshot().entries).toEqual([]);
    expect(manager2.getSnapshot().entryCount).toBe(0);

    // Unlock decrypts back to all saved entries.
    expect(await manager2.unlockVault(masterPassword)).toBe(true);
    expect(manager2.getSnapshot().entryCount).toBe(1);
    expect(manager2.getSnapshot().entries[0]?.title).toBe("Acme Cloud");
    manager2.dispose();
  });

  it("re-seals AAD context for sync push without breaking pull decryption or racing newer mutations", async () => {
    const masterPassword = "Sync-Rebind-Master-Password!";
    const localStorageAdapter = createMemoryVaultStorage();
    const localManager = new VaultSessionManager({
      storage: localStorageAdapter,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await localManager.initialize();
    await localManager.createVault(masterPassword, masterPassword, true);
    await localManager.addEntry({
      title: "Synced Entry",
      username: "sync@example.com",
      password: "Synced-Password-1!",
      category: "Logins",
    });

    // Local vault starts with local-* accountId and revision 2.
    const beforeSync = await localManager.getEncryptedRecord();
    expect(beforeSync?.accountId).toMatch(/^local-/);
    expect(beforeSync?.revision).toBe(2);

    // Re-seal for MongoDB accountId "67abc1234567890abcdef123" and server revision 1.
    const remoteAccountId = "67abc1234567890abcdef123";
    const sealed = await localManager.sealForSync(remoteAccountId, 1);
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) return;

    const confirmedAt = new Date().toISOString();
    const committed = await localManager.commitSyncedRecord(
      { ...sealed.record, updatedAt: confirmedAt },
      sealed.mutationSeq,
    );
    expect(committed).toBe(true);

    const afterSync = await localManager.getEncryptedRecord();
    expect(afterSync?.accountId).toBe(remoteAccountId);
    expect(afterSync?.revision).toBe(1);

    // A fresh client pulls that exact remote envelope from MongoDB and decrypts cleanly.
    const freshManager = new VaultSessionManager({
      storage: createMemoryVaultStorage(),
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    await freshManager.initialize();
    const applied = await freshManager.applyRemoteVault(
      {
        accountId: remoteAccountId,
        vaultId: afterSync!.vaultId,
        revision: afterSync!.revision,
        updatedAt: afterSync!.updatedAt,
        envelope: afterSync!.envelope,
      },
      masterPassword,
    );
    expect(applied).toEqual({ ok: true });
    expect(freshManager.getSnapshot().entries[0]?.title).toBe("Synced Entry");

    // Stale in-flight sync confirmation must NOT overwrite a newer local mutation.
    const staleSealed = await localManager.sealForSync(remoteAccountId, 2);
    expect(staleSealed.ok).toBe(true);
    if (!staleSealed.ok) return;

    await localManager.addEntry({
      title: "Newer Local Entry",
      username: "new@example.com",
      password: "Newer-Password-2!",
      category: "Personal",
    });

    const staleCommit = await localManager.commitSyncedRecord(
      staleSealed.record,
      staleSealed.mutationSeq,
    );
    expect(staleCommit).toBe(false);
    expect(localManager.getSnapshot().entryCount).toBe(2);

    // Persisted verifiedSyncRevisions survives refresh and rejects lower server revision
    // while allowing offline local edits above the last verified server revision.
    const freshAfterReload = new VaultSessionManager({
      storage: localStorageAdapter,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    await freshAfterReload.initialize();
    expect(freshAfterReload.getVerifiedSyncRevision(remoteAccountId)).toBe(1);

    const rollbackApplied = await freshAfterReload.applyRemoteVault(
      {
        accountId: remoteAccountId,
        vaultId: afterSync!.vaultId,
        revision: 0,
        updatedAt: afterSync!.updatedAt,
        envelope: afterSync!.envelope,
      },
      masterPassword,
    );
    expect(rollbackApplied.ok).toBe(false);
    if (!rollbackApplied.ok) {
      expect(rollbackApplied.error).toContain("Potential vault rollback detected");
    }

    localManager.dispose();
    freshManager.dispose();
    freshAfterReload.dispose();
  });
});
