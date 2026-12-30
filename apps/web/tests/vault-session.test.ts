import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ARGON2ID_FAST_TEST_PROFILE,
  createVaultEnvelope,
  decryptBackup,
  encryptBackup,
  openVaultEnvelope,
  sealVaultEnvelopeWithKey,
  type CreatedVaultResult,
  type VaultSessionMaterial,
} from "@vaultzero/crypto";
import type { SystemLockReason } from "@vaultzero/shared";
import {
  MIN_MASTER_PASSWORD_LENGTH,
  VaultSessionManager,
  type VaultCryptoOperations,
} from "../src/lib/vault-session.js";
import { createMemoryVaultStorage } from "../src/lib/vault-storage.js";

afterEach(() => {
  vi.useRealTimers();
});

function createSpyCryptoOps() {
  const capturedKeys: Uint8Array<ArrayBuffer>[] = [];

  const cryptoOps: VaultCryptoOperations = {
    createVaultEnvelope: async (payload, password, context, options): Promise<CreatedVaultResult> => {
      const result = await createVaultEnvelope(payload, password, context, options);
      capturedKeys.push(result.vaultEncryptionKey);
      return result;
    },
    openVaultEnvelope: async (envelope, password, context): Promise<VaultSessionMaterial> => {
      const result = await openVaultEnvelope(envelope, password, context);
      capturedKeys.push(result.vaultEncryptionKey);
      return result;
    },
    sealVaultEnvelopeWithKey,
    encryptBackup,
    decryptBackup,
  };

  return { cryptoOps, capturedKeys };
}

describe("VaultSessionManager lifecycle", () => {
  it("validates create-vault inputs and unlocks cleanly after manual lock", async () => {
    const storage = createMemoryVaultStorage();
    const { cryptoOps, capturedKeys } = createSpyCryptoOps();

    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      cryptoOps,
    });

    await manager.initialize();
    expect(manager.getSnapshot().status).toBe("needs_setup");

    // Must acknowledge unrecoverability warning.
    expect(await manager.createVault("long-master-password", "long-master-password", false)).toBe(false);
    expect(manager.getSnapshot().error).toMatch(/cannot be recovered/i);

    // Must satisfy minimum length.
    expect(await manager.createVault("short", "short", true)).toBe(false);
    expect(manager.getSnapshot().error).toContain(String(MIN_MASTER_PASSWORD_LENGTH));

    // Must match confirmation.
    expect(await manager.createVault("long-master-password", "different-password", true)).toBe(false);
    expect(manager.getSnapshot().error).toMatch(/does not match/i);

    // Valid creation persists encrypted record and unlocks session.
    const created = await manager.createVault(
      "correct horse battery staple",
      "correct horse battery staple",
      true,
    );
    expect(created).toBe(true);
    expect(manager.getSnapshot().status).toBe("unlocked");
    expect(manager.getSnapshot().entryCount).toBe(0);
    expect(manager.getSnapshot().revision).toBe(1);
    expect(await storage.exists()).toBe(true);

    // Snapshot never leaks key bytes or password.
    const serializedSnapshot = JSON.stringify(manager.getSnapshot());
    expect(serializedSnapshot).not.toContain("correct horse battery staple");
    expect(serializedSnapshot).not.toContain("vaultEncryptionKey");

    const createdKey = capturedKeys[0]!;
    expect(createdKey.some((b) => b !== 0)).toBe(true);

    // Manual lock wipes exact in-memory key buffer in place.
    manager.lock("manual");
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().lastLockReason).toBe("manual");
    expect(manager.getSnapshot().entryCount).toBe(0);
    expect(createdKey.every((b) => b === 0)).toBe(true);

    // Unlock roundtrip succeeds with correct password.
    const unlocked = await manager.unlockVault("correct horse battery staple");
    expect(unlocked).toBe(true);
    expect(manager.getSnapshot().status).toBe("unlocked");
    expect(capturedKeys[1]!.some((b) => b !== 0)).toBe(true);

    manager.dispose();
    expect(capturedKeys[1]!.every((b) => b === 0)).toBe(true);
  });

  it("handles wrong master password with a generic error and retains no key", async () => {
    const storage = createMemoryVaultStorage();
    const { cryptoOps, capturedKeys } = createSpyCryptoOps();

    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      cryptoOps,
    });

    await manager.initialize();
    await manager.createVault(
      "correct horse battery staple",
      "correct horse battery staple",
      true,
    );
    manager.lock("manual");

    const ok = await manager.unlockVault("wrong-master-password");
    expect(ok).toBe(false);
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().error).toBe(
      "Unable to unlock vault. Please check your master password.",
    );
    expect(capturedKeys.length).toBe(1);
    expect(capturedKeys[0]!.every((b) => b === 0)).toBe(true);

    manager.dispose();
  });

  it("auto-locks and zeroizes key after inactivity timeout and resets on activity", async () => {
    vi.useFakeTimers();
    const storage = createMemoryVaultStorage();
    const { cryptoOps, capturedKeys } = createSpyCryptoOps();

    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      autoLockTimeoutMs: 10_000,
      cryptoOps,
    });

    await manager.initialize();
    await manager.createVault(
      "auto-lock-master-password",
      "auto-lock-master-password",
      true,
    );

    const activeKey = capturedKeys[0]!;
    expect(activeKey.some((b) => b !== 0)).toBe(true);

    // Activity at 6s extends the 10s deadline.
    await vi.advanceTimersByTimeAsync(6_000);
    manager.recordActivity();
    await vi.advanceTimersByTimeAsync(6_000);
    expect(manager.getSnapshot().status).toBe("unlocked");
    expect(activeKey.some((b) => b !== 0)).toBe(true);

    // Reaching 10s of inactivity auto-locks and wipes the key buffer.
    await vi.advanceTimersByTimeAsync(4_000);
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().lastLockReason).toBe("inactivity");
    expect(activeKey.every((b) => b === 0)).toBe(true);

    manager.dispose();
  });

  it("immediately locks and zeroizes key on Electron suspend and lock-screen events", async () => {
    const storage = createMemoryVaultStorage();
    const { cryptoOps, capturedKeys } = createSpyCryptoOps();
    let emitLock: ((reason: SystemLockReason) => void) | null = null;
    const unsubscribeSpy = vi.fn();

    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      cryptoOps,
      subscribeSystemLock: (listener) => {
        emitLock = listener;
        return unsubscribeSpy;
      },
    });

    await manager.initialize();
    await manager.createVault(
      "suspend-lock-master-password",
      "suspend-lock-master-password",
      true,
    );

    emitLock!("suspend");
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().lastLockReason).toBe("suspend");
    expect(capturedKeys[0]!.every((b) => b === 0)).toBe(true);

    await manager.unlockVault("suspend-lock-master-password");
    emitLock!("lock-screen");
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().lastLockReason).toBe("lock-screen");
    expect(capturedKeys[1]!.every((b) => b === 0)).toBe(true);

    manager.dispose();
    expect(unsubscribeSpy).toHaveBeenCalledTimes(1);
  });

  it("does not touch localStorage or sessionStorage", async () => {
    const setItem = vi.fn(() => {
      throw new Error("Web storage must never be used for vault state or keys.");
    });
    vi.stubGlobal("localStorage", { setItem, getItem: setItem, removeItem: setItem });
    vi.stubGlobal("sessionStorage", { setItem, getItem: setItem, removeItem: setItem });

    const storage = createMemoryVaultStorage();
    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager.initialize();
    expect(
      await manager.createVault(
        "no-web-storage-password",
        "no-web-storage-password",
        true,
      ),
    ).toBe(true);
    manager.lock("manual");
    expect(await manager.unlockVault("no-web-storage-password")).toBe(true);
    manager.dispose();

    expect(setItem).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("re-verifies Master Password locally against active encrypted envelope and fails closed when locked", async () => {
    const storage = createMemoryVaultStorage();
    const masterPassword = "Reprompt-Correct-Horse-Battery!";
    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager.initialize();
    await expect(manager.verifyMasterPassword(masterPassword)).rejects.toThrow(/locked/i);

    await manager.createVault(masterPassword, masterPassword, true);
    await manager.addEntry({
      title: "GitHub",
      username: "alice",
      password: "entry-password",
      category: "Work",
    });

    expect(await manager.verifyMasterPassword("")).toBe(false);
    expect(await manager.verifyMasterPassword("Wrong-Password!")).toBe(false);
    expect(await manager.verifyMasterPassword(masterPassword)).toBe(true);

    // Fails closed if locked.
    manager.lock("manual");
    await expect(manager.verifyMasterPassword(masterPassword)).rejects.toThrow(/locked/i);

    // Fails closed if vault locks while Argon2id verification is in flight.
    await manager.unlockVault(masterPassword);
    const inFlight = manager.verifyMasterPassword(masterPassword);
    manager.lock("manual");
    await expect(inFlight).rejects.toThrow(/locked/i);

    // Snapshot never leaks the master password.
    expect(JSON.stringify(manager.getSnapshot())).not.toContain(masterPassword);
    manager.dispose();
  });

  it("falls back to openVaultEnvelope (and zeroizes temp key) when verifyVaultMasterPassword is unavailable", async () => {
    const storage = createMemoryVaultStorage();
    const { cryptoOps, capturedKeys } = createSpyCryptoOps();
    // Simulate a stale dev-server barrel cache where verifyVaultMasterPassword is missing.
    delete cryptoOps.verifyVaultMasterPassword;

    const masterPassword = "Fallback-Correct-Horse-Battery!";
    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
      cryptoOps,
    });

    await manager.initialize();
    await manager.createVault(masterPassword, masterPassword, true);
    await manager.addEntry({
      title: "GitHub",
      username: "alice",
      password: "entry-password",
      category: "Work",
    });

    // Wrong password returns false cleanly (not thrown).
    expect(await manager.verifyMasterPassword("Wrong-Password!")).toBe(false);
    // Correct password succeeds via openVaultEnvelope fallback and zeroizes temporary key.
    expect(await manager.verifyMasterPassword(masterPassword)).toBe(true);
    const fallbackTempKey = capturedKeys.at(-1)!;
    expect(fallbackTempKey.every((b) => b === 0)).toBe(true);

    manager.dispose();
  });
});
