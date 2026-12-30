import { describe, expect, it } from "vitest";
import { ARGON2ID_FAST_TEST_PROFILE } from "@vaultzero/crypto";
import { parseAndValidateBackupJson } from "../src/lib/backup.js";
import { VaultSessionManager } from "../src/lib/vault-session.js";
import { createMemoryVaultStorage } from "../src/lib/vault-storage.js";

describe("Encrypted backup export & restore lifecycle", () => {
  it("exports encrypted .pmvault.json without plaintext and restores cleanly into a fresh vault", async () => {
    const sourceStorage = createMemoryVaultStorage();
    const source = new VaultSessionManager({
      storage: sourceStorage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await source.initialize();
    await source.createVault("source-master-password", "source-master-password", true);
    await source.addEntry({
      title: "Cloud Console",
      username: "admin@example.com",
      password: "ULTRA-SECRET-VALUE-999!",
      url: "https://cloud.example.com",
      notes: "Sensitive recovery note",
      category: "Work",
      favorite: true,
    });

    const exported = await source.exportBackup(
      "backup-recovery-password",
      "backup-recovery-password",
    );
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;

    const rawJson = JSON.stringify(exported.backup, null, 2);
    // Plaintext entry data and passwords must never appear in the exported file.
    expect(rawJson).not.toContain("Cloud Console");
    expect(rawJson).not.toContain("ULTRA-SECRET-VALUE-999!");
    expect(rawJson).not.toContain("Sensitive recovery note");
    expect(rawJson).not.toContain("backup-recovery-password");
    expect(exported.backup.envelopeSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(exported.backup.entryCount).toBe(1);

    // Checksum verification succeeds regardless of key order / whitespace.
    expect(parseAndValidateBackupJson(rawJson).ok).toBe(true);

    // Restore into a brand-new empty vault using the backup password.
    const targetStorage = createMemoryVaultStorage();
    const target = new VaultSessionManager({
      storage: targetStorage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    await target.initialize();
    expect(target.getSnapshot().status).toBe("needs_setup");

    const restored = await target.restoreFromBackup(
      rawJson,
      "backup-recovery-password",
      "replace",
    );
    expect(restored).toEqual({ ok: true, restoredCount: 1 });
    expect(target.getSnapshot().status).toBe("unlocked");
    expect(target.getSnapshot().entries[0]?.title).toBe("Cloud Console");

    // Lock and unlock using the backup password (persisted as the restored local vault password).
    target.lock("manual");
    expect(await target.unlockVault("backup-recovery-password")).toBe(true);
    expect(target.getSnapshot().entryCount).toBe(1);

    source.dispose();
    target.dispose();
  });

  it("merges and replaces entries when restoring while unlocked", async () => {
    const storageA = createMemoryVaultStorage();
    const managerA = new VaultSessionManager({
      storage: storageA,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    await managerA.initialize();
    await managerA.createVault("vault-a-master-password", "vault-a-master-password", true);
    await managerA.addEntry({
      title: "Entry From Backup",
      username: "backup@example.com",
      password: "backup-entry-password",
      category: "Personal",
    });

    const exported = await managerA.exportBackup(
      "shared-backup-password",
      "shared-backup-password",
    );
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;
    const rawBackup = JSON.stringify(exported.backup);

    const storageB = createMemoryVaultStorage();
    const managerB = new VaultSessionManager({
      storage: storageB,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });
    await managerB.initialize();
    await managerB.createVault("vault-b-master-password", "vault-b-master-password", true);
    await managerB.addEntry({
      title: "Existing Local Entry",
      username: "local@example.com",
      password: "local-entry-password",
      category: "Work",
    });

    const merged = await managerB.restoreFromBackup(
      rawBackup,
      "shared-backup-password",
      "merge",
    );
    expect(merged).toEqual({ ok: true, restoredCount: 1 });
    expect(managerB.getSnapshot().entries.map((e) => e.title).sort()).toEqual([
      "Entry From Backup",
      "Existing Local Entry",
    ]);

    const replaced = await managerB.restoreFromBackup(
      rawBackup,
      "shared-backup-password",
      "replace",
    );
    expect(replaced).toEqual({ ok: true, restoredCount: 1 });
    expect(managerB.getSnapshot().entries.map((e) => e.title)).toEqual([
      "Entry From Backup",
    ]);

    managerA.dispose();
    managerB.dispose();
  });

  it("rejects corrupted JSON, unsupported versions, checksum mismatches, and wrong passwords without harming active vault", async () => {
    const storage = createMemoryVaultStorage();
    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager.initialize();
    await manager.createVault("active-master-password", "active-master-password", true);
    await manager.addEntry({
      title: "Keep Safe Entry",
      username: "owner@example.com",
      password: "keep-safe-password",
      category: "Finance",
    });

    const exported = await manager.exportBackup(
      "correct-backup-password",
      "correct-backup-password",
    );
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;

    const recordBefore = await storage.readEncrypted();

    // 1. Malformed JSON.
    const badJson = await manager.restoreFromBackup(
      "{corrupted",
      "correct-backup-password",
      "replace",
    );
    expect(badJson.ok).toBe(false);

    // 2. Unsupported version.
    const badVersion = await manager.restoreFromBackup(
      JSON.stringify({ ...exported.backup, version: 2 }),
      "correct-backup-password",
      "replace",
    );
    expect(badVersion.ok).toBe(false);
    if (!badVersion.ok) {
      expect(badVersion.error).toMatch(/unsupported backup format version/i);
    }

    // 3. Extra unexpected property rejected by strict Zod schema.
    const extraField = await manager.restoreFromBackup(
      JSON.stringify({ ...exported.backup, plaintextLeak: true }),
      "correct-backup-password",
      "replace",
    );
    expect(extraField.ok).toBe(false);

    // 4. Downgraded KDF parameters rejected with explicit KdfDowngradeError message.
    const downgradedKdf = await manager.restoreFromBackup(
      JSON.stringify({
        ...exported.backup,
        envelope: {
          ...exported.backup.envelope,
          kdfParams: { memoryKiB: 4_096, iterations: 1, parallelism: 1 },
        },
      }),
      "correct-backup-password",
      "replace",
    );
    expect(downgradedKdf.ok).toBe(false);
    if (!downgradedKdf.ok) {
      expect(downgradedKdf.error).toMatch(/KDF downgrade rejected/i);
    }

    // 5. Tampered checksum rejected before decryption.
    const tamperedChecksum = await manager.restoreFromBackup(
      JSON.stringify({
        ...exported.backup,
        envelopeSha256: "f".repeat(64),
      }),
      "correct-backup-password",
      "replace",
    );
    expect(tamperedChecksum.ok).toBe(false);
    if (!tamperedChecksum.ok) {
      expect(tamperedChecksum.error).toMatch(/checksum mismatch/i);
    }

    // 5. Wrong password while unlocked leaves active vault completely intact.
    const wrongPwUnlocked = await manager.restoreFromBackup(
      JSON.stringify(exported.backup),
      "wrong-backup-password",
      "replace",
    );
    expect(wrongPwUnlocked.ok).toBe(false);
    expect(manager.getSnapshot().status).toBe("unlocked");
    expect(manager.getSnapshot().entryCount).toBe(1);
    expect(await storage.readEncrypted()).toEqual(recordBefore);

    // 6. Wrong password while locked leaves stored encrypted vault intact and unlockable.
    manager.lock("manual");
    const wrongPwLocked = await manager.restoreFromBackup(
      JSON.stringify(exported.backup),
      "wrong-backup-password",
      "replace",
    );
    expect(wrongPwLocked.ok).toBe(false);
    expect(manager.getSnapshot().status).toBe("locked");
    expect(await storage.readEncrypted()).toEqual(recordBefore);
    expect(await manager.unlockVault("active-master-password")).toBe(true);
    expect(manager.getSnapshot().entries[0]?.title).toBe("Keep Safe Entry");

    manager.dispose();
  });
});
