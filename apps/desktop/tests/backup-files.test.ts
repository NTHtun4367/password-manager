import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ARGON2ID_DEFAULTS,
  BACKUP_FORMAT,
  CRYPTO_VERSION,
  type EncryptedBackup,
} from "@vaultzero/shared";
import {
  readBackupFileRaw,
  sanitizeBackupFileName,
  writeEncryptedBackupFile,
} from "../src/main/backup-files.js";

function makeFakeBackup(): EncryptedBackup {
  return {
    format: BACKUP_FORMAT,
    version: CRYPTO_VERSION,
    createdAt: "2026-12-29T16:30:00.000Z",
    entryCount: 1,
    envelopeSha256: "a".repeat(64),
    envelope: {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams: { ...ARGON2ID_DEFAULTS },
      salt: Buffer.alloc(32, 0x11).toString("base64url"),
      cipher: "aes-256-gcm",
      nonce: Buffer.alloc(12, 0x22).toString("base64url"),
      ciphertext: Buffer.alloc(48, 0x33).toString("base64url"),
      tag: Buffer.alloc(16, 0x44).toString("base64url"),
    },
  };
}

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "vaultzero-backup-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }
});

describe("desktop backup file helpers", () => {
  it("sanitizes suggested filenames and enforces .pmvault.json extension", () => {
    expect(sanitizeBackupFileName("../../evil/backup")).toBe("backup.pmvault.json");
    expect(sanitizeBackupFileName("my-vault.pmvault.json")).toBe("my-vault.pmvault.json");
    expect(sanitizeBackupFileName(undefined)).toBe("vaultzero-backup.pmvault.json");
  });

  it("writes encrypted backups atomically and reads raw UTF-8 back", async () => {
    const dir = await makeTempDir();
    const targetWithoutExt = path.join(dir, "export-2026");
    const backup = makeFakeBackup();

    const savedName = await writeEncryptedBackupFile(targetWithoutExt, backup);
    expect(savedName).toBe("export-2026.pmvault.json");

    const entries = await fs.readdir(dir);
    expect(entries).toEqual(["export-2026.pmvault.json"]);

    const loaded = await readBackupFileRaw(path.join(dir, savedName));
    expect(loaded.fileName).toBe("export-2026.pmvault.json");
    expect(JSON.parse(loaded.rawJson)).toEqual(backup);
  });

  it("refuses invalid plaintext payloads and empty files", async () => {
    const dir = await makeTempDir();
    await expect(
      writeEncryptedBackupFile(path.join(dir, "leak"), {
        entries: [{ password: "plaintext-should-never-write" }],
      }),
    ).rejects.toThrow("invalid encrypted backup payload");
    expect(await fs.readdir(dir)).toEqual([]);

    const emptyFile = path.join(dir, "empty.pmvault.json");
    await fs.writeFile(emptyFile, "", "utf8");
    await expect(readBackupFileRaw(emptyFile)).rejects.toThrow("empty");
  });
});
