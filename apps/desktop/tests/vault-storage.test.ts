import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ARGON2ID_DEFAULTS,
  CRYPTO_VERSION,
  LOCAL_VAULT_FORMAT,
  type LocalVaultRecord,
} from "@vaultzero/shared";
import { createLocalVaultStorage } from "../src/main/vault-storage.js";

function encodeFakeBytes(byteLength: number, fillByte: number): string {
  return Buffer.alloc(byteLength, fillByte).toString("base64url");
}

function makeRecord(revision: number, fillByte = 0xaa): LocalVaultRecord {
  return {
    format: LOCAL_VAULT_FORMAT,
    version: CRYPTO_VERSION,
    accountId: "local-550e8400-e29b-41d4-a716-446655440000",
    vaultId: "vault-660e8400-e29b-41d4-a716-446655440001",
    revision,
    updatedAt: "2026-12-29T16:30:00.000Z",
    envelope: {
      version: CRYPTO_VERSION,
      kdf: "argon2id",
      kdfParams: { ...ARGON2ID_DEFAULTS },
      salt: encodeFakeBytes(32, 0x11),
      cipher: "aes-256-gcm",
      nonce: encodeFakeBytes(12, revision & 0xff),
      ciphertext: encodeFakeBytes(48, fillByte),
      tag: encodeFakeBytes(16, 0x22),
    },
  };
}

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "vaultzero-desktop-test-"));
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

describe("createLocalVaultStorage", () => {
  it("reports missing vault cleanly and returns null on read", async () => {
    const dir = await makeTempDir();
    const storage = createLocalVaultStorage(dir);

    expect(await storage.exists()).toBe(false);
    expect(await storage.readEncrypted()).toBeNull();
  });

  it("writes and overwrites atomically with no leftover temp files", async () => {
    const dir = await makeTempDir();
    const storage = createLocalVaultStorage(dir);

    const recordV1 = makeRecord(1, 0xaa);
    await storage.writeEncrypted(recordV1);

    expect(await storage.exists()).toBe(true);
    expect(await storage.readEncrypted()).toEqual(recordV1);

    const recordV2 = makeRecord(2, 0xbb);
    await storage.writeEncrypted(recordV2);
    expect(await storage.readEncrypted()).toEqual(recordV2);

    const entries = await fs.readdir(dir);
    expect(entries).toEqual(["vault.enc.json"]);
  });

  it("serializes concurrent writes without corruption or temp leaks", async () => {
    const dir = await makeTempDir();
    const storage = createLocalVaultStorage(dir);

    await Promise.all([
      storage.writeEncrypted(makeRecord(1, 0x01)),
      storage.writeEncrypted(makeRecord(2, 0x02)),
      storage.writeEncrypted(makeRecord(3, 0x03)),
      storage.writeEncrypted(makeRecord(4, 0x04)),
    ]);

    const finalRecord = await storage.readEncrypted();
    expect(finalRecord?.revision).toBe(4);
    expect(await fs.readdir(dir)).toEqual(["vault.enc.json"]);
  });

  it("rejects invalid payloads before modifying an existing valid vault", async () => {
    const dir = await makeTempDir();
    const storage = createLocalVaultStorage(dir);

    const valid = makeRecord(1, 0xaa);
    await storage.writeEncrypted(valid);

    await expect(
      storage.writeEncrypted({ ...valid, extraPlaintext: "secret-password" }),
    ).rejects.toThrow("invalid encrypted vault record");

    expect(await storage.readEncrypted()).toEqual(valid);
    expect(await fs.readdir(dir)).toEqual(["vault.enc.json"]);
  });

  it("rejects corrupted JSON and invalid schemas on read", async () => {
    const dir = await makeTempDir();
    const storage = createLocalVaultStorage(dir);

    await fs.writeFile(storage.filePath, "{not-json", "utf8");
    await expect(storage.readEncrypted()).rejects.toThrow("malformed JSON");

    await fs.writeFile(storage.filePath, JSON.stringify({ password: "leak" }), "utf8");
    await expect(storage.readEncrypted()).rejects.toThrow("schema validation");
  });

  it("refuses symlinked vault files when OS permits symlink creation", async () => {
    const dir = await makeTempDir();
    const targetFile = path.join(dir, "target.json");
    await fs.writeFile(targetFile, JSON.stringify(makeRecord(1)), "utf8");

    const storage = createLocalVaultStorage(dir);
    try {
      await fs.symlink(targetFile, storage.filePath);
    } catch (error) {
      // Unprivileged Windows environments may disallow symlinks without Developer Mode.
      const code =
        typeof error === "object" && error !== null && "code" in error
          ? error.code
          : undefined;
      if (code === "EPERM" || code === "EACCES") {
        return;
      }
      throw error;
    }

    await expect(storage.exists()).rejects.toThrow("symlinked vault file");
    await expect(storage.readEncrypted()).rejects.toThrow("symlinked vault file");
    await expect(storage.writeEncrypted(makeRecord(2))).rejects.toThrow(
      "symlinked vault file",
    );
  });
});
