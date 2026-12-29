import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  localVaultRecordSchema,
  type LocalVaultRecord,
} from "@vaultzero/shared";

const VAULT_FILENAME = "vault.enc.json";
const MAX_VAULT_FILE_BYTES = 24 * 1024 * 1024; // 24 MiB ceiling for encrypted JSON record

export interface LocalVaultStorage {
  readonly filePath: string;
  exists: () => Promise<boolean>;
  readEncrypted: () => Promise<LocalVaultRecord | null>;
  writeEncrypted: (rawRecord: unknown) => Promise<void>;
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "ENOENT"
  );
}

/**
 * Atomic encrypted-only vault storage backed by a single fixed file inside
 * Electron's app.getPath("userData") directory.
 *
 * Security invariants:
 * - Fixed filename (zero caller-controlled paths -> no path traversal).
 * - Refuses symlinks on read/write.
 * - Rejects unvalidated or oversized payloads before touching disk.
 * - Writes atomically via exclusive temp file (mode 0600) + fsync + rename.
 * - Never logs vault contents or secret metadata.
 */
export function createLocalVaultStorage(storageDir: string): LocalVaultStorage {
  const resolvedDir = path.resolve(storageDir);
  const vaultFilePath = path.join(resolvedDir, VAULT_FILENAME);
  let writeChain: Promise<void> = Promise.resolve();

  async function assertNotSymlink(filePath: string): Promise<boolean> {
    try {
      const stats = await fs.lstat(filePath);
      if (stats.isSymbolicLink()) {
        throw new Error("Refusing to access symlinked vault file.");
      }
      if (!stats.isFile()) {
        throw new Error("Vault storage path is not a regular file.");
      }
      return true;
    } catch (error) {
      if (isEnoent(error)) {
        return false;
      }
      throw error;
    }
  }

  async function exists(): Promise<boolean> {
    return assertNotSymlink(vaultFilePath);
  }

  async function readEncrypted(): Promise<LocalVaultRecord | null> {
    const present = await assertNotSymlink(vaultFilePath);
    if (!present) {
      return null;
    }

    const stats = await fs.lstat(vaultFilePath);
    if (stats.size > MAX_VAULT_FILE_BYTES) {
      throw new Error("Encrypted vault file exceeds maximum allowed size.");
    }

    const rawText = await fs.readFile(vaultFilePath, "utf8");
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      throw new Error("Encrypted vault file contains malformed JSON.");
    }

    const validated = localVaultRecordSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new Error("Encrypted vault file failed schema validation.");
    }

    return validated.data;
  }

  async function performAtomicWrite(rawRecord: unknown): Promise<void> {
    const validated = localVaultRecordSchema.safeParse(rawRecord);
    if (!validated.success) {
      throw new Error("Refusing to persist invalid encrypted vault record.");
    }

    const serialized = JSON.stringify(validated.data);
    const bytes = Buffer.from(serialized, "utf8");
    if (bytes.byteLength > MAX_VAULT_FILE_BYTES) {
      throw new Error("Encrypted vault record exceeds maximum allowed size.");
    }

    await fs.mkdir(resolvedDir, { recursive: true, mode: 0o700 });
    await assertNotSymlink(vaultFilePath);

    const tempPath = path.join(resolvedDir, `${VAULT_FILENAME}.${randomUUID()}.tmp`);
    let handle: fs.FileHandle | undefined;
    try {
      // Exclusive create ("wx") prevents overwriting an unexpected file/symlink.
      handle = await fs.open(tempPath, "wx", 0o600);
      await handle.writeFile(bytes);
      await handle.sync();
      await handle.close();
      handle = undefined;

      await fs.rename(tempPath, vaultFilePath);
    } catch (error) {
      if (handle) {
        await handle.close().catch(() => undefined);
      }
      await fs.rm(tempPath, { force: true }).catch(() => undefined);
      throw error;
    }
  }

  function writeEncrypted(rawRecord: unknown): Promise<void> {
    const task = writeChain.then(() => performAtomicWrite(rawRecord));
    // Keep queue alive even after a failed write.
    writeChain = task.catch(() => undefined);
    return task;
  }

  return {
    filePath: vaultFilePath,
    exists,
    readEncrypted,
    writeEncrypted,
  };
}
