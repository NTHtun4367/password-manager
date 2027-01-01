import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  BACKUP_FILE_EXTENSION,
  encryptedBackupSchema,
} from "@vaultzero/shared";

export const MAX_BACKUP_FILE_BYTES = 24 * 1024 * 1024; // 24 MiB ceiling
const DEFAULT_BACKUP_FILE_NAME = `vaultzero-backup${BACKUP_FILE_EXTENSION}`;

export function sanitizeBackupFileName(rawName: string | undefined): string {
  if (!rawName) {
    return DEFAULT_BACKUP_FILE_NAME;
  }
  const base = path
    .basename(rawName)
    .replace(/[^a-zA-Z0-9._-]/g, "-")
    .replace(/\.{2,}/g, "-");
  if (!base || base === "." || base === "..") {
    return DEFAULT_BACKUP_FILE_NAME;
  }
  const normalized = base.toLowerCase().endsWith(BACKUP_FILE_EXTENSION)
    ? base
    : `${base.replace(/\.json$/i, "")}${BACKUP_FILE_EXTENSION}`;
  return normalized.slice(0, 128);
}

export function ensureBackupExtension(filePath: string): string {
  return filePath.toLowerCase().endsWith(BACKUP_FILE_EXTENSION)
    ? filePath
    : `${filePath}${BACKUP_FILE_EXTENSION}`;
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "ENOENT"
  );
}

async function assertNotSymlink(filePath: string): Promise<void> {
  try {
    const stats = await fs.lstat(filePath);
    if (stats.isSymbolicLink()) {
      throw new Error("Refusing to access symlinked backup file.");
    }
    if (!stats.isFile()) {
      throw new Error("Backup path is not a regular file.");
    }
  } catch (error) {
    if (isEnoent(error)) {
      return;
    }
    throw error;
  }
}

/**
 * Validates and atomically writes an EncryptedBackup JSON file.
 * Refuses symlinks, unvalidated/plaintext payloads, and oversized exports.
 */
export async function writeEncryptedBackupFile(
  targetPath: string,
  rawBackup: unknown,
): Promise<string> {
  const validated = encryptedBackupSchema.safeParse(rawBackup);
  if (!validated.success) {
    throw new Error("Refusing to export invalid encrypted backup payload.");
  }

  const finalPath = ensureBackupExtension(path.resolve(targetPath));
  const serialized = JSON.stringify(validated.data, null, 2);
  const bytes = Buffer.from(serialized, "utf8");
  if (bytes.byteLength > MAX_BACKUP_FILE_BYTES) {
    throw new Error("Encrypted backup exceeds maximum allowed file size.");
  }

  const dir = path.dirname(finalPath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await assertNotSymlink(finalPath);

  const tempPath = path.join(dir, `.vaultzero-backup-${randomUUID()}.tmp`);
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(tempPath, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await fs.rename(tempPath, finalPath);
    return path.basename(finalPath);
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => undefined);
    }
    await fs.rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

/**
 * Safely reads a user-selected backup file as bounded UTF-8 text without
 * following symlinks. Parsing and strict schema/crypto checks occur downstream.
 */
export async function readBackupFileRaw(
  targetPath: string,
): Promise<{ fileName: string; rawJson: string }> {
  const resolved = path.resolve(targetPath);
  const stats = await fs.lstat(resolved);
  if (stats.isSymbolicLink()) {
    throw new Error("Refusing to read symlinked backup file.");
  }
  if (!stats.isFile()) {
    throw new Error("Selected backup path is not a regular file.");
  }
  if (stats.size === 0) {
    throw new Error("Selected backup file is empty.");
  }
  if (stats.size > MAX_BACKUP_FILE_BYTES) {
    throw new Error("Selected backup file exceeds maximum allowed size.");
  }

  const rawJson = await fs.readFile(resolved, "utf8");
  return {
    fileName: path.basename(resolved),
    rawJson,
  };
}
