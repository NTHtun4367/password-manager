import {
  KdfDowngradeError,
  assertEnvelopeMeetsKdfFloor,
  verifyBackupChecksum,
} from "@vaultzero/crypto";
import {
  BACKUP_FILE_EXTENSION,
  CRYPTO_VERSION,
  VAULT_LIMITS,
  encryptedBackupSchema,
  type EncryptedBackup,
  type VaultEntry,
} from "@vaultzero/shared";

export function buildDefaultBackupFilename(date: Date = new Date()): string {
  const isoDay = date.toISOString().slice(0, 10);
  return `vaultzero-backup-${isoDay}${BACKUP_FILE_EXTENSION}`;
}

export type ParseBackupResult =
  | { ok: true; backup: EncryptedBackup }
  | { ok: false; error: string };

/**
 * Strictly parses raw backup JSON text, validates format version and Zod schema,
 * and verifies the canonical SHA-256 envelope checksum before any KDF execution.
 */
export function parseAndValidateBackupJson(rawJson: string): ParseBackupResult {
  if (rawJson.trim().length === 0) {
    return { ok: false, error: "Backup file is empty." };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "Backup file contains malformed JSON." };
  }

  if (typeof parsedJson !== "object" || parsedJson === null) {
    return { ok: false, error: "Backup file is not a valid VaultZero backup object." };
  }

  if ("version" in parsedJson && parsedJson.version !== CRYPTO_VERSION) {
    return {
      ok: false,
      error: `Unsupported backup format version (${String(parsedJson.version)}).`,
    };
  }

  if ("envelope" in parsedJson) {
    try {
      assertEnvelopeMeetsKdfFloor((parsedJson as { envelope: unknown }).envelope);
    } catch (error) {
      if (error instanceof KdfDowngradeError) {
        return { ok: false, error: error.message };
      }
      throw error;
    }
  }

  const validated = encryptedBackupSchema.safeParse(parsedJson);
  if (!validated.success) {
    return {
      ok: false,
      error: "Backup file failed schema validation and appears corrupted.",
    };
  }

  if (!verifyBackupChecksum(validated.data)) {
    return {
      ok: false,
      error:
        "Backup integrity checksum mismatch. The file may be corrupted or tampered with.",
    };
  }

  return { ok: true, backup: validated.data };
}

/**
 * Merges incoming restored entries with existing active vault entries by ID.
 * When both contain the same ID, the entry with the newer updatedAt wins.
 */
export function mergeVaultEntries(
  existing: ReadonlyArray<VaultEntry>,
  incoming: ReadonlyArray<VaultEntry>,
): { ok: true; entries: VaultEntry[] } | { ok: false; error: string } {
  const byId = new Map<string, VaultEntry>();
  for (const entry of existing) {
    byId.set(entry.id, entry);
  }

  for (const entry of incoming) {
    const current = byId.get(entry.id);
    if (!current || entry.updatedAt.localeCompare(current.updatedAt) >= 0) {
      byId.set(entry.id, entry);
    }
  }

  if (byId.size > VAULT_LIMITS.maxEntries) {
    return {
      ok: false,
      error: `Merged vault exceeds the maximum limit of ${VAULT_LIMITS.maxEntries} entries.`,
    };
  }

  return { ok: true, entries: Array.from(byId.values()) };
}

/**
 * Browser download fallback for exporting encrypted `.pmvault.json` backups.
 * Validates against encryptedBackupSchema before generating the downloadable Blob.
 */
export function downloadBackupInBrowser(
  backup: EncryptedBackup,
  fileName: string = buildDefaultBackupFilename(),
): void {
  const validated = encryptedBackupSchema.parse(backup);
  const blob = new Blob([JSON.stringify(validated, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName.toLowerCase().endsWith(BACKUP_FILE_EXTENSION)
    ? fileName
    : `${fileName}${BACKUP_FILE_EXTENSION}`;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
