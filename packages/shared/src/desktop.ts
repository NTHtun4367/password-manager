import { z } from "zod";
import {
  encryptedVaultEnvelopeSchema,
  type EncryptedBackup,
} from "./schemas/vault.js";

/**
 * Explicit allowlist of IPC channels exposed between Electron main and preload.
 * Add new channels here only after reviewing sender-origin validation and
 * least-privilege requirements.
 */
export const DESKTOP_IPC_CHANNELS = {
  getAppInfo: "vaultzero:get-app-info",
  ping: "vaultzero:ping",
  vaultExists: "vault:exists",
  vaultReadEncrypted: "vault:readEncrypted",
  vaultWriteEncrypted: "vault:writeEncrypted",
  clipboardCopySecret: "vault:clipboardCopySecret",
  clipboardClearIfMatches: "vault:clipboardClearIfMatches",
  backupSave: "vault:backupSave",
  backupOpen: "vault:backupOpen",
  systemLock: "vault:systemLock",
} as const;

export type DesktopIpcChannel =
  (typeof DESKTOP_IPC_CHANNELS)[keyof typeof DESKTOP_IPC_CHANNELS];

export const desktopAppInfoSchema = z.strictObject({
  name: z.string().min(1),
  version: z.string().min(1),
  platform: z.enum(["win32", "darwin", "linux"]),
  electronVersion: z.string().min(1),
  isPackaged: z.boolean(),
});

export type DesktopAppInfo = z.infer<typeof desktopAppInfoSchema>;

export const LOCAL_VAULT_FORMAT = "vaultzero-local-vault" as const;

export const systemLockReasonSchema = z.enum(["suspend", "lock-screen"]);
export type SystemLockReason = z.infer<typeof systemLockReasonSchema>;

const safeLocalIdentifierSchema = z
  .string()
  .min(1)
  .max(128)
  .refine(
    (value) =>
      !/[/\\\0]/.test(value) &&
      !value.includes("..") &&
      value !== "." &&
      !/%2e/i.test(value) &&
      !/%5c/i.test(value),
    { error: "Identifier contains disallowed path traversal characters." },
  );

export const verifiedSyncRevisionSchema = z.strictObject({
  accountId: safeLocalIdentifierSchema,
  revision: z.number().int().min(0).max(0xffff_ffff),
});

export type VerifiedSyncRevision = z.infer<typeof verifiedSyncRevisionSchema>;

/**
 * Strictly validated container persisted locally in Electron app.getPath("userData").
 * Contains ONLY the encrypted envelope and non-secret AAD context metadata.
 * Plaintext vault contents and master passwords must NEVER be stored here.
 */
export const localVaultRecordSchema = z.strictObject({
  format: z.literal(LOCAL_VAULT_FORMAT),
  version: z.literal(1),
  accountId: safeLocalIdentifierSchema,
  vaultId: safeLocalIdentifierSchema,
  revision: z.number().int().min(1).max(0xffff_ffff),
  updatedAt: z.iso.datetime({ offset: false }),
  envelope: encryptedVaultEnvelopeSchema,
  /**
   * Highest server-verified revision observed per accountId. Stored separately
   * from local `revision` so offline local edits never trigger false rollback
   * alerts while server rollbacks (even to revision 0) are caught across restarts.
   */
  verifiedSyncRevisions: z.array(verifiedSyncRevisionSchema).max(32).optional(),
});

export type LocalVaultRecord = z.infer<typeof localVaultRecordSchema>;

export interface DesktopVaultStorageBridge {
  exists: () => Promise<boolean>;
  readEncrypted: () => Promise<LocalVaultRecord | null>;
  writeEncrypted: (record: LocalVaultRecord) => Promise<void>;
}

export interface DesktopClipboardBridge {
  copySecret: (text: string) => Promise<void>;
  clearIfMatches: () => Promise<void>;
}

export const backupSaveResultSchema = z.strictObject({
  canceled: z.boolean(),
  fileName: z.string().min(1).max(255).optional(),
});
export type BackupSaveResult = z.infer<typeof backupSaveResultSchema>;

export const backupOpenResultSchema = z.discriminatedUnion("canceled", [
  z.strictObject({
    canceled: z.literal(true),
  }),
  z.strictObject({
    canceled: z.literal(false),
    fileName: z.string().min(1).max(255),
    rawJson: z.string().min(1),
  }),
]);
export type BackupOpenResult = z.infer<typeof backupOpenResultSchema>;

export interface DesktopBackupBridge {
  saveEncrypted: (
    backup: EncryptedBackup,
    suggestedFileName?: string,
  ) => Promise<BackupSaveResult>;
  openEncrypted: () => Promise<BackupOpenResult>;
}

export interface DesktopBridge {
  getAppInfo: () => Promise<DesktopAppInfo>;
  ping: () => Promise<"pong">;
  vault: DesktopVaultStorageBridge;
  clipboard: DesktopClipboardBridge;
  backup: DesktopBackupBridge;
  onSystemLock: (listener: (reason: SystemLockReason) => void) => () => void;
}
