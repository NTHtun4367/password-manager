import { createHash, timingSafeEqual } from "node:crypto";
import {
  app,
  clipboard,
  dialog,
  ipcMain,
  type BrowserWindow,
  type IpcMainInvokeEvent,
} from "electron";
import {
  DESKTOP_IPC_CHANNELS,
  VAULT_LIMITS,
  desktopAppInfoSchema,
  encryptedBackupSchema,
  localVaultRecordSchema,
  type BackupOpenResult,
  type BackupSaveResult,
  type DesktopAppInfo,
  type LocalVaultRecord,
} from "@vaultzero/shared";
import {
  readBackupFileRaw,
  sanitizeBackupFileName,
  writeEncryptedBackupFile,
} from "./backup-files.js";
import { isAllowedOrigin } from "./security.js";
import type { LocalVaultStorage } from "./vault-storage.js";

function assertTrustedIpcSender(event: IpcMainInvokeEvent, allowedOrigin: string): void {
  const frameUrl = event.senderFrame?.url;
  if (!frameUrl || !isAllowedOrigin(frameUrl, allowedOrigin)) {
    throw new Error("Blocked IPC call from untrusted renderer origin.");
  }
}

function getValidatedPlatform(): DesktopAppInfo["platform"] {
  if (process.platform === "win32" || process.platform === "darwin" || process.platform === "linux") {
    return process.platform;
  }
  throw new Error(`Unsupported desktop platform: ${process.platform}`);
}

function hashSecretForComparison(text: string): Buffer {
  return createHash("sha256").update(text, "utf8").digest();
}

export function registerIpcHandlers(
  allowedOrigin: string,
  vaultStorage: LocalVaultStorage,
  getMainWindow: () => BrowserWindow | null = () => null,
): void {
  // Store only a SHA-256 digest of the last secret copied via IPC so the main
  // process never retains plaintext secrets and never wipes unrelated clipboard data.
  let lastCopiedDigest: Buffer | null = null;

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.getAppInfo);
  ipcMain.handle(DESKTOP_IPC_CHANNELS.getAppInfo, (event) => {
    assertTrustedIpcSender(event, allowedOrigin);

    return desktopAppInfoSchema.parse({
      name: app.getName(),
      version: app.getVersion(),
      platform: getValidatedPlatform(),
      electronVersion: process.versions.electron,
      isPackaged: app.isPackaged,
    });
  });

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.ping);
  ipcMain.handle(DESKTOP_IPC_CHANNELS.ping, (event): "pong" => {
    assertTrustedIpcSender(event, allowedOrigin);
    return "pong";
  });

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.vaultExists);
  ipcMain.handle(DESKTOP_IPC_CHANNELS.vaultExists, async (event): Promise<boolean> => {
    assertTrustedIpcSender(event, allowedOrigin);
    return vaultStorage.exists();
  });

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.vaultReadEncrypted);
  ipcMain.handle(
    DESKTOP_IPC_CHANNELS.vaultReadEncrypted,
    async (event): Promise<LocalVaultRecord | null> => {
      assertTrustedIpcSender(event, allowedOrigin);
      return vaultStorage.readEncrypted();
    },
  );

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.vaultWriteEncrypted);
  ipcMain.handle(
    DESKTOP_IPC_CHANNELS.vaultWriteEncrypted,
    async (event, rawRecord: unknown): Promise<void> => {
      assertTrustedIpcSender(event, allowedOrigin);
      const parsed = localVaultRecordSchema.safeParse(rawRecord);
      if (!parsed.success) {
        throw new Error("Invalid encrypted vault record payload.");
      }
      await vaultStorage.writeEncrypted(parsed.data);
    },
  );

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.clipboardCopySecret);
  ipcMain.handle(
    DESKTOP_IPC_CHANNELS.clipboardCopySecret,
    (event, rawText: unknown): void => {
      assertTrustedIpcSender(event, allowedOrigin);
      if (
        typeof rawText !== "string" ||
        rawText.length === 0 ||
        rawText.length > VAULT_LIMITS.maxPasswordLength
      ) {
        throw new Error("Invalid clipboard secret payload.");
      }
      clipboard.writeText(rawText);
      lastCopiedDigest = hashSecretForComparison(rawText);
    },
  );

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.clipboardClearIfMatches);
  ipcMain.handle(DESKTOP_IPC_CHANNELS.clipboardClearIfMatches, async (event): Promise<void> => {
    assertTrustedIpcSender(event, allowedOrigin);
    if (!lastCopiedDigest) {
      return;
    }
    const currentText = await clipboard.readText();
    const currentDigest = hashSecretForComparison(currentText);
    if (
      currentDigest.byteLength === lastCopiedDigest.byteLength &&
      timingSafeEqual(currentDigest, lastCopiedDigest)
    ) {
      await clipboard.clear();
    }
    lastCopiedDigest.fill(0);
    lastCopiedDigest = null;
  });

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.backupSave);
  ipcMain.handle(
    DESKTOP_IPC_CHANNELS.backupSave,
    async (
      event,
      rawBackup: unknown,
      suggestedFileName: unknown,
    ): Promise<BackupSaveResult> => {
      assertTrustedIpcSender(event, allowedOrigin);

      const parsed = encryptedBackupSchema.safeParse(rawBackup);
      if (!parsed.success) {
        throw new Error("Refusing to save invalid encrypted backup payload.");
      }

      const defaultPath = sanitizeBackupFileName(
        typeof suggestedFileName === "string" ? suggestedFileName : undefined,
      );
      const parent = getMainWindow();
      const dialogOptions = {
        title: "Export Encrypted Vault Backup",
        defaultPath,
        filters: [
          { name: "VaultZero Encrypted Backup", extensions: ["pmvault.json", "json"] },
        ],
      };
      const result = parent
        ? await dialog.showSaveDialog(parent, dialogOptions)
        : await dialog.showSaveDialog(dialogOptions);

      if (result.canceled || !result.filePath) {
        return { canceled: true };
      }

      const savedFileName = await writeEncryptedBackupFile(result.filePath, parsed.data);
      return { canceled: false, fileName: savedFileName };
    },
  );

  ipcMain.removeHandler(DESKTOP_IPC_CHANNELS.backupOpen);
  ipcMain.handle(
    DESKTOP_IPC_CHANNELS.backupOpen,
    async (event): Promise<BackupOpenResult> => {
      assertTrustedIpcSender(event, allowedOrigin);

      const parent = getMainWindow();
      const dialogOptions = {
        title: "Import Encrypted Vault Backup",
        properties: ["openFile" as const],
        filters: [
          { name: "VaultZero Encrypted Backup", extensions: ["json"] },
        ],
      };
      const result = parent
        ? await dialog.showOpenDialog(parent, dialogOptions)
        : await dialog.showOpenDialog(dialogOptions);

      const selectedPath = result.filePaths[0];
      if (result.canceled || !selectedPath) {
        return { canceled: true };
      }

      const { fileName, rawJson } = await readBackupFileRaw(selectedPath);
      return { canceled: false, fileName, rawJson };
    },
  );
}
