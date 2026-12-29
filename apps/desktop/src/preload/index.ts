import { contextBridge, ipcRenderer, type IpcRendererEvent } from "electron";
import {
  DESKTOP_IPC_CHANNELS,
  VAULT_LIMITS,
  backupOpenResultSchema,
  backupSaveResultSchema,
  desktopAppInfoSchema,
  encryptedBackupSchema,
  localVaultRecordSchema,
  systemLockReasonSchema,
  type BackupOpenResult,
  type BackupSaveResult,
  type DesktopAppInfo,
  type DesktopBridge,
  type EncryptedBackup,
  type LocalVaultRecord,
  type SystemLockReason,
} from "@vaultzero/shared";

/**
 * Sandboxed preload bridge.
 * Only minimal, explicitly allowlisted and Zod-validated RPC methods are exposed
 * on window.vaultDesktop. Never expose raw ipcRenderer, Node APIs, or IpcRendererEvent.
 */
const desktopBridge: DesktopBridge = {
  getAppInfo: async (): Promise<DesktopAppInfo> => {
    const result: unknown = await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.getAppInfo);
    return desktopAppInfoSchema.parse(result);
  },
  ping: async (): Promise<"pong"> => {
    const result: unknown = await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.ping);
    if (result !== "pong") {
      throw new Error("Unexpected ping response from desktop main process.");
    }
    return "pong";
  },
  vault: Object.freeze({
    exists: async (): Promise<boolean> => {
      const result: unknown = await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.vaultExists);
      if (typeof result !== "boolean") {
        throw new Error("Invalid vault:exists response.");
      }
      return result;
    },
    readEncrypted: async (): Promise<LocalVaultRecord | null> => {
      const result: unknown = await ipcRenderer.invoke(
        DESKTOP_IPC_CHANNELS.vaultReadEncrypted,
      );
      if (result === null) {
        return null;
      }
      return localVaultRecordSchema.parse(result);
    },
    writeEncrypted: async (record: LocalVaultRecord): Promise<void> => {
      const validated = localVaultRecordSchema.parse(record);
      await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.vaultWriteEncrypted, validated);
    },
  }),
  clipboard: Object.freeze({
    copySecret: async (text: string): Promise<void> => {
      if (
        typeof text !== "string" ||
        text.length === 0 ||
        text.length > VAULT_LIMITS.maxPasswordLength
      ) {
        throw new Error("Clipboard secret must be a non-empty bounded string.");
      }
      await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.clipboardCopySecret, text);
    },
    clearIfMatches: async (): Promise<void> => {
      await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.clipboardClearIfMatches);
    },
  }),
  backup: Object.freeze({
    saveEncrypted: async (
      backup: EncryptedBackup,
      suggestedFileName?: string,
    ): Promise<BackupSaveResult> => {
      const validated = encryptedBackupSchema.parse(backup);
      const result: unknown = await ipcRenderer.invoke(
        DESKTOP_IPC_CHANNELS.backupSave,
        validated,
        typeof suggestedFileName === "string" ? suggestedFileName : undefined,
      );
      return backupSaveResultSchema.parse(result);
    },
    openEncrypted: async (): Promise<BackupOpenResult> => {
      const result: unknown = await ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.backupOpen);
      return backupOpenResultSchema.parse(result);
    },
  }),
  onSystemLock: (listener: (reason: SystemLockReason) => void): (() => void) => {
    const handler = (_event: IpcRendererEvent, rawReason: unknown) => {
      const parsed = systemLockReasonSchema.safeParse(rawReason);
      if (parsed.success) {
        listener(parsed.data);
      }
    };
    ipcRenderer.on(DESKTOP_IPC_CHANNELS.systemLock, handler);
    return () => {
      ipcRenderer.removeListener(DESKTOP_IPC_CHANNELS.systemLock, handler);
    };
  },
};

contextBridge.exposeInMainWorld("vaultDesktop", Object.freeze(desktopBridge));
