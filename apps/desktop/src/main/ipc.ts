import { app, ipcMain, type IpcMainInvokeEvent } from "electron";
import {
  DESKTOP_IPC_CHANNELS,
  desktopAppInfoSchema,
  localVaultRecordSchema,
  type DesktopAppInfo,
  type LocalVaultRecord,
} from "@vaultzero/shared";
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

export function registerIpcHandlers(
  allowedOrigin: string,
  vaultStorage: LocalVaultStorage,
): void {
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
}
