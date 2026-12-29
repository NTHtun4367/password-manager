import { contextBridge, ipcRenderer } from "electron";
import {
  DESKTOP_IPC_CHANNELS,
  type DesktopAppInfo,
  type DesktopBridge,
} from "@vaultzero/shared";

/**
 * Sandboxed preload bridge.
 * Only minimal, explicitly allowlisted RPC methods are exposed on window.vaultDesktop.
 * Never expose raw ipcRenderer, Node APIs, or arbitrary channel invocation.
 */
const desktopBridge: DesktopBridge = {
  getAppInfo: (): Promise<DesktopAppInfo> =>
    ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.getAppInfo) as Promise<DesktopAppInfo>,
  ping: (): Promise<"pong"> =>
    ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.ping) as Promise<"pong">,
};

contextBridge.exposeInMainWorld("vaultDesktop", Object.freeze(desktopBridge));
