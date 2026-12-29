import { z } from "zod";

/**
 * Explicit allowlist of IPC channels exposed between Electron main and preload.
 * Add new channels here only after reviewing sender-origin validation and
 * least-privilege requirements.
 */
export const DESKTOP_IPC_CHANNELS = {
  getAppInfo: "vaultzero:get-app-info",
  ping: "vaultzero:ping",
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

export interface DesktopBridge {
  getAppInfo: () => Promise<DesktopAppInfo>;
  ping: () => Promise<"pong">;
}
