import type { DesktopBridge } from "@vaultzero/shared";

declare global {
  interface Window {
    vaultDesktop?: DesktopBridge;
  }
}

export {};
