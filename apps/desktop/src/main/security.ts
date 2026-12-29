import type { BrowserWindow, Session, WebContents } from "electron";

export function isAllowedOrigin(urlString: string, allowedOrigin: string): boolean {
  try {
    return new URL(urlString).origin === allowedOrigin;
  } catch {
    return false;
  }
}

export function applySessionSecurityPolicies(targetSession: Session): void {
  // Deny all browser permission requests (camera, mic, notifications, geolocation, etc.)
  // until an explicit per-feature security review approves one.
  targetSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });

  targetSession.setPermissionCheckHandler(() => false);
}

export function hardenWebContents(contents: WebContents, allowedOrigin: string): void {
  contents.setWindowOpenHandler(() => ({ action: "deny" }));

  contents.on("will-navigate", (event, targetUrl) => {
    if (!isAllowedOrigin(targetUrl, allowedOrigin)) {
      event.preventDefault();
    }
  });

  contents.on("will-attach-webview", (event) => {
    event.preventDefault();
  });
}

export function registerGlobalWindowHardening(window: BrowserWindow, allowedOrigin: string): void {
  hardenWebContents(window.webContents, allowedOrigin);
}
