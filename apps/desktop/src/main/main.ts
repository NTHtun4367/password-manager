import path from "node:path";
import { BrowserWindow, app, powerMonitor, session } from "electron";
import { DESKTOP_IPC_CHANNELS, type SystemLockReason } from "@vaultzero/shared";
import { loadDesktopConfig } from "./config.js";
import { registerIpcHandlers } from "./ipc.js";
import {
  applySessionSecurityPolicies,
  isAllowedOrigin,
  registerGlobalWindowHardening,
} from "./security.js";
import { createLocalVaultStorage } from "./vault-storage.js";

// Enforce OS-level Chromium sandboxing before app readiness.
app.enableSandbox();

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
}

let mainWindow: BrowserWindow | null = null;

function notifySystemLock(allowedOrigin: string, reason: SystemLockReason): void {
  if (!mainWindow || mainWindow.isDestroyed()) {
    return;
  }
  const currentUrl = mainWindow.webContents.getURL();
  if (!isAllowedOrigin(currentUrl, allowedOrigin)) {
    return;
  }
  mainWindow.webContents.send(DESKTOP_IPC_CHANNELS.systemLock, reason);
}

function createMainWindow(): { window: BrowserWindow; allowedOrigin: string } {
  const config = loadDesktopConfig(app.isPackaged);
  const vaultStorage = createLocalVaultStorage(app.getPath("userData"));

  applySessionSecurityPolicies(session.defaultSession);
  registerIpcHandlers(config.allowedOrigin, vaultStorage, () => mainWindow);

  const window = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 960,
    minHeight: 640,
    show: false,
    title: "VaultZero",
    webPreferences: {
      preload: path.join(__dirname, "../preload/index.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      devTools: config.isDevelopment,
    },
  });

  registerGlobalWindowHardening(window, config.allowedOrigin);

  window.once("ready-to-show", () => {
    window.show();
  });

  window.on("closed", () => {
    if (mainWindow === window) {
      mainWindow = null;
    }
  });

  void window.loadURL(config.webUrl);

  return { window, allowedOrigin: config.allowedOrigin };
}

if (hasSingleInstanceLock) {
  let activeAllowedOrigin = "";

  const handleSuspend = () => {
    if (activeAllowedOrigin) {
      notifySystemLock(activeAllowedOrigin, "suspend");
    }
  };
  const handleLockScreen = () => {
    if (activeAllowedOrigin) {
      notifySystemLock(activeAllowedOrigin, "lock-screen");
    }
  };

  app.on("second-instance", () => {
    if (!mainWindow) {
      return;
    }
    if (mainWindow.isMinimized()) {
      mainWindow.restore();
    }
    mainWindow.focus();
  });

  app.whenReady().then(() => {
    const created = createMainWindow();
    mainWindow = created.window;
    activeAllowedOrigin = created.allowedOrigin;

    powerMonitor.on("suspend", handleSuspend);
    powerMonitor.on("lock-screen", handleLockScreen);

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        const next = createMainWindow();
        mainWindow = next.window;
        activeAllowedOrigin = next.allowedOrigin;
      }
    });
  });

  app.on("will-quit", () => {
    powerMonitor.removeListener("suspend", handleSuspend);
    powerMonitor.removeListener("lock-screen", handleLockScreen);
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") {
      app.quit();
    }
  });
}
