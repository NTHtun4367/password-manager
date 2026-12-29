import path from "node:path";
import { BrowserWindow, app, session } from "electron";
import { loadDesktopConfig } from "./config.js";
import { registerIpcHandlers } from "./ipc.js";
import {
  applySessionSecurityPolicies,
  registerGlobalWindowHardening,
} from "./security.js";

// Enforce OS-level Chromium sandboxing before app readiness.
app.enableSandbox();

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
}

let mainWindow: BrowserWindow | null = null;

function createMainWindow(): BrowserWindow {
  const config = loadDesktopConfig(app.isPackaged);

  applySessionSecurityPolicies(session.defaultSession);
  registerIpcHandlers(config.allowedOrigin);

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

  return window;
}

if (hasSingleInstanceLock) {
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
    mainWindow = createMainWindow();

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        mainWindow = createMainWindow();
      }
    });
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") {
      app.quit();
    }
  });
}
