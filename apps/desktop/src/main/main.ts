import { existsSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import {
  BrowserWindow,
  Menu,
  app,
  powerMonitor,
  protocol,
  session,
  shell,
} from "electron";
import { DESKTOP_IPC_CHANNELS, type SystemLockReason } from "@vaultzero/shared";
import { loadDesktopConfig } from "./config.js";
import { registerIpcHandlers } from "./ipc.js";
import {
  PACKAGED_APP_SCHEME,
  applySessionSecurityPolicies,
  extractInlineScriptHashes,
  isAllowedOrigin,
  isSafeExternalUrl,
  registerGlobalWindowHardening,
  resolveStaticAssetPath,
} from "./security.js";
import { createLocalVaultStorage } from "./vault-storage.js";

// Register the packaged app:// scheme as privileged before app readiness.
protocol.registerSchemesAsPrivileged([
  {
    scheme: PACKAGED_APP_SCHEME,
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: false,
    },
  },
]);

// Disable Electron/Chromium crash reporting and minidump generation before app readiness
// so decrypted vault material in memory is never written to disk on crash.
// (crashReporter.start is intentionally never called.)
app.commandLine.appendSwitch("disable-crash-reporter");
app.commandLine.appendSwitch("disable-breakpad");
app.commandLine.appendSwitch("disable-in-process-stack-traces");

// Enforce OS-level Chromium sandboxing before app readiness.
app.enableSandbox();

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
}

let mainWindow: BrowserWindow | null = null;
let protocolRegistered = false;

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

function registerPackagedAppProtocol(webRoot: string): void {
  if (protocolRegistered) {
    return;
  }
  protocolRegistered = true;

  protocol.handle(PACKAGED_APP_SCHEME, async (request) => {
    const assetPath = resolveStaticAssetPath(webRoot, request.url);
    if (!assetPath) {
      return new Response("Forbidden", { status: 403 });
    }

    try {
      const data = await fs.readFile(assetPath);
      const ext = path.extname(assetPath).toLowerCase();
      const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
      return new Response(new Uint8Array(data), {
        status: 200,
        headers: {
          "Content-Type": contentType,
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch {
      return new Response("Not Found", { status: 404 });
    }
  });
}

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

async function loadPackagedScriptHashes(webRoot: string): Promise<string[]> {
  try {
    const html = await fs.readFile(path.join(webRoot, "index.html"), "utf8");
    return extractInlineScriptHashes(html);
  } catch {
    return [];
  }
}

function resolveWindowIconPath(): string | undefined {
  const iconFile = process.platform === "win32" ? "icon.ico" : "icon.png";
  const candidate = app.isPackaged
    ? path.join(process.resourcesPath, "build", iconFile)
    : path.resolve(__dirname, "../../build", iconFile);
  return existsSync(candidate) ? candidate : undefined;
}

async function createMainWindow(): Promise<{ window: BrowserWindow; allowedOrigin: string }> {
  const config = loadDesktopConfig(app.isPackaged);
  const vaultStorage = createLocalVaultStorage(app.getPath("userData"));

  let scriptHashes: string[] | undefined;
  if (config.usePackagedProtocol) {
    const webRoot = app.isPackaged
      ? path.join(process.resourcesPath, "web")
      : path.resolve(__dirname, "../../web/out");
    registerPackagedAppProtocol(webRoot);
    scriptHashes = await loadPackagedScriptHashes(webRoot);
  }

  applySessionSecurityPolicies(session.defaultSession, {
    allowedOrigin: config.allowedOrigin,
    isDevelopment: config.isDevelopment,
    apiOrigin: config.apiOrigin,
    scriptHashes,
  });
  registerIpcHandlers(config.allowedOrigin, vaultStorage, () => mainWindow);

  const windowIconPath = resolveWindowIconPath();
  const window = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 960,
    minHeight: 640,
    show: false,
    title: "VaultZero",
    ...(windowIconPath ? { icon: windowIconPath } : {}),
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

  registerGlobalWindowHardening(
    window,
    config.allowedOrigin,
    async (url) => {
      if (isSafeExternalUrl(url)) {
        await shell.openExternal(url);
      }
    },
    { isPackaged: app.isPackaged },
  );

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

  app.whenReady().then(async () => {
    if (app.isPackaged && process.platform !== "darwin") {
      // Remove default application menu (including View -> Toggle Developer Tools).
      Menu.setApplicationMenu(null);
    }

    const created = await createMainWindow();
    mainWindow = created.window;
    activeAllowedOrigin = created.allowedOrigin;

    powerMonitor.on("suspend", handleSuspend);
    powerMonitor.on("lock-screen", handleLockScreen);

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        void createMainWindow().then((next) => {
          mainWindow = next.window;
          activeAllowedOrigin = next.allowedOrigin;
        });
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
