import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { loadDesktopConfig } from "../src/main/config.js";
import {
  PACKAGED_APP_ORIGIN,
  buildContentSecurityPolicy,
  extractInlineScriptHashes,
  hardenWebContents,
  isAllowedOrigin,
  isBlockedDevToolsShortcut,
  isSafeExternalUrl,
  resolveStaticAssetPath,
} from "../src/main/security.js";

describe("Electron security hardening", () => {
  it("enforces strict CSP with no unsafe-inline scripts and no remote untrusted origins", () => {
    const prodCsp = buildContentSecurityPolicy({
      allowedOrigin: PACKAGED_APP_ORIGIN,
      isDevelopment: false,
    });
    expect(prodCsp).toContain("default-src 'self'");
    expect(prodCsp).toContain("script-src 'self'");
    expect(prodCsp).not.toMatch(/script-src[^;]*'unsafe-inline'/);
    expect(prodCsp).not.toMatch(/script-src[^;]*'unsafe-eval'/);
    expect(prodCsp).toContain("object-src 'none'");
    expect(prodCsp).toContain("frame-ancestors 'none'");
    expect(prodCsp).toContain("base-uri 'self'");
    expect(prodCsp).toContain("form-action 'self'");
    expect(prodCsp).not.toContain("https://*");

    const withApi = buildContentSecurityPolicy({
      allowedOrigin: PACKAGED_APP_ORIGIN,
      isDevelopment: false,
      apiOrigin: "https://sync.example.com",
    });
    expect(withApi).toContain("connect-src 'self' app://vaultzero https://sync.example.com");

    const hashes = extractInlineScriptHashes(
      '<script src="/app.js"></script><script>self.__next_f.push([1,"ok"])</script>',
    );
    expect(hashes.length).toBe(1);
    expect(hashes[0]).toMatch(/^'sha256-[A-Za-z0-9+/=]+'$/);
    const withHashes = buildContentSecurityPolicy({
      allowedOrigin: PACKAGED_APP_ORIGIN,
      isDevelopment: false,
      scriptHashes: hashes,
    });
    expect(withHashes).toContain(hashes[0]!);
    expect(withHashes).not.toMatch(/script-src[^;]*'unsafe-inline'/);
  });

  it("validates external URLs strictly before shell.openExternal", () => {
    expect(isSafeExternalUrl("https://github.com/login")).toBe(true);
    expect(isSafeExternalUrl("http://example.com")).toBe(true);
    expect(isSafeExternalUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeExternalUrl("file:///C:/Windows/System32/cmd.exe")).toBe(false);
    expect(isSafeExternalUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeExternalUrl("smb://evil.example/share")).toBe(false);
    expect(isSafeExternalUrl("ms-msdt:/id")).toBe(false);
    expect(isSafeExternalUrl("https://user:pass@example.com")).toBe(false);
    expect(isSafeExternalUrl("not-a-url")).toBe(false);
  });

  it("blocks external navigation, redirects, and popups while routing safe links externally", () => {
    const handlers = new Map<string, (...args: unknown[]) => void>();
    let windowOpenHandler: ((details: { url: string }) => { action: string }) | undefined;

    const fakeContents = {
      setWindowOpenHandler: (fn: (details: { url: string }) => { action: string }) => {
        windowOpenHandler = fn;
      },
      on: (event: string, fn: (...args: unknown[]) => void) => {
        handlers.set(event, fn);
      },
    };
    const openExternal = vi.fn();

    hardenWebContents(fakeContents as never, "http://127.0.0.1:3000", openExternal);

    // Safe external popup denied inside BrowserWindow, routed to openExternal.
    expect(windowOpenHandler?.({ url: "https://github.com" })).toEqual({
      action: "deny",
    });
    expect(openExternal).toHaveBeenCalledWith("https://github.com");

    // Dangerous external popup denied AND never passed to openExternal.
    openExternal.mockClear();
    expect(windowOpenHandler?.({ url: "file:///etc/passwd" })).toEqual({
      action: "deny",
    });
    expect(openExternal).not.toHaveBeenCalled();

    // External navigation prevented.
    const preventDefault = vi.fn();
    handlers.get("will-navigate")?.({ preventDefault }, "https://evil.example");
    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(openExternal).toHaveBeenCalledWith("https://evil.example");

    // Same-origin navigation allowed.
    preventDefault.mockClear();
    openExternal.mockClear();
    handlers.get("will-navigate")?.({ preventDefault }, "http://127.0.0.1:3000/vault");
    expect(preventDefault).not.toHaveBeenCalled();
    expect(openExternal).not.toHaveBeenCalled();

    // Webview attachment always prevented.
    preventDefault.mockClear();
    handlers.get("will-attach-webview")?.({ preventDefault });
    expect(preventDefault).toHaveBeenCalledTimes(1);
  });

  it("prevents path traversal when resolving packaged app:// static assets", () => {
    const webRoot = path.resolve("C:/app/resources/web");
    expect(resolveStaticAssetPath(webRoot, "app://vaultzero/")).toBe(
      path.join(webRoot, "index.html"),
    );
    expect(
      resolveStaticAssetPath(webRoot, "app://vaultzero/_next/static/chunk.js"),
    ).toBe(path.join(webRoot, "_next", "static", "chunk.js"));
    // WHATWG URL normalizes unencoded /../../ to root-relative inside webRoot, never escaping.
    const normalized = resolveStaticAssetPath(
      webRoot,
      "app://vaultzero/../../Windows/win.ini",
    );
    expect(normalized).toBe(path.join(webRoot, "Windows", "win.ini"));
    expect(normalized?.startsWith(webRoot)).toBe(true);
    // Encoded traversal and Windows backslash traversal are strictly rejected.
    expect(
      resolveStaticAssetPath(webRoot, "app://vaultzero/%2e%2e/%2e%2e/secret"),
    ).toBeNull();
    expect(
      resolveStaticAssetPath(webRoot, "app://vaultzero/..%5c..%5cWindows%5cwin.ini"),
    ).toBeNull();
    expect(resolveStaticAssetPath(webRoot, "app://evil/index.html")).toBeNull();
    expect(isAllowedOrigin("app://vaultzero/index.html", PACKAGED_APP_ORIGIN)).toBe(
      true,
    );
  });

  it("defaults packaged builds to app://vaultzero and rejects unsafe DESKTOP_WEB_URL", () => {
    const originalUrl = process.env["DESKTOP_WEB_URL"];
    delete process.env["DESKTOP_WEB_URL"];
    try {
      const packaged = loadDesktopConfig(true);
      expect(packaged.webUrl).toBe("app://vaultzero/");
      expect(packaged.usePackagedProtocol).toBe(true);
      expect(packaged.isDevelopment).toBe(false);

      process.env["DESKTOP_WEB_URL"] = "http://example.com";
      expect(() => loadDesktopConfig(true)).toThrow();
    } finally {
      if (originalUrl !== undefined) {
        process.env["DESKTOP_WEB_URL"] = originalUrl;
      } else {
        delete process.env["DESKTOP_WEB_URL"];
      }
    }
  });

  it("blocks DevTools shortcuts, context menus, and DevTools opening in packaged builds", () => {
    expect(isBlockedDevToolsShortcut({ key: "F12" })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "f12" })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "I", control: true, shift: true })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "j", control: true, shift: true })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "c", control: true, shift: true })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "i", meta: true, alt: true })).toBe(true);
    expect(isBlockedDevToolsShortcut({ key: "c", control: true, shift: false })).toBe(false);
    expect(isBlockedDevToolsShortcut({ key: "r", control: true })).toBe(false);

    // Development mode does not lock down DevTools shortcuts or context menu.
    const devHandlers = new Map<string, (...args: unknown[]) => void>();
    hardenWebContents(
      {
        setWindowOpenHandler: () => undefined,
        on: (event: string, fn: (...args: unknown[]) => void) => {
          devHandlers.set(event, fn);
        },
        closeDevTools: vi.fn(),
      } as never,
      "http://127.0.0.1:3000",
      undefined,
      { isPackaged: false },
    );
    expect(devHandlers.has("before-input-event")).toBe(false);
    expect(devHandlers.has("context-menu")).toBe(false);

    // Packaged production mode blocks DevTools shortcuts, context menus, and devtools-opened.
    const prodHandlers = new Map<string, (...args: unknown[]) => void>();
    const closeDevTools = vi.fn();
    hardenWebContents(
      {
        setWindowOpenHandler: () => undefined,
        on: (event: string, fn: (...args: unknown[]) => void) => {
          prodHandlers.set(event, fn);
        },
        closeDevTools,
      } as never,
      PACKAGED_APP_ORIGIN,
      undefined,
      { isPackaged: true },
    );

    const preventF12 = vi.fn();
    prodHandlers.get("before-input-event")?.({ preventDefault: preventF12 }, { key: "F12" });
    expect(preventF12).toHaveBeenCalledTimes(1);

    const preventCtrlShiftI = vi.fn();
    prodHandlers.get("before-input-event")?.(
      { preventDefault: preventCtrlShiftI },
      { key: "I", control: true, shift: true },
    );
    expect(preventCtrlShiftI).toHaveBeenCalledTimes(1);

    const preventCmdOptI = vi.fn();
    prodHandlers.get("before-input-event")?.(
      { preventDefault: preventCmdOptI },
      { key: "i", meta: true, alt: true },
    );
    expect(preventCmdOptI).toHaveBeenCalledTimes(1);

    const preventCopy = vi.fn();
    prodHandlers.get("before-input-event")?.(
      { preventDefault: preventCopy },
      { key: "c", control: true },
    );
    expect(preventCopy).not.toHaveBeenCalled();

    const preventContext = vi.fn();
    prodHandlers.get("context-menu")?.({ preventDefault: preventContext });
    expect(preventContext).toHaveBeenCalledTimes(1);

    prodHandlers.get("devtools-opened")?.();
    expect(closeDevTools).toHaveBeenCalledTimes(1);
  });
});
