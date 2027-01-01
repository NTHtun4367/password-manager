import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  ARGON2ID_DEFAULTS,
  BACKUP_FORMAT,
  CRYPTO_VERSION,
  LOCAL_VAULT_FORMAT,
  backupOpenResultSchema,
  backupSaveResultSchema,
  encryptedBackupSchema,
  localVaultRecordSchema,
} from "@vaultzero/shared";
import { sanitizeBackupFileName } from "../src/main/backup-files.js";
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

  it("fuzzes Zod IPC validators against oversized blobs, invalid JSON, path traversal, and prototype pollution", () => {
    const validRecord = {
      format: LOCAL_VAULT_FORMAT,
      version: CRYPTO_VERSION,
      accountId: "local-550e8400-e29b-41d4-a716-446655440000",
      vaultId: "vault-660e8400-e29b-41d4-a716-446655440001",
      revision: 1,
      updatedAt: "2026-12-30T00:00:00.000Z",
      envelope: {
        version: CRYPTO_VERSION,
        kdf: "argon2id",
        kdfParams: { ...ARGON2ID_DEFAULTS },
        salt: Buffer.alloc(32, 0x11).toString("base64url"),
        cipher: "aes-256-gcm",
        nonce: Buffer.alloc(12, 0x22).toString("base64url"),
        ciphertext: Buffer.alloc(32, 0x33).toString("base64url"),
        tag: Buffer.alloc(16, 0x44).toString("base64url"),
      },
    };
    expect(localVaultRecordSchema.safeParse(validRecord).success).toBe(true);

    // Oversized ciphertext (> 16 MiB decoded) and oversized identifiers rejected.
    const oversizedCiphertext = "A".repeat(Math.ceil(((16 * 1024 * 1024 + 3) * 4) / 3));
    expect(
      localVaultRecordSchema.safeParse({
        ...validRecord,
        envelope: { ...validRecord.envelope, ciphertext: oversizedCiphertext },
      }).success,
    ).toBe(false);
    expect(
      localVaultRecordSchema.safeParse({
        ...validRecord,
        accountId: "a".repeat(129),
      }).success,
    ).toBe(false);

    // Malformed / non-object / invalid JSON inputs rejected cleanly.
    for (const badPayload of [null, undefined, [], "not-an-object", 123, "{invalid"]) {
      expect(localVaultRecordSchema.safeParse(badPayload).success).toBe(false);
      expect(encryptedBackupSchema.safeParse(badPayload).success).toBe(false);
      expect(backupOpenResultSchema.safeParse(badPayload).success).toBe(false);
      expect(backupSaveResultSchema.safeParse(badPayload).success).toBe(false);
    }

    // Path traversal strings rejected by IPC identifier validators & filename sanitizer.
    const traversalStrings = [
      "../../etc/passwd",
      "..\\..\\Windows\\System32\\cmd.exe",
      "vault/%2e%2e/secret",
      "acct..other",
      "acct\0null",
    ];
    for (const evil of traversalStrings) {
      expect(
        localVaultRecordSchema.safeParse({ ...validRecord, accountId: evil }).success,
      ).toBe(false);
      expect(
        localVaultRecordSchema.safeParse({ ...validRecord, vaultId: evil }).success,
      ).toBe(false);
      const sanitized = sanitizeBackupFileName(evil);
      expect(sanitized).not.toContain("..");
      expect(sanitized).not.toContain("/");
      expect(sanitized).not.toContain("\\");
    }

    // Prototype pollution keys (__proto__, constructor, prototype) rejected via strictObject.
    const protoRootRecord = JSON.parse(
      `{${JSON.stringify("__proto__")}:{"polluted":true},${JSON.stringify(validRecord).slice(1)}`,
    );
    expect(localVaultRecordSchema.safeParse(protoRootRecord).success).toBe(false);

    const protoNestedEnvelope = JSON.parse(
      `{"version":1,"kdf":"argon2id","kdfParams":{"memoryKiB":65536,"iterations":3,"parallelism":1,"__proto__":{"polluted":true}},"salt":"${validRecord.envelope.salt}","cipher":"aes-256-gcm","nonce":"${validRecord.envelope.nonce}","ciphertext":"${validRecord.envelope.ciphertext}","tag":"${validRecord.envelope.tag}"}`,
    );
    expect(
      localVaultRecordSchema.safeParse({
        ...validRecord,
        envelope: protoNestedEnvelope,
      }).success,
    ).toBe(false);

    expect(
      localVaultRecordSchema.safeParse({
        ...validRecord,
        constructor: { prototype: { polluted: true } },
      }).success,
    ).toBe(false);

    const validBackup = {
      format: BACKUP_FORMAT,
      version: CRYPTO_VERSION,
      createdAt: "2026-12-30T00:00:00.000Z",
      entryCount: 0,
      envelopeSha256: "a".repeat(64),
      envelope: validRecord.envelope,
    };
    expect(encryptedBackupSchema.safeParse(validBackup).success).toBe(true);
    const protoBackup = JSON.parse(
      `{"__proto__":{"polluted":true},${JSON.stringify(validBackup).slice(1)}`,
    );
    expect(encryptedBackupSchema.safeParse(protoBackup).success).toBe(false);
    expect(
      encryptedBackupSchema.safeParse({
        ...validBackup,
        constructor: { polluted: true },
      }).success,
    ).toBe(false);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("blocks dangerous schemes and credential-embedded URLs from shell.openExternal", () => {
    const blockedUrls = [
      "javascript:alert(1)",
      "file:///C:/Windows/System32/cmd.exe",
      "data:text/html,<script>alert(1)</script>",
      "smb://evil.example/share",
      "https://user:pass@evil.com",
      "https://user@evil.com",
      "https://:pass@evil.com",
    ];

    const handlers = new Map<string, (...args: unknown[]) => void>();
    let windowOpenHandler: ((details: { url: string }) => { action: string }) | undefined;
    const openExternal = vi.fn();

    hardenWebContents(
      {
        setWindowOpenHandler: (fn: (details: { url: string }) => { action: string }) => {
          windowOpenHandler = fn;
        },
        on: (event: string, fn: (...args: unknown[]) => void) => {
          handlers.set(event, fn);
        },
      } as never,
      PACKAGED_APP_ORIGIN,
      openExternal,
    );

    for (const url of blockedUrls) {
      expect(isSafeExternalUrl(url)).toBe(false);
      expect(windowOpenHandler?.({ url })).toEqual({ action: "deny" });
      const preventDefault = vi.fn();
      handlers.get("will-navigate")?.({ preventDefault }, url);
      expect(preventDefault).toHaveBeenCalledTimes(1);
    }

    expect(openExternal).not.toHaveBeenCalled();
  });
});
