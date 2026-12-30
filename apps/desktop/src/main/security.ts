import { createHash } from "node:crypto";
import path from "node:path";
import type { BrowserWindow, Session, WebContents } from "electron";

export const PACKAGED_APP_SCHEME = "app";
export const PACKAGED_APP_HOST = "vaultzero";
export const PACKAGED_APP_ORIGIN = `${PACKAGED_APP_SCHEME}://${PACKAGED_APP_HOST}`;

export interface CspOptions {
  allowedOrigin: string;
  isDevelopment: boolean;
  apiOrigin?: string | undefined;
  /** Exact SHA-256 hashes for static Next.js RSC inline bootstrap scripts (never 'unsafe-inline'). */
  scriptHashes?: ReadonlyArray<string> | undefined;
}

/**
 * Extracts exact SHA-256 CSP hash tokens for inline <script> tags in a bundled
 * static HTML file, allowing Next.js static export hydration without 'unsafe-inline'.
 */
export function extractInlineScriptHashes(html: string): string[] {
  const hashes = new Set<string>();
  const pattern = /<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(html)) !== null) {
    const content = match[1] ?? "";
    if (content.length > 0) {
      const digest = createHash("sha256").update(content, "utf8").digest("base64");
      hashes.add(`'sha256-${digest}'`);
    }
  }
  return Array.from(hashes);
}

export function getComparableOrigin(parsed: URL): string {
  // WHATWG URL yields opaque origin "null" for non-special custom schemes like app://.
  if (parsed.protocol === `${PACKAGED_APP_SCHEME}:`) {
    if (parsed.port.length > 0 || !parsed.hostname) {
      return "null";
    }
    return `${parsed.protocol}//${parsed.hostname}`;
  }
  return parsed.origin;
}

export function isAllowedOrigin(urlString: string, allowedOrigin: string): boolean {
  try {
    const parsed = new URL(urlString);
    return getComparableOrigin(parsed) === allowedOrigin;
  } catch {
    return false;
  }
}

/**
 * Validates whether a URL may be handed off to the OS default browser via
 * shell.openExternal. Strictly permits http(s) URLs with no embedded userinfo
 * and rejects dangerous schemes (file:, javascript:, data:, smb:, ms-msdt:, etc.).
 */
export function isSafeExternalUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    if (!parsed.hostname) {
      return false;
    }
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Builds a strict Content-Security-Policy header:
 * - No 'unsafe-inline' scripts.
 * - No 'unsafe-eval' in production.
 * - No remote untrusted script, font, image, or frame origins.
 */
export function buildContentSecurityPolicy(options: CspOptions): string {
  const connectSources = ["'self'", options.allowedOrigin];
  if (options.apiOrigin) {
    connectSources.push(options.apiOrigin);
  }
  if (options.isDevelopment) {
    // Allow local Next.js HMR websocket in development only.
    connectSources.push("ws://127.0.0.1:*", "ws://localhost:*");
  }

  const scriptSources = options.isDevelopment
    ? ["'self'", "'unsafe-eval'", ...(options.scriptHashes ?? [])]
    : ["'self'", ...(options.scriptHashes ?? [])];

  return [
    "default-src 'self'",
    `script-src ${scriptSources.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${Array.from(new Set(connectSources)).join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "worker-src 'self'",
  ].join("; ");
}

/**
 * Safely resolves an app://vaultzero/... request URL to a file inside webRoot.
 * Returns null on any traversal attempt or disallowed scheme/host.
 */
export function resolveStaticAssetPath(
  webRoot: string,
  requestUrl: string,
): string | null {
  if (/%2e/i.test(requestUrl) || /%5c/i.test(requestUrl) || requestUrl.includes("\\")) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return null;
  }

  if (
    parsed.protocol !== `${PACKAGED_APP_SCHEME}:` ||
    parsed.hostname !== PACKAGED_APP_HOST
  ) {
    return null;
  }

  let decodedPathname: string;
  try {
    decodedPathname = decodeURIComponent(parsed.pathname);
  } catch {
    return null;
  }

  if (
    decodedPathname.includes("\0") ||
    decodedPathname.includes("\\") ||
    decodedPathname.split("/").includes("..")
  ) {
    return null;
  }

  const relativePath =
    decodedPathname === "/" || decodedPathname.endsWith("/")
      ? `${decodedPathname.replace(/^\/+/, "")}index.html`
      : decodedPathname.replace(/^\/+/, "");

  const resolvedRoot = path.resolve(webRoot);
  const resolvedCandidate = path.resolve(resolvedRoot, relativePath);
  const rootPrefix = resolvedRoot.endsWith(path.sep)
    ? resolvedRoot
    : `${resolvedRoot}${path.sep}`;

  if (
    resolvedCandidate !== resolvedRoot &&
    !resolvedCandidate.startsWith(rootPrefix)
  ) {
    return null;
  }

  return resolvedCandidate;
}

export function applySessionSecurityPolicies(
  targetSession: Session,
  cspOptions?: CspOptions,
): void {
  // Deny all browser permission requests (camera, mic, notifications, geolocation, etc.)
  // until an explicit per-feature security review approves one.
  targetSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });

  targetSession.setPermissionCheckHandler(() => false);

  if (cspOptions) {
    const cspValue = buildContentSecurityPolicy(cspOptions);
    targetSession.webRequest.onHeadersReceived((details, callback) => {
      const responseHeaders: Record<string, string | string[]> = {
        ...details.responseHeaders,
      };

      // Remove any weaker casing variant before enforcing strict security headers.
      for (const headerName of Object.keys(responseHeaders)) {
        const lower = headerName.toLowerCase();
        if (
          lower === "content-security-policy" ||
          lower === "content-security-policy-report-only" ||
          lower === "x-content-type-options" ||
          lower === "x-frame-options" ||
          lower === "referrer-policy"
        ) {
          delete responseHeaders[headerName];
        }
      }

      responseHeaders["Content-Security-Policy"] = [cspValue];
      responseHeaders["X-Content-Type-Options"] = ["nosniff"];
      responseHeaders["X-Frame-Options"] = ["DENY"];
      responseHeaders["Referrer-Policy"] = ["no-referrer"];

      callback({ responseHeaders });
    });
  }
}

export type OpenExternalHandler = (url: string) => Promise<void> | void;

export interface HardenWebContentsOptions {
  /** Disables DevTools shortcuts, inspect context menus, and DevTools opening in production. */
  isPackaged?: boolean;
}

export interface KeyboardInputLike {
  key?: string;
  control?: boolean;
  shift?: boolean;
  alt?: boolean;
  meta?: boolean;
}

const DEVTOOLS_LETTER_KEYS = new Set(["i", "j", "c"]);

/**
 * Returns true for DevTools toggle/inspect shortcuts that must be blocked in
 * packaged production builds: F12, Ctrl+Shift+I/J/C, and Cmd+Opt+I/J/C.
 */
export function isBlockedDevToolsShortcut(input: KeyboardInputLike): boolean {
  const key = (input.key ?? "").toLowerCase();
  if (key === "f12") {
    return true;
  }
  if (input.control && input.shift && DEVTOOLS_LETTER_KEYS.has(key)) {
    return true;
  }
  if (input.meta && input.alt && DEVTOOLS_LETTER_KEYS.has(key)) {
    return true;
  }
  return false;
}

export function hardenWebContents(
  contents: WebContents,
  allowedOrigin: string,
  openExternal?: OpenExternalHandler,
  options: HardenWebContentsOptions = {},
): void {
  const safeOpenExternal = (targetUrl: string): void => {
    if (!openExternal || !isSafeExternalUrl(targetUrl)) {
      return;
    }
    void openExternal(targetUrl);
  };

  contents.setWindowOpenHandler(({ url }) => {
    if (!isAllowedOrigin(url, allowedOrigin)) {
      safeOpenExternal(url);
    }
    return { action: "deny" };
  });

  contents.on("will-navigate", (event, targetUrl) => {
    if (!isAllowedOrigin(targetUrl, allowedOrigin)) {
      event.preventDefault();
      safeOpenExternal(targetUrl);
    }
  });

  contents.on("will-redirect", (event, targetUrl) => {
    if (!isAllowedOrigin(targetUrl, allowedOrigin)) {
      event.preventDefault();
    }
  });

  contents.on("will-attach-webview", (event) => {
    event.preventDefault();
  });

  if (options.isPackaged) {
    contents.on("before-input-event", (event, input) => {
      if (isBlockedDevToolsShortcut(input)) {
        event.preventDefault();
      }
    });

    contents.on("context-menu", (event) => {
      event.preventDefault();
    });

    contents.on("devtools-opened", () => {
      contents.closeDevTools();
    });
  }
}

export function registerGlobalWindowHardening(
  window: BrowserWindow,
  allowedOrigin: string,
  openExternal?: OpenExternalHandler,
  options: HardenWebContentsOptions = {},
): void {
  hardenWebContents(window.webContents, allowedOrigin, openExternal, options);
}
