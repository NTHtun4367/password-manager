const DEFAULT_DEV_WEB_URL = "http://127.0.0.1:3000";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

export interface DesktopConfig {
  webUrl: string;
  allowedOrigin: string;
  isDevelopment: boolean;
}

export function loadDesktopConfig(isPackaged: boolean): DesktopConfig {
  const isDevelopment = !isPackaged && process.env["NODE_ENV"] !== "production";
  const rawUrl = process.env["DESKTOP_WEB_URL"] ?? (isDevelopment ? DEFAULT_DEV_WEB_URL : "");

  if (!rawUrl) {
    throw new Error("DESKTOP_WEB_URL must be explicitly set to an https:// URL in production.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid DESKTOP_WEB_URL: "${rawUrl}".`);
  }

  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    isDevelopment && parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname);

  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      "DESKTOP_WEB_URL must use https:// (or loopback http:// during local development).",
    );
  }

  return {
    webUrl: parsed.toString(),
    allowedOrigin: parsed.origin,
    isDevelopment,
  };
}
