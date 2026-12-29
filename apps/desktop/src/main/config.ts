import {
  PACKAGED_APP_ORIGIN,
  PACKAGED_APP_SCHEME,
  getComparableOrigin,
} from "./security.js";

const DEFAULT_DEV_WEB_URL = "http://127.0.0.1:3000";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

export interface DesktopConfig {
  webUrl: string;
  allowedOrigin: string;
  isDevelopment: boolean;
  usePackagedProtocol: boolean;
  apiOrigin: string | undefined;
}

function parseOptionalApiOrigin(
  rawApiOrigin: string | undefined,
  isDevelopment: boolean,
): string | undefined {
  if (!rawApiOrigin || rawApiOrigin.trim().length === 0) {
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawApiOrigin);
  } catch {
    throw new Error(`Invalid DESKTOP_API_ORIGIN: "${rawApiOrigin}".`);
  }

  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    isDevelopment &&
    parsed.protocol === "http:" &&
    LOOPBACK_HOSTS.has(parsed.hostname);

  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      "DESKTOP_API_ORIGIN must use https:// (or loopback http:// during local development).",
    );
  }

  return parsed.origin;
}

export function loadDesktopConfig(isPackaged: boolean): DesktopConfig {
  const isDevelopment = !isPackaged && process.env["NODE_ENV"] !== "production";
  const explicitWebUrl = process.env["DESKTOP_WEB_URL"];
  const apiOrigin = parseOptionalApiOrigin(
    process.env["DESKTOP_API_ORIGIN"],
    isDevelopment,
  );

  // Packaged desktop builds load the bundled Next.js static export via app://vaultzero
  // unless an explicit HTTPS origin is configured.
  if (isPackaged && !explicitWebUrl) {
    return {
      webUrl: `${PACKAGED_APP_ORIGIN}/`,
      allowedOrigin: PACKAGED_APP_ORIGIN,
      isDevelopment: false,
      usePackagedProtocol: true,
      apiOrigin,
    };
  }

  const rawUrl = explicitWebUrl ?? (isDevelopment ? DEFAULT_DEV_WEB_URL : "");

  if (!rawUrl) {
    return {
      webUrl: `${PACKAGED_APP_ORIGIN}/`,
      allowedOrigin: PACKAGED_APP_ORIGIN,
      isDevelopment: false,
      usePackagedProtocol: true,
      apiOrigin,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid DESKTOP_WEB_URL: "${rawUrl}".`);
  }

  const isPackagedAppUrl = parsed.protocol === `${PACKAGED_APP_SCHEME}:`;
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    isDevelopment && parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname);

  if (!isHttps && !isLoopbackHttp && !isPackagedAppUrl) {
    throw new Error(
      "DESKTOP_WEB_URL must use https:// (or loopback http:// during local development).",
    );
  }

  return {
    webUrl: parsed.toString(),
    allowedOrigin: getComparableOrigin(parsed),
    isDevelopment,
    usePackagedProtocol: isPackagedAppUrl,
    apiOrigin,
  };
}
