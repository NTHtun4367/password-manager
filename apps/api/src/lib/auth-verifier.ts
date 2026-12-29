import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { argon2idAsync } from "@noble/hashes/argon2.js";

const ARGON2_VERSION_13 = 0x13;
const VERIFIER_PREFIX = "v1$argon2id$";
const VERIFIER_PATTERN =
  /^v1\$argon2id\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9_-]{43})\$([A-Za-z0-9_-]{43})$/;

export interface AuthVerifierParams {
  memoryKiB: number;
  iterations: number;
}

/**
 * Hashes the client-derived 256-bit Auth Key again with a unique 32-byte server
 * salt using Argon2id (RFC 9106 v1.3) before persisting to MongoDB.
 */
export async function hashAuthKey(
  authKeyBase64Url: string,
  params: AuthVerifierParams,
): Promise<string> {
  const authKeyBytes = Buffer.from(authKeyBase64Url, "base64url");
  const serverSalt = randomBytes(32);

  try {
    const hash = await argon2idAsync(authKeyBytes, serverSalt, {
      m: params.memoryKiB,
      t: params.iterations,
      p: 1,
      version: ARGON2_VERSION_13,
      dkLen: 32,
      maxmem: params.memoryKiB * 1024 * 2,
    });
    const hashB64 = Buffer.from(hash).toString("base64url");
    const saltB64 = serverSalt.toString("base64url");
    hash.fill(0);
    return `${VERIFIER_PREFIX}m=${params.memoryKiB},t=${params.iterations},p=1$${saltB64}$${hashB64}`;
  } finally {
    authKeyBytes.fill(0);
    serverSalt.fill(0);
  }
}

/**
 * Verifies a client-derived Auth Key against a stored Argon2id verifier string
 * using constant-time comparison.
 */
export async function verifyAuthKey(
  authKeyBase64Url: string,
  storedVerifier: string,
): Promise<boolean> {
  const match = VERIFIER_PATTERN.exec(storedVerifier);
  if (!match) {
    return false;
  }

  const m = Number(match[1]);
  const t = Number(match[2]);
  const p = Number(match[3]);
  const saltB64 = match[4];
  const expectedB64 = match[5];
  if (!saltB64 || !expectedB64 || !Number.isInteger(m) || !Number.isInteger(t) || !Number.isInteger(p)) {
    return false;
  }

  const authKeyBytes = Buffer.from(authKeyBase64Url, "base64url");
  const serverSalt = Buffer.from(saltB64, "base64url");
  const expectedHash = Buffer.from(expectedB64, "base64url");

  try {
    const derived = await argon2idAsync(authKeyBytes, serverSalt, {
      m,
      t,
      p,
      version: ARGON2_VERSION_13,
      dkLen: expectedHash.byteLength,
      maxmem: m * 1024 * 2,
    });
    const derivedBuf = Buffer.from(derived);
    const matches =
      derivedBuf.byteLength === expectedHash.byteLength &&
      timingSafeEqual(derivedBuf, expectedHash);
    derived.fill(0);
    derivedBuf.fill(0);
    return matches;
  } catch {
    return false;
  } finally {
    authKeyBytes.fill(0);
    serverSalt.fill(0);
    expectedHash.fill(0);
  }
}

/**
 * Derives a deterministic decoy salt for unknown emails on /auth/prelogin
 * to prevent account enumeration attacks.
 */
export function deriveDecoyPreloginSalt(email: string, secret: string): string {
  return createHmac("sha256", secret)
    .update(`vaultzero/prelogin-decoy/v1/${email.trim().toLowerCase()}`, "utf8")
    .digest()
    .toString("base64url");
}
