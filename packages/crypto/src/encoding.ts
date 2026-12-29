import { CryptoValidationError } from "./errors.js";

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i += 1) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export function getWebCrypto(): Crypto {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
    throw new CryptoValidationError("Web Crypto CSPRNG is unavailable in this runtime.");
  }
  return cryptoApi;
}

export function getSubtleCrypto(): SubtleCrypto {
  const cryptoApi = getWebCrypto();
  if (!cryptoApi.subtle) {
    throw new CryptoValidationError("Web Crypto SubtleCrypto API is unavailable in this runtime.");
  }
  return cryptoApi.subtle;
}

/**
 * Generates cryptographically secure random bytes using the platform CSPRNG.
 */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(length) || length < 0) {
    throw new CryptoValidationError("randomBytes length must be a non-negative integer.");
  }
  const bytes = new Uint8Array(length);
  if (length > 0) {
    getWebCrypto().getRandomValues(bytes);
  }
  return bytes;
}

export function utf8Encode(value: string): Uint8Array<ArrayBuffer> {
  const encoded = utf8Encoder.encode(value);
  return toArrayBufferBytes(encoded);
}

export function utf8Decode(bytes: Uint8Array): string {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new CryptoValidationError("Decrypted bytes are not valid UTF-8.");
  }
}

/**
 * Normalizes a password with Unicode NFC before UTF-8 encoding without trimming
 * whitespace, matching docs/crypto-spec.md Section 2.
 */
export function normalizePasswordToUtf8(password: string): Uint8Array<ArrayBuffer> {
  if (typeof password !== "string" || password.length === 0) {
    throw new CryptoValidationError("Password must be a non-empty string.");
  }
  return utf8Encode(password.normalize("NFC"));
}

/**
 * Copies bytes into a fresh Uint8Array backed by a standalone ArrayBuffer,
 * satisfying Web Crypto BufferSource typing and isolating against caller mutation.
 */
export function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export function uint32Be(value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new CryptoValidationError(
      `Expected unsigned 32-bit integer, received ${String(value)}.`,
    );
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

export function concatBytes(
  ...chunks: ReadonlyArray<Uint8Array>
): Uint8Array<ArrayBuffer> {
  let totalLength = 0;
  for (const chunk of chunks) {
    totalLength += chunk.byteLength;
  }

  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Encodes bytes as unpadded RFC 4648 Section 5 base64url.
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let output = "";
  const len = bytes.byteLength;

  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i] ?? 0;
    const hasB1 = i + 1 < len;
    const hasB2 = i + 2 < len;
    const b1 = hasB1 ? (bytes[i + 1] ?? 0) : 0;
    const b2 = hasB2 ? (bytes[i + 2] ?? 0) : 0;

    const triple = (b0 << 16) | (b1 << 8) | b2;
    output += BASE64URL_ALPHABET[(triple >>> 18) & 0x3f];
    output += BASE64URL_ALPHABET[(triple >>> 12) & 0x3f];
    if (hasB1) {
      output += BASE64URL_ALPHABET[(triple >>> 6) & 0x3f];
    }
    if (hasB2) {
      output += BASE64URL_ALPHABET[triple & 0x3f];
    }
  }

  return output;
}

/**
 * Strictly decodes unpadded RFC 4648 Section 5 base64url.
 * Rejects padding, whitespace, invalid lengths (mod 4 === 1), and non-zero trailing bits.
 */
export function decodeBase64Url(encoded: string): Uint8Array<ArrayBuffer> {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (!BASE64URL_PATTERN.test(encoded)) {
    throw new CryptoValidationError("Input is not valid unpadded base64url.");
  }

  const remainder = encoded.length % 4;
  if (remainder === 1) {
    throw new CryptoValidationError("Invalid base64url length.");
  }

  const lastCode = encoded.charCodeAt(encoded.length - 1);
  const lastValue = BASE64URL_DECODE_TABLE[lastCode] ?? -1;
  if (remainder === 2 && (lastValue & 0b001111) !== 0) {
    throw new CryptoValidationError("Non-canonical trailing bits in base64url input.");
  }
  if (remainder === 3 && (lastValue & 0b000011) !== 0) {
    throw new CryptoValidationError("Non-canonical trailing bits in base64url input.");
  }

  const decodedLength = Math.floor((encoded.length * 3) / 4);
  const out = new Uint8Array(decodedLength);
  let outOffset = 0;

  for (let i = 0; i < encoded.length; i += 4) {
    const c0 = BASE64URL_DECODE_TABLE[encoded.charCodeAt(i)] ?? -1;
    const c1 = BASE64URL_DECODE_TABLE[encoded.charCodeAt(i + 1)] ?? -1;
    const hasC2 = i + 2 < encoded.length;
    const hasC3 = i + 3 < encoded.length;
    const c2 = hasC2 ? (BASE64URL_DECODE_TABLE[encoded.charCodeAt(i + 2)] ?? -1) : 0;
    const c3 = hasC3 ? (BASE64URL_DECODE_TABLE[encoded.charCodeAt(i + 3)] ?? -1) : 0;

    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outOffset] = (triple >>> 16) & 0xff;
    outOffset += 1;
    if (hasC2) {
      out[outOffset] = (triple >>> 8) & 0xff;
      outOffset += 1;
    }
    if (hasC3) {
      out[outOffset] = triple & 0xff;
      outOffset += 1;
    }
  }

  return out;
}
