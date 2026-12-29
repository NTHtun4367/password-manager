import { CRYPTO_BYTE_LENGTHS } from "@vaultzero/shared";
import {
  concatBytes,
  getSubtleCrypto,
  randomBytes,
  toArrayBufferBytes,
} from "./encoding.js";
import { CryptoAuthenticationError, CryptoValidationError } from "./errors.js";
import { zeroize } from "./memory.js";
import type { AesGcmEncryptionResult } from "./types.js";

const AES_GCM_TAG_BITS = CRYPTO_BYTE_LENGTHS.tag * 8;

async function importAes256GcmKey(
  rawKey: Uint8Array,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  if (rawKey.byteLength !== CRYPTO_BYTE_LENGTHS.subkey) {
    throw new CryptoValidationError(
      `AES-256-GCM key must be exactly ${CRYPTO_BYTE_LENGTHS.subkey} bytes (received ${rawKey.byteLength}).`,
    );
  }

  const keyCopy = toArrayBufferBytes(rawKey);
  try {
    return await getSubtleCrypto().importKey(
      "raw",
      keyCopy,
      { name: "AES-GCM", length: 256 },
      false,
      [usage],
    );
  } finally {
    zeroize(keyCopy);
  }
}

/**
 * Encrypts plaintext using Web Crypto AES-256-GCM with a fresh 96-bit CSPRNG nonce.
 * No caller-supplied nonce parameter is accepted to prevent accidental nonce reuse.
 * Splits Web Crypto's combined ciphertext || tag into explicit detached fields.
 */
export async function encryptAes256Gcm(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<AesGcmEncryptionResult> {
  if (plaintext.byteLength > CRYPTO_BYTE_LENGTHS.maxCiphertextBytes) {
    throw new CryptoValidationError(
      `Plaintext exceeds maximum allowed size of ${CRYPTO_BYTE_LENGTHS.maxCiphertextBytes} bytes.`,
    );
  }

  const nonce = randomBytes(CRYPTO_BYTE_LENGTHS.nonce);
  const additionalData = toArrayBufferBytes(aad);
  const plaintextCopy = toArrayBufferBytes(plaintext);
  const cryptoKey = await importAes256GcmKey(key, "encrypt");

  let combined: Uint8Array | undefined;
  try {
    const encryptedBuffer = await getSubtleCrypto().encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData,
        tagLength: AES_GCM_TAG_BITS,
      },
      cryptoKey,
      plaintextCopy,
    );

    combined = new Uint8Array(encryptedBuffer);
    const splitAt = combined.byteLength - CRYPTO_BYTE_LENGTHS.tag;
    const ciphertext = toArrayBufferBytes(combined.subarray(0, splitAt));
    const tag = toArrayBufferBytes(combined.subarray(splitAt));

    return { nonce, ciphertext, tag };
  } finally {
    zeroize(plaintextCopy);
    if (combined) {
      zeroize(combined);
    }
  }
}

/**
 * Decrypts AES-256-GCM ciphertext with strict nonce/tag length verification and AAD binding.
 * Fails closed with a generic CryptoAuthenticationError on any authentication mismatch.
 */
export async function decryptAes256Gcm(
  key: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (nonce.byteLength !== CRYPTO_BYTE_LENGTHS.nonce) {
    throw new CryptoValidationError(
      `AES-256-GCM nonce must be exactly ${CRYPTO_BYTE_LENGTHS.nonce} bytes.`,
    );
  }
  if (tag.byteLength !== CRYPTO_BYTE_LENGTHS.tag) {
    throw new CryptoValidationError(
      `AES-256-GCM authentication tag must be exactly ${CRYPTO_BYTE_LENGTHS.tag} bytes.`,
    );
  }
  if (ciphertext.byteLength > CRYPTO_BYTE_LENGTHS.maxCiphertextBytes) {
    throw new CryptoValidationError(
      `Ciphertext exceeds maximum allowed size of ${CRYPTO_BYTE_LENGTHS.maxCiphertextBytes} bytes.`,
    );
  }

  const cryptoKey = await importAes256GcmKey(key, "decrypt");
  const nonceCopy = toArrayBufferBytes(nonce);
  const additionalData = toArrayBufferBytes(aad);
  const combined = concatBytes(ciphertext, tag);

  try {
    const decryptedBuffer = await getSubtleCrypto().decrypt(
      {
        name: "AES-GCM",
        iv: nonceCopy,
        additionalData,
        tagLength: AES_GCM_TAG_BITS,
      },
      cryptoKey,
      combined,
    );
    return new Uint8Array(decryptedBuffer);
  } catch {
    throw new CryptoAuthenticationError();
  } finally {
    zeroize(combined);
  }
}
