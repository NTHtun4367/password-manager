import { describe, expect, it } from "vitest";
import {
  CRYPTO_MODULE_STATUS,
  CryptoValidationError,
  constantTimeEqual,
  decodeBase64Url,
  encodeBase64Url,
  normalizePasswordToUtf8,
  withZeroized,
  zeroize,
  zeroizeAll,
} from "../src/index.js";

describe("encoding & memory hygiene", () => {
  it("reports implemented module status", () => {
    expect(CRYPTO_MODULE_STATUS).toBe("implemented");
  });

  it("roundtrips canonical unpadded base64url across all lengths mod 3", () => {
    for (const length of [0, 1, 2, 3, 4, 12, 16, 32, 64, 100]) {
      const input = new Uint8Array(length);
      for (let i = 0; i < length; i += 1) {
        input[i] = (i * 37 + 13) & 0xff;
      }
      const encoded = encodeBase64Url(input);
      expect(encoded).not.toContain("=");
      expect(encoded).not.toContain("+");
      expect(encoded).not.toContain("/");
      expect(decodeBase64Url(encoded)).toEqual(input);
    }
  });

  it("rejects padded, malformed, and non-canonical trailing-bit base64url", () => {
    expect(() => decodeBase64Url("AA==")).toThrow(CryptoValidationError);
    expect(() => decodeBase64Url("A")).toThrow(CryptoValidationError);
    expect(() => decodeBase64Url("AB+C")).toThrow(CryptoValidationError);
    expect(() => decodeBase64Url("AB")).toThrow(CryptoValidationError);
    expect(() => decodeBase64Url("AAB")).toThrow(CryptoValidationError);
  });

  it("normalizes passwords using Unicode NFC without trimming whitespace", () => {
    const composed = "caf\u00e9 ";
    const decomposed = "cafe\u0301 ";
    expect(normalizePasswordToUtf8(composed)).toEqual(
      normalizePasswordToUtf8(decomposed),
    );
    expect(normalizePasswordToUtf8(" secret ")).not.toEqual(
      normalizePasswordToUtf8("secret"),
    );
    expect(() => normalizePasswordToUtf8("")).toThrow(CryptoValidationError);
  });

  it("zeroizes single buffers, subarray slices, and batches cleanly", () => {
    const backing = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const slice = backing.subarray(2, 4);
    zeroize(slice);
    expect(Array.from(backing)).toEqual([1, 2, 0, 0, 5, 6]);

    const a = new Uint8Array([9, 8, 7]);
    const b = new Uint8Array([6, 5, 4]);
    zeroizeAll(a, null, undefined, b);
    expect(Array.from(a)).toEqual([0, 0, 0]);
    expect(Array.from(b)).toEqual([0, 0, 0]);
  });

  it("zeroizes buffers in withZeroized on success, throw, and async rejection", async () => {
    const syncBuf = new Uint8Array([10, 20, 30]);
    const value = withZeroized(syncBuf, (b) => b[0]! + b[2]!);
    expect(value).toBe(40);
    expect(Array.from(syncBuf)).toEqual([0, 0, 0]);

    const throwBuf = new Uint8Array([1, 2, 3]);
    expect(() =>
      withZeroized(throwBuf, () => {
        throw new Error("boom");
      }),
    ).toThrow("boom");
    expect(Array.from(throwBuf)).toEqual([0, 0, 0]);

    const asyncBuf = new Uint8Array([4, 5, 6]);
    await expect(
      withZeroized(asyncBuf, async () => {
        await Promise.resolve();
        throw new Error("async-boom");
      }),
    ).rejects.toThrow("async-boom");
    expect(Array.from(asyncBuf)).toEqual([0, 0, 0]);
  });

  it("compares byte arrays in constant-time helper", () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);
    expect(constantTimeEqual(a, b)).toBe(true);
    expect(constantTimeEqual(a, c)).toBe(false);
    expect(constantTimeEqual(a, d)).toBe(false);
  });
});
