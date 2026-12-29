import { describe, expect, it } from "vitest";
import {
  CryptoValidationError,
  PASSWORD_CHARSETS,
  generatePassword,
  secureRandomInt,
} from "../src/index.js";

describe("CSPRNG password generator (rejection sampling)", () => {
  it("rejects biased values >= limit instead of applying modulo bias", () => {
    // maxExclusive = 10 -> limit = 256 - (256 % 10) = 250.
    // Bytes 250..255 must be rejected; 249 accepted -> 249 % 10 = 9.
    const sequence = [250, 251, 255, 252, 249];
    let cursor = 0;
    const mockSource = (length: number): Uint8Array => {
      const out = new Uint8Array(length);
      for (let i = 0; i < length; i += 1) {
        out[i] = sequence[cursor] ?? 0;
        cursor += 1;
      }
      return out;
    };

    expect(secureRandomInt(10, mockSource)).toBe(9);
    expect(cursor).toBe(5);
  });

  it("maintains uniform unbiased distribution across many samples", () => {
    const buckets = new Array<number>(10).fill(0);
    const total = 20_000;
    for (let i = 0; i < total; i += 1) {
      const v = secureRandomInt(10);
      buckets[v] = (buckets[v] ?? 0) + 1;
    }

    const expected = total / 10;
    for (const count of buckets) {
      // Allow generous statistical tolerance (~+-20% around 2000) to avoid flaky CI.
      expect(count).toBeGreaterThan(expected * 0.8);
      expect(count).toBeLessThan(expected * 1.2);
    }
  });

  it("generates passwords respecting length, charsets, and requireEachSet", () => {
    const password = generatePassword({
      length: 32,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      requireEachSet: true,
    });

    expect(password.length).toBe(32);
    expect([...password].some((c) => PASSWORD_CHARSETS.uppercase.includes(c))).toBe(true);
    expect([...password].some((c) => PASSWORD_CHARSETS.lowercase.includes(c))).toBe(true);
    expect([...password].some((c) => PASSWORD_CHARSETS.digits.includes(c))).toBe(true);
    expect([...password].some((c) => PASSWORD_CHARSETS.symbols.includes(c))).toBe(true);
  });

  it("supports excludeAmbiguous and custom deduplicated alphabets", () => {
    const unambiguous = generatePassword({
      length: 64,
      excludeAmbiguous: true,
    });
    expect(unambiguous).not.toMatch(/[O0Il1]/);

    const custom = generatePassword({
      length: 24,
      customAlphabet: "aaabbbccc",
    });
    expect(custom).toMatch(/^[abc]{24}$/);
  });

  it("rejects invalid length or empty charset configurations", () => {
    expect(() => generatePassword({ length: 7 })).toThrow(CryptoValidationError);
    expect(() => generatePassword({ length: 257 })).toThrow(CryptoValidationError);
    expect(() =>
      generatePassword({
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
      }),
    ).toThrow(CryptoValidationError);
    expect(() =>
      generatePassword({ customAlphabet: "aaaa" }),
    ).toThrow(CryptoValidationError);
  });
});
