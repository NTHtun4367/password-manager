import { randomBytes } from "./encoding.js";
import { CryptoValidationError } from "./errors.js";
import type { PasswordGeneratorOptions, RandomBytesSource } from "./types.js";

export const PASSWORD_CHARSETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{}:;,.?",
} as const;

const AMBIGUOUS_CHARS = new Set(["O", "0", "I", "l", "1"]);

export const DEFAULT_PASSWORD_GENERATOR_OPTIONS = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
  requireEachSet: true,
} as const;

function deduplicateChars(alphabet: string): string {
  const seen = new Set<string>();
  let result = "";
  for (const ch of alphabet) {
    if (!seen.has(ch)) {
      seen.add(ch);
      result += ch;
    }
  }
  return result;
}

function filterAmbiguous(charset: string, exclude: boolean): string {
  if (!exclude) {
    return charset;
  }
  let result = "";
  for (const ch of charset) {
    if (!AMBIGUOUS_CHARS.has(ch)) {
      result += ch;
    }
  }
  return result;
}

/**
 * Generates a uniformly distributed integer in [0, maxExclusive) using CSPRNG
 * rejection sampling (strictly eliminates modulo bias).
 */
export function secureRandomInt(
  maxExclusive: number,
  randomSource: RandomBytesSource = randomBytes,
): number {
  if (
    !Number.isInteger(maxExclusive) ||
    maxExclusive <= 0 ||
    maxExclusive > 0x1_0000_0000
  ) {
    throw new CryptoValidationError(
      "maxExclusive must be an integer between 1 and 2^32.",
    );
  }
  if (maxExclusive === 1) {
    return 0;
  }

  if (maxExclusive <= 256) {
    const limit = 256 - (256 % maxExclusive);
    while (true) {
      const bytes = randomSource(1);
      const sample = bytes[0];
      if (sample === undefined) {
        throw new CryptoValidationError("CSPRNG returned insufficient bytes.");
      }
      if (sample < limit) {
        return sample % maxExclusive;
      }
    }
  }

  const range = 0x1_0000_0000;
  const limit = range - (range % maxExclusive);
  while (true) {
    const bytes = randomSource(4);
    if (bytes.byteLength < 4) {
      throw new CryptoValidationError("CSPRNG returned insufficient bytes.");
    }
    const sample =
      ((bytes[0] ?? 0) * 0x100_0000 +
        (((bytes[1] ?? 0) << 16) | ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0))) >>>
      0;
    if (sample < limit) {
      return sample % maxExclusive;
    }
  }
}

function pickChar(alphabet: string, randomSource: RandomBytesSource): string {
  const index = secureRandomInt(alphabet.length, randomSource);
  const ch = alphabet[index];
  if (ch === undefined) {
    throw new CryptoValidationError("Character selection index out of range.");
  }
  return ch;
}

/**
 * Generates a high-entropy password using CSPRNG rejection sampling and
 * an unbiased Fisher-Yates shuffle.
 */
export function generatePassword(
  options: PasswordGeneratorOptions = {},
  randomSource: RandomBytesSource = randomBytes,
): string {
  const length = options.length ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.length;
  const excludeAmbiguous =
    options.excludeAmbiguous ??
    DEFAULT_PASSWORD_GENERATOR_OPTIONS.excludeAmbiguous;
  const requireEachSet =
    options.requireEachSet ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.requireEachSet;

  if (!Number.isInteger(length) || length < 8 || length > 256) {
    throw new CryptoValidationError(
      "Password length must be an integer between 8 and 256.",
    );
  }

  const selectedSets: string[] = [];
  if (options.customAlphabet !== undefined) {
    const custom = deduplicateChars(
      filterAmbiguous(options.customAlphabet, excludeAmbiguous),
    );
    if (custom.length < 2) {
      throw new CryptoValidationError(
        "Custom alphabet must contain at least 2 unique characters.",
      );
    }
    selectedSets.push(custom);
  } else {
    const useUpper =
      options.uppercase ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.uppercase;
    const useLower =
      options.lowercase ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.lowercase;
    const useDigits =
      options.digits ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.digits;
    const useSymbols =
      options.symbols ?? DEFAULT_PASSWORD_GENERATOR_OPTIONS.symbols;

    if (useUpper) {
      selectedSets.push(
        filterAmbiguous(PASSWORD_CHARSETS.uppercase, excludeAmbiguous),
      );
    }
    if (useLower) {
      selectedSets.push(
        filterAmbiguous(PASSWORD_CHARSETS.lowercase, excludeAmbiguous),
      );
    }
    if (useDigits) {
      selectedSets.push(
        filterAmbiguous(PASSWORD_CHARSETS.digits, excludeAmbiguous),
      );
    }
    if (useSymbols) {
      selectedSets.push(
        filterAmbiguous(PASSWORD_CHARSETS.symbols, excludeAmbiguous),
      );
    }
  }

  const nonEmptySets = selectedSets.filter((set) => set.length > 0);
  if (nonEmptySets.length === 0) {
    throw new CryptoValidationError(
      "At least one non-empty character set must be selected.",
    );
  }

  const combinedAlphabet = deduplicateChars(nonEmptySets.join(""));
  if (combinedAlphabet.length < 2) {
    throw new CryptoValidationError(
      "Combined character alphabet must contain at least 2 unique characters.",
    );
  }

  if (requireEachSet && length < nonEmptySets.length) {
    throw new CryptoValidationError(
      `Password length (${length}) must be at least the number of selected character sets (${nonEmptySets.length}).`,
    );
  }

  const chars: string[] = [];
  if (requireEachSet) {
    for (const set of nonEmptySets) {
      chars.push(pickChar(set, randomSource));
    }
  }

  while (chars.length < length) {
    chars.push(pickChar(combinedAlphabet, randomSource));
  }

  // Unbiased Fisher-Yates shuffle so guaranteed-set characters have random positions.
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomInt(i + 1, randomSource);
    const current = chars[i];
    const swapTarget = chars[j];
    if (current !== undefined && swapTarget !== undefined) {
      chars[i] = swapTarget;
      chars[j] = current;
    }
  }

  return chars.join("");
}
