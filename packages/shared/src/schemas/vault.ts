import { z } from "zod";

/**
 * Cryptographic constants matching docs/crypto-spec.md (v1).
 * Keep these as the single source of truth across @vaultzero/crypto,
 * @vaultzero/api, @vaultzero/web, and @vaultzero/desktop.
 */
export const CRYPTO_VERSION = 1 as const;
export const BACKUP_FORMAT = "vaultzero-backup" as const;
export const BACKUP_FILE_EXTENSION = ".pmvault.json" as const;

export const ARGON2ID_DEFAULTS = {
  memoryKiB: 65_536,
  iterations: 3,
  parallelism: 1,
} as const;

export const ARGON2ID_LIMITS = {
  minMemoryKiB: 19_456, // 19 MiB OWASP floor
  maxMemoryKiB: 1_048_576, // 1 GiB DoS ceiling
  minIterations: 2,
  maxIterations: 16,
  minParallelism: 1,
  maxParallelism: 16,
  minSaltBytes: 16, // Minimum salt entropy floor (generated salts are 32 bytes)
} as const;

export const CRYPTO_BYTE_LENGTHS = {
  salt: 32,
  masterKey: 32,
  subkey: 32,
  nonce: 12,
  tag: 16,
  maxCiphertextBytes: 16 * 1024 * 1024, // 16 MiB decoded limit
} as const;

export const HKDF_INFO_LABELS = {
  vaultEncryptionKey: "vaultzero/v1/vault-encryption-key",
  authKey: "vaultzero/v1/auth-key",
  backupEncryptionKey: "vaultzero/v1/backup-encryption-key",
} as const;

export const VAULT_LIMITS = {
  maxEntries: 50_000,
  maxTitleLength: 256,
  maxNotesLength: 100_000,
  maxTagsPerEntry: 32,
  maxTagLength: 64,
  maxUrisPerEntry: 20,
  maxUriLength: 2_048,
  maxUsernameLength: 512,
  maxPasswordLength: 10_000,
  maxFolderLength: 256,
} as const;

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const BASE32_PATTERN = /^[A-Z2-7]+=*$/i;

function hasCanonicalTrailingZeroBits(encoded: string): boolean {
  const remainder = encoded.length % 4;
  if (remainder === 1) {
    return false;
  }
  if (remainder === 0) {
    return true;
  }

  const lastChar = encoded[encoded.length - 1];
  if (!lastChar) {
    return false;
  }
  const value = BASE64URL_ALPHABET.indexOf(lastChar);
  if (value === -1) {
    return false;
  }

  // Remainder 2 encodes 1 byte (8 bits) in 12 bits -> 4 unused low bits.
  // Remainder 3 encodes 2 bytes (16 bits) in 18 bits -> 2 unused low bits.
  const unusedBitsMask = remainder === 2 ? 0b001111 : 0b000011;
  return (value & unusedBitsMask) === 0;
}

function getBase64UrlDecodedByteLength(encoded: string): number {
  return Math.floor((encoded.length * 3) / 4);
}

function createExactBase64UrlSchema(byteLength: number, fieldName: string) {
  const expectedLength = Math.ceil((byteLength * 4) / 3);
  return z
    .string()
    .length(expectedLength, {
      error: `${fieldName} must be ${expectedLength} unpadded base64url characters (${byteLength} bytes).`,
    })
    .regex(BASE64URL_PATTERN, {
      error: `${fieldName} must use unpadded RFC 4648 base64url encoding.`,
    })
    .refine(hasCanonicalTrailingZeroBits, {
      error: `${fieldName} contains non-canonical trailing base64url bits.`,
    });
}

function createBoundedBase64UrlSchema(
  minBytes: number,
  maxBytes: number,
  fieldName: string,
) {
  const maxEncodedLength = Math.ceil((maxBytes * 4) / 3);
  return z
    .string()
    .min(1, { error: `${fieldName} must not be empty.` })
    .max(maxEncodedLength, {
      error: `${fieldName} exceeds maximum allowed size of ${maxBytes} bytes.`,
    })
    .regex(BASE64URL_PATTERN, {
      error: `${fieldName} must use unpadded RFC 4648 base64url encoding.`,
    })
    .refine(hasCanonicalTrailingZeroBits, {
      error: `${fieldName} contains non-canonical trailing base64url bits.`,
    })
    .refine(
      (value) => {
        const decodedLength = getBase64UrlDecodedByteLength(value);
        return decodedLength >= minBytes && decodedLength <= maxBytes;
      },
      {
        error: `${fieldName} decoded length must be between ${minBytes} and ${maxBytes} bytes.`,
      },
    );
}

export const cryptoVersionSchema = z.literal(CRYPTO_VERSION);
export type CryptoVersion = z.infer<typeof cryptoVersionSchema>;

export const kdfAlgorithmSchema = z.literal("argon2id");
export type KdfAlgorithm = z.infer<typeof kdfAlgorithmSchema>;

export const cipherAlgorithmSchema = z.literal("aes-256-gcm");
export type CipherAlgorithm = z.infer<typeof cipherAlgorithmSchema>;

export const argon2idParamsSchema = z
  .strictObject({
    memoryKiB: z
      .number()
      .int()
      .min(ARGON2ID_LIMITS.minMemoryKiB)
      .max(ARGON2ID_LIMITS.maxMemoryKiB),
    iterations: z
      .number()
      .int()
      .min(ARGON2ID_LIMITS.minIterations)
      .max(ARGON2ID_LIMITS.maxIterations),
    parallelism: z
      .number()
      .int()
      .min(ARGON2ID_LIMITS.minParallelism)
      .max(ARGON2ID_LIMITS.maxParallelism),
  })
  .superRefine((params, ctx) => {
    // RFC 9106 requires memory size m >= 8 * p (in KiB blocks).
    if (params.memoryKiB < 8 * params.parallelism) {
      ctx.addIssue({
        code: "custom",
        path: ["memoryKiB"],
        message: "memoryKiB must be at least 8 * parallelism per RFC 9106.",
      });
    }
  });

export type Argon2idParams = z.infer<typeof argon2idParamsSchema>;

export const encryptedVaultEnvelopeSchema = z.strictObject({
  version: cryptoVersionSchema,
  kdf: kdfAlgorithmSchema,
  kdfParams: argon2idParamsSchema,
  salt: createExactBase64UrlSchema(CRYPTO_BYTE_LENGTHS.salt, "salt"),
  cipher: cipherAlgorithmSchema,
  nonce: createExactBase64UrlSchema(CRYPTO_BYTE_LENGTHS.nonce, "nonce"),
  ciphertext: createBoundedBase64UrlSchema(
    1,
    CRYPTO_BYTE_LENGTHS.maxCiphertextBytes,
    "ciphertext",
  ),
  tag: createExactBase64UrlSchema(CRYPTO_BYTE_LENGTHS.tag, "tag"),
});

export type EncryptedVaultEnvelope = z.infer<
  typeof encryptedVaultEnvelopeSchema
>;

const httpOrHttpsUriSchema = z
  .string()
  .min(1)
  .max(VAULT_LIMITS.maxUriLength)
  .refine(
    (value) => {
      try {
        const parsed = new URL(value);
        return parsed.protocol === "https:" || parsed.protocol === "http:";
      } catch {
        return false;
      }
    },
    { error: "URI must be a valid http:// or https:// URL." },
  );

const isoUtcTimestampSchema = z.iso.datetime({ offset: false });

const vaultEntryBaseShape = {
  id: z.uuid(),
  title: z.string().min(1).max(VAULT_LIMITS.maxTitleLength),
  folder: z.string().min(1).max(VAULT_LIMITS.maxFolderLength).optional(),
  tags: z
    .array(z.string().min(1).max(VAULT_LIMITS.maxTagLength))
    .max(VAULT_LIMITS.maxTagsPerEntry)
    .default([]),
  favorite: z.boolean().default(false),
  notes: z.string().max(VAULT_LIMITS.maxNotesLength).optional(),
  createdAt: isoUtcTimestampSchema,
  updatedAt: isoUtcTimestampSchema,
};

export const totpConfigSchema = z.strictObject({
  secret: z
    .string()
    .min(16)
    .max(256)
    .regex(BASE32_PATTERN, { error: "TOTP secret must be valid Base32." }),
  algorithm: z.enum(["SHA-1", "SHA-256", "SHA-512"]).default("SHA-1"),
  digits: z.union([z.literal(6), z.literal(8)]).default(6),
  period: z.number().int().min(15).max(120).default(30),
});

export type TotpConfig = z.infer<typeof totpConfigSchema>;

export const loginVaultEntrySchema = z.strictObject({
  ...vaultEntryBaseShape,
  kind: z.literal("login"),
  username: z.string().max(VAULT_LIMITS.maxUsernameLength).optional(),
  password: z.string().max(VAULT_LIMITS.maxPasswordLength).optional(),
  uris: z.array(httpOrHttpsUriSchema).max(VAULT_LIMITS.maxUrisPerEntry).default([]),
  totp: totpConfigSchema.optional(),
});

export const secureNoteVaultEntrySchema = z.strictObject({
  ...vaultEntryBaseShape,
  kind: z.literal("secure_note"),
  body: z.string().max(VAULT_LIMITS.maxNotesLength),
});

export const cardVaultEntrySchema = z.strictObject({
  ...vaultEntryBaseShape,
  kind: z.literal("card"),
  cardholderName: z.string().max(256).optional(),
  brand: z.string().max(64).optional(),
  number: z
    .string()
    .regex(/^[0-9]{12,19}$/, { error: "Card number must contain 12 to 19 digits." })
    .optional(),
  expMonth: z.number().int().min(1).max(12).optional(),
  expYear: z.number().int().min(2000).max(2199).optional(),
  cvv: z
    .string()
    .regex(/^[0-9]{3,4}$/, { error: "CVV must contain 3 or 4 digits." })
    .optional(),
});

export const identityVaultEntrySchema = z.strictObject({
  ...vaultEntryBaseShape,
  kind: z.literal("identity"),
  fullName: z.string().max(256).optional(),
  email: z.email().max(320).optional(),
  phone: z.string().max(64).optional(),
  address: z.string().max(1_024).optional(),
});

export const vaultEntrySchema = z.discriminatedUnion("kind", [
  loginVaultEntrySchema,
  secureNoteVaultEntrySchema,
  cardVaultEntrySchema,
  identityVaultEntrySchema,
]);

export type VaultEntry = z.infer<typeof vaultEntrySchema>;
export type VaultEntryKind = VaultEntry["kind"];

/**
 * Decrypted vault payload serialized as UTF-8 JSON inside envelope.ciphertext.
 * Never persist or transmit this payload unencrypted to the sync server.
 */
export const vaultPayloadSchema = z.strictObject({
  schemaVersion: cryptoVersionSchema,
  exportedAt: isoUtcTimestampSchema.optional(),
  entries: z.array(vaultEntrySchema).max(VAULT_LIMITS.maxEntries),
});

export type VaultPayload = z.infer<typeof vaultPayloadSchema>;

export const encryptedBackupSchema = z.strictObject({
  format: z.literal(BACKUP_FORMAT),
  version: cryptoVersionSchema,
  createdAt: isoUtcTimestampSchema,
  entryCount: z.number().int().min(0).max(VAULT_LIMITS.maxEntries),
  envelopeSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/, {
      error: "envelopeSha256 must be a 64-character lowercase hexadecimal SHA-256 digest.",
    }),
  envelope: encryptedVaultEnvelopeSchema,
});

export type EncryptedBackup = z.infer<typeof encryptedBackupSchema>;
