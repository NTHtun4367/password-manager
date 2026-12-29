import { z } from "zod";
import {
  argon2idParamsSchema,
  encryptedVaultEnvelopeSchema,
} from "./vault.js";

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function isCanonical32ByteBase64Url(value: string): boolean {
  if (value.length !== 43 || !BASE64URL_PATTERN.test(value)) {
    return false;
  }
  const lastChar = value[42];
  if (!lastChar) {
    return false;
  }
  const idx = BASE64URL_ALPHABET.indexOf(lastChar);
  return idx !== -1 && (idx & 0b000011) === 0;
}

/**
 * 32-byte HKDF-derived Auth Key (unpadded canonical base64url, 43 chars).
 * NEVER the master password and NEVER the Vault Encryption Key.
 */
export const authKeySchema = z
  .string()
  .refine(isCanonical32ByteBase64Url, {
    error: "authKey must be a canonical 43-character unpadded base64url 32-byte key.",
  });

export const kdfSaltSchema = z
  .string()
  .refine(isCanonical32ByteBase64Url, {
    error: "kdfSalt must be a canonical 43-character unpadded base64url 32-byte salt.",
  });

export const normalizedEmailSchema = z
  .email()
  .max(320)
  .transform((value) => value.trim().toLowerCase());

export const deviceNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .default("Unknown Device");

export const preloginRequestSchema = z.strictObject({
  email: normalizedEmailSchema,
});
export type PreloginRequest = z.infer<typeof preloginRequestSchema>;

export const preloginResponseSchema = z.strictObject({
  kdf: z.literal("argon2id"),
  kdfSalt: kdfSaltSchema,
  kdfParams: argon2idParamsSchema,
});
export type PreloginResponse = z.infer<typeof preloginResponseSchema>;

export const registerRequestSchema = z.strictObject({
  email: normalizedEmailSchema,
  authKey: authKeySchema,
  kdfSalt: kdfSaltSchema,
  kdfParams: argon2idParamsSchema,
  deviceName: deviceNameSchema.optional(),
});
export type RegisterRequest = z.infer<typeof registerRequestSchema>;

export const loginRequestSchema = z.strictObject({
  email: normalizedEmailSchema,
  authKey: authKeySchema,
  deviceName: deviceNameSchema.optional(),
});
export type LoginRequest = z.infer<typeof loginRequestSchema>;

export const deviceSessionSummarySchema = z.strictObject({
  id: z.string().min(1),
  deviceName: z.string().min(1).max(128),
  createdAt: z.iso.datetime({ offset: false }),
  lastSeenAt: z.iso.datetime({ offset: false }),
  expiresAt: z.iso.datetime({ offset: false }),
  current: z.boolean(),
});
export type DeviceSessionSummary = z.infer<typeof deviceSessionSummarySchema>;

export const authSessionResponseSchema = z.strictObject({
  accessToken: z.string().min(1),
  expiresAt: z.iso.datetime({ offset: false }),
  user: z.strictObject({
    id: z.string().min(1),
    email: z.email(),
  }),
  session: deviceSessionSummarySchema,
});
export type AuthSessionResponse = z.infer<typeof authSessionResponseSchema>;

export const listSessionsResponseSchema = z.strictObject({
  sessions: z.array(deviceSessionSummarySchema),
});
export type ListSessionsResponse = z.infer<typeof listSessionsResponseSchema>;

export const getVaultResponseSchema = z.strictObject({
  vaultId: z.string().min(1).max(128).nullable(),
  revision: z.number().int().min(0),
  updatedAt: z.iso.datetime({ offset: false }).nullable(),
  envelope: encryptedVaultEnvelopeSchema.nullable(),
});
export type GetVaultResponse = z.infer<typeof getVaultResponseSchema>;

export const putVaultRequestSchema = z.strictObject({
  vaultId: z.string().min(1).max(128),
  expectedRevision: z.number().int().min(0).max(0xffff_ffff),
  envelope: encryptedVaultEnvelopeSchema,
});
export type PutVaultRequest = z.infer<typeof putVaultRequestSchema>;

export const putVaultResponseSchema = z.strictObject({
  vaultId: z.string().min(1).max(128),
  revision: z.number().int().min(1),
  updatedAt: z.iso.datetime({ offset: false }),
});
export type PutVaultResponse = z.infer<typeof putVaultResponseSchema>;

export const auditEventTypeSchema = z.enum([
  "account.registered",
  "auth.login_succeeded",
  "auth.login_failed",
  "vault.updated",
  "vault.conflict",
  "session.revoked",
  "backup.uploaded",
]);
export type AuditEventType = z.infer<typeof auditEventTypeSchema>;
