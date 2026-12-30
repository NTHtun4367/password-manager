import { randomBytes } from "node:crypto";
import "dotenv/config";
import { z } from "zod";
import { ARGON2ID_LIMITS } from "@vaultzero/shared";

export const DEFAULT_DEV_MONGODB_URI = "mongodb://127.0.0.1:27017/vaultzero";
export const ELECTRON_APP_ORIGIN = "app://vaultzero";
export const DEFAULT_CORS_ORIGINS = `http://127.0.0.1:3000,http://localhost:3000,${ELECTRON_APP_ORIGIN}`;

function isAllowedConfiguredOrigin(origin: string): boolean {
  if (origin === "*") {
    return false;
  }
  if (origin === ELECTRON_APP_ORIGIN) {
    return true;
  }
  try {
    const parsed = new URL(origin);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin === origin;
    }
    return false;
  } catch {
    return false;
  }
}

const originListSchema = z
  .string()
  .default(DEFAULT_CORS_ORIGINS)
  .transform((raw) =>
    raw
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0),
  )
  .refine(
    (origins) =>
      origins.length > 0 &&
      origins.every((origin) => isAllowedConfiguredOrigin(origin)),
    {
      error:
        "CORS_ORIGIN must be a comma-separated list of explicit http(s) origins or app://vaultzero (wildcards are disallowed).",
    },
  );

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().min(1).default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  CORS_ORIGIN: originListSchema,
  MONGODB_URI: z.preprocess(
    (value) =>
      typeof value === "string" && value.trim() === "" ? undefined : value,
    z
      .string()
      .min(1)
      .refine(
        (value) =>
          value.startsWith("mongodb://") || value.startsWith("mongodb+srv://"),
        { error: "MONGODB_URI must use the mongodb:// or mongodb+srv:// scheme." },
      )
      .optional(),
  ),
  JWT_SECRET: z.string().min(32).optional(),
  JWT_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(30),
  AUTH_ARGON2_MEMORY_KIB: z.coerce
    .number()
    .int()
    .min(ARGON2ID_LIMITS.minMemoryKiB)
    .max(ARGON2ID_LIMITS.maxMemoryKiB)
    .default(ARGON2ID_LIMITS.minMemoryKiB),
  AUTH_ARGON2_ITERATIONS: z.coerce
    .number()
    .int()
    .min(ARGON2ID_LIMITS.minIterations)
    .max(ARGON2ID_LIMITS.maxIterations)
    .default(2),
});

export type AppEnv = {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  corsOrigins: ReadonlySet<string>;
  mongodbUri: string | undefined;
  jwtSecret: string;
  jwtTtlSeconds: number;
  sessionTtlDays: number;
  authArgon2MemoryKiB: number;
  authArgon2Iterations: number;
  disableRateLimit?: boolean;
};

let cachedEnv: AppEnv | undefined;

export function parseEnv(rawEnv: NodeJS.ProcessEnv): AppEnv {
  const parsed = envSchema.safeParse(rawEnv);
  if (!parsed.success) {
    const formatted = z.prettifyError(parsed.error);
    throw new Error(`Invalid API environment configuration:\n${formatted}`);
  }

  if (parsed.data.NODE_ENV === "production" && !parsed.data.JWT_SECRET) {
    throw new Error(
      "JWT_SECRET (at least 32 characters) is required when NODE_ENV=production.",
    );
  }

  const jwtSecret =
    parsed.data.JWT_SECRET ?? randomBytes(32).toString("base64url");

  const mongodbUri =
    parsed.data.MONGODB_URI ??
    (parsed.data.NODE_ENV === "development"
      ? DEFAULT_DEV_MONGODB_URI
      : undefined);

  return {
    nodeEnv: parsed.data.NODE_ENV,
    host: parsed.data.HOST,
    port: parsed.data.PORT,
    corsOrigins: new Set(parsed.data.CORS_ORIGIN),
    mongodbUri,
    jwtSecret,
    jwtTtlSeconds: parsed.data.JWT_TTL_SECONDS,
    sessionTtlDays: parsed.data.SESSION_TTL_DAYS,
    authArgon2MemoryKiB: parsed.data.AUTH_ARGON2_MEMORY_KIB,
    authArgon2Iterations: parsed.data.AUTH_ARGON2_ITERATIONS,
  };
}

export function getEnv(): AppEnv {
  if (cachedEnv) {
    return cachedEnv;
  }

  cachedEnv = parseEnv(process.env);
  return cachedEnv;
}
