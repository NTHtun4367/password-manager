import "dotenv/config";
import { z } from "zod";

const originListSchema = z
  .string()
  .default("http://127.0.0.1:3000,http://localhost:3000")
  .transform((raw) =>
    raw
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0),
  )
  .refine(
    (origins) =>
      origins.length > 0 &&
      origins.every((origin) => {
        if (origin === "*") return false;
        try {
          const parsed = new URL(origin);
          return parsed.protocol === "http:" || parsed.protocol === "https:";
        } catch {
          return false;
        }
      }),
    {
      error: "CORS_ORIGIN must be a comma-separated list of explicit http(s) origins (wildcards are disallowed).",
    },
  );

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().min(1).default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  CORS_ORIGIN: originListSchema,
  MONGODB_URI: z
    .string()
    .min(1)
    .refine(
      (value) => value.startsWith("mongodb://") || value.startsWith("mongodb+srv://"),
      { error: "MONGODB_URI must use the mongodb:// or mongodb+srv:// scheme." },
    )
    .optional(),
});

export type AppEnv = {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  corsOrigins: ReadonlySet<string>;
  mongodbUri: string | undefined;
};

let cachedEnv: AppEnv | undefined;

export function getEnv(): AppEnv {
  if (cachedEnv) {
    return cachedEnv;
  }

  const parsed = envSchema.safeParse(process.env);
  if (!parsed.success) {
    const formatted = z.prettifyError(parsed.error);
    throw new Error(`Invalid API environment configuration:\n${formatted}`);
  }

  cachedEnv = {
    nodeEnv: parsed.data.NODE_ENV,
    host: parsed.data.HOST,
    port: parsed.data.PORT,
    corsOrigins: new Set(parsed.data.CORS_ORIGIN),
    mongodbUri: parsed.data.MONGODB_URI,
  };

  return cachedEnv;
}
