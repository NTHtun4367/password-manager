import { z } from "zod";

export const healthStatusSchema = z.enum(["ok", "degraded"]);
export type HealthStatus = z.infer<typeof healthStatusSchema>;

export const dependencyStatusSchema = z.enum(["up", "down", "unchecked"]);
export type DependencyStatus = z.infer<typeof dependencyStatusSchema>;

export const healthResponseSchema = z.strictObject({
  status: healthStatusSchema,
  service: z.string().min(1),
  version: z.string().min(1),
  timestamp: z.iso.datetime(),
  checks: z.strictObject({
    database: dependencyStatusSchema,
  }),
});

export type HealthResponse = z.infer<typeof healthResponseSchema>;
