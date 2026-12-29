import type { RequestHandler } from "express";
import type { z } from "zod";
import type { ApiErrorResponse } from "@vaultzero/shared";

export function validateBody<TSchema extends z.ZodType>(
  schema: TSchema,
): RequestHandler {
  return (req, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      const requestId =
        typeof res.locals["requestId"] === "string"
          ? res.locals["requestId"]
          : undefined;
      const details: Record<string, string[]> = {};
      for (const issue of parsed.error.issues) {
        const key = issue.path.length > 0 ? issue.path.join(".") : "_root";
        const existing = details[key] ?? [];
        existing.push(issue.message);
        details[key] = existing;
      }

      const body: ApiErrorResponse = {
        error: {
          code: "BAD_REQUEST",
          message: "Request payload failed validation.",
          ...(requestId ? { requestId } : {}),
          details,
        },
      };
      res.status(400).json(body);
      return;
    }

    req.body = parsed.data;
    next();
  };
}
