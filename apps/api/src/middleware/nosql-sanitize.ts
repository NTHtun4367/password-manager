import type { RequestHandler } from "express";
import type { ApiErrorResponse } from "@vaultzero/shared";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isUnsafeKeyName(key: string): boolean {
  if (key.startsWith("$") || key.includes(".") || FORBIDDEN_KEYS.has(key)) {
    return true;
  }

  // Express 5 defaults to the "simple" query parser, leaving bracketed keys like
  // "filter[$ne]" flat. Inspect bracket segments too so operator/prototype keys fail closed.
  const bracketPattern = /\[([^\]]*)\]/g;
  let match: RegExpExecArray | null;
  while ((match = bracketPattern.exec(key)) !== null) {
    const segment = match[1] ?? "";
    if (
      segment.startsWith("$") ||
      segment.includes(".") ||
      FORBIDDEN_KEYS.has(segment)
    ) {
      return true;
    }
  }
  return false;
}

function containsUnsafeKey(value: unknown, depth = 0): boolean {
  if (depth > 16 || value === null || typeof value !== "object") {
    return false;
  }

  if (Array.isArray(value)) {
    return value.some((item) => containsUnsafeKey(item, depth + 1));
  }

  for (const key of Object.keys(value)) {
    if (isUnsafeKeyName(key)) {
      return true;
    }
    const nested = (value as Record<string, unknown>)[key];
    if (containsUnsafeKey(nested, depth + 1)) {
      return true;
    }
  }

  return false;
}

/**
 * Rejects requests containing MongoDB operator keys (`$...`), dotted paths (`.`),
 * or prototype-pollution keys across body, query, and params.
 */
export const rejectUnsafeMongoKeys: RequestHandler = (req, res, next) => {
  if (
    containsUnsafeKey(req.body) ||
    containsUnsafeKey(req.query) ||
    containsUnsafeKey(req.params)
  ) {
    const requestId =
      typeof res.locals["requestId"] === "string"
        ? res.locals["requestId"]
        : undefined;
    const body: ApiErrorResponse = {
      error: {
        code: "BAD_REQUEST",
        message: "Request contains disallowed property keys.",
        ...(requestId ? { requestId } : {}),
      },
    };
    res.status(400).json(body);
    return;
  }

  next();
};
