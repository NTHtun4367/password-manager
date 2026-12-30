import type { ErrorRequestHandler, RequestHandler } from "express";
import type { ApiErrorResponse } from "@vaultzero/shared";

function getRequestId(locals: Record<string, unknown>): string | undefined {
  const value = locals["requestId"];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export const notFoundHandler: RequestHandler = (_req, res) => {
  const requestId = getRequestId(res.locals);
  const body: ApiErrorResponse = {
    error: {
      code: "NOT_FOUND",
      message: "The requested resource was not found.",
      ...(requestId ? { requestId } : {}),
    },
  };
  res.status(404).json(body);
};

function isDatabaseUnavailableError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  const dbErrorNames = new Set([
    "MongoNotConnectedError",
    "MongoServerSelectionError",
    "MongoNetworkError",
    "MongoNetworkTimeoutError",
    "MongooseServerSelectionError",
  ]);
  if (dbErrorNames.has(err.name)) {
    return true;
  }
  return (
    err.message.includes("Client must be connected") ||
    err.message.includes("buffering timed out")
  );
}

export const errorHandler: ErrorRequestHandler = (err: unknown, _req, res, _next) => {
  const requestId = getRequestId(res.locals);

  // Never leak stack traces, database URIs, or sensitive request details to clients.
  const isMalformedJson =
    typeof err === "object" &&
    err !== null &&
    "type" in err &&
    err.type === "entity.parse.failed";

  if (isMalformedJson) {
    const body: ApiErrorResponse = {
      error: {
        code: "BAD_REQUEST",
        message: "Malformed JSON request payload.",
        ...(requestId ? { requestId } : {}),
      },
    };
    res.status(400).json(body);
    return;
  }

  const isPayloadTooLarge =
    typeof err === "object" &&
    err !== null &&
    "type" in err &&
    err.type === "entity.too.large";

  if (isPayloadTooLarge) {
    const body: ApiErrorResponse = {
      error: {
        code: "BAD_REQUEST",
        message: "Request payload exceeds the maximum allowed size.",
        ...(requestId ? { requestId } : {}),
      },
    };
    res.status(413).json(body);
    return;
  }

  if (isDatabaseUnavailableError(err)) {
    const body: ApiErrorResponse = {
      error: {
        code: "SERVICE_UNAVAILABLE",
        message:
          "Database is temporarily unavailable. Check MongoDB connection and retry.",
        ...(requestId ? { requestId } : {}),
      },
    };
    res.status(503).json(body);
    return;
  }

  const body: ApiErrorResponse = {
    error: {
      code: "INTERNAL_ERROR",
      message: "An unexpected internal error occurred.",
      ...(requestId ? { requestId } : {}),
    },
  };
  res.status(500).json(body);
};
