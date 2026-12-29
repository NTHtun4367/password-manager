import type { Types } from "mongoose";
import type { AuditEventType } from "@vaultzero/shared";
import { AuditEventModel } from "../models/audit-event.model.js";

/**
 * Writes a minimal privacy-conscious audit event without sensitive payloads.
 * Never throws into caller flows so audit logging cannot break availability.
 */
export async function recordAuditEvent(
  userId: Types.ObjectId | string,
  eventType: AuditEventType,
  sessionId: string | null = null,
): Promise<void> {
  try {
    await AuditEventModel.create({
      userId,
      eventType,
      sessionId,
    });
  } catch {
    // Intentionally swallow errors to avoid failing sync/auth requests or logging payloads.
  }
}
