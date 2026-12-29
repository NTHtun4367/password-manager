import { Schema, model, type HydratedDocument, type Model, type Types } from "mongoose";
import type { AuditEventType } from "@vaultzero/shared";

/**
 * Privacy-conscious minimal audit event.
 * Deliberately excludes emails, IP addresses, user agents, payloads, and secrets.
 */
export interface AuditEvent {
  userId: Types.ObjectId;
  eventType: AuditEventType;
  sessionId: string | null;
  createdAt: Date;
}

const auditEventSchema = new Schema<AuditEvent>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "UserAccount",
      required: true,
      index: true,
    },
    eventType: {
      type: String,
      required: true,
      enum: [
        "account.registered",
        "auth.login_succeeded",
        "auth.login_failed",
        "vault.updated",
        "vault.conflict",
        "session.revoked",
        "backup.uploaded",
      ],
    },
    sessionId: {
      type: String,
      default: null,
    },
  },
  {
    collection: "audit_events",
    strict: true,
    timestamps: { createdAt: true, updatedAt: false },
    versionKey: false,
  },
);

auditEventSchema.index({ userId: 1, createdAt: -1 });

export type AuditEventDocument = HydratedDocument<AuditEvent>;

export const AuditEventModel: Model<AuditEvent> = model<AuditEvent>(
  "AuditEvent",
  auditEventSchema,
);
