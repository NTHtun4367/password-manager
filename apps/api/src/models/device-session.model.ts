import { Schema, model, type HydratedDocument, type Model, type Types } from "mongoose";

export interface DeviceSession {
  userId: Types.ObjectId;
  sessionId: string;
  deviceName: string;
  refreshTokenHash: string | null;
  revokedAt: Date | null;
  lastSeenAt: Date;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const deviceSessionSchema = new Schema<DeviceSession>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "UserAccount",
      required: true,
      index: true,
    },
    sessionId: {
      type: String,
      required: true,
      unique: true,
    },
    deviceName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 128,
      default: "Unknown Device",
    },
    refreshTokenHash: {
      type: String,
      default: null,
      select: false,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    lastSeenAt: {
      type: Date,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    collection: "device_sessions",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

// Automatic MongoDB TTL cleanup once expiresAt passes.
deviceSessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
deviceSessionSchema.index({ userId: 1, revokedAt: 1 });

export type DeviceSessionDocument = HydratedDocument<DeviceSession>;

export const DeviceSessionModel: Model<DeviceSession> = model<DeviceSession>(
  "DeviceSession",
  deviceSessionSchema,
);
