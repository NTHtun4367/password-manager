import { Schema, model, type HydratedDocument, type Model } from "mongoose";

/**
 * Minimal scaffold model solely to verify Mongoose schema definitions in Step 0.
 * Zero-knowledge account and encrypted vault models will be added in later steps.
 */
export interface SystemMetadata {
  key: string;
  value: string;
  createdAt: Date;
  updatedAt: Date;
}

const systemMetadataSchema = new Schema<SystemMetadata>(
  {
    key: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },
    value: {
      type: String,
      required: true,
    },
  },
  {
    collection: "system_metadata",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

export type SystemMetadataDocument = HydratedDocument<SystemMetadata>;

export const SystemMetadataModel: Model<SystemMetadata> = model<SystemMetadata>(
  "SystemMetadata",
  systemMetadataSchema,
);
