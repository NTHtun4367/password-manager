import { Schema, model, type HydratedDocument, type Model, type Types } from "mongoose";

export interface VaultMetadata {
  userId: Types.ObjectId;
  vaultId: string;
  currentRevision: number;
  ciphertextSizeBytes: number;
  lastSyncedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const vaultMetadataSchema = new Schema<VaultMetadata>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "UserAccount",
      required: true,
      index: true,
    },
    vaultId: {
      type: String,
      required: true,
      trim: true,
      maxlength: 128,
    },
    currentRevision: {
      type: Number,
      required: true,
      min: 0,
      default: 0,
    },
    ciphertextSizeBytes: {
      type: Number,
      required: true,
      min: 0,
      default: 0,
    },
    lastSyncedAt: {
      type: Date,
      default: null,
    },
  },
  {
    collection: "vault_metadata",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

vaultMetadataSchema.index({ userId: 1, vaultId: 1 }, { unique: true });

export type VaultMetadataDocument = HydratedDocument<VaultMetadata>;

export const VaultMetadataModel: Model<VaultMetadata> = model<VaultMetadata>(
  "VaultMetadata",
  vaultMetadataSchema,
);
