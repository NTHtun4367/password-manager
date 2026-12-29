import { Schema, model, type HydratedDocument, type Model, type Types } from "mongoose";

export interface EncryptedBackupRecord {
  userId: Types.ObjectId;
  format: "vaultzero-backup";
  version: 1;
  entryCount: number;
  envelopeSha256: string;
  backupCreatedAt: Date;
  envelope: {
    version: 1;
    kdf: "argon2id";
    kdfParams: {
      memoryKiB: number;
      iterations: number;
      parallelism: number;
    };
    salt: string;
    cipher: "aes-256-gcm";
    nonce: string;
    ciphertext: string;
    tag: string;
  };
  createdAt: Date;
  updatedAt: Date;
}

const kdfParamsSubSchema = new Schema(
  {
    memoryKiB: { type: Number, required: true, min: 19_456, max: 1_048_576 },
    iterations: { type: Number, required: true, min: 2, max: 16 },
    parallelism: { type: Number, required: true, min: 1, max: 16 },
  },
  { _id: false, strict: true },
);

const envelopeSubSchema = new Schema(
  {
    version: { type: Number, required: true, enum: [1] },
    kdf: { type: String, required: true, enum: ["argon2id"] },
    kdfParams: { type: kdfParamsSubSchema, required: true },
    salt: { type: String, required: true, minlength: 43, maxlength: 43 },
    cipher: { type: String, required: true, enum: ["aes-256-gcm"] },
    nonce: { type: String, required: true, minlength: 16, maxlength: 16 },
    ciphertext: { type: String, required: true, minlength: 1 },
    tag: { type: String, required: true, minlength: 22, maxlength: 22 },
  },
  { _id: false, strict: true },
);

const encryptedBackupSchema = new Schema<EncryptedBackupRecord>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "UserAccount",
      required: true,
      index: true,
    },
    format: {
      type: String,
      required: true,
      enum: ["vaultzero-backup"],
    },
    version: {
      type: Number,
      required: true,
      enum: [1],
    },
    entryCount: {
      type: Number,
      required: true,
      min: 0,
    },
    envelopeSha256: {
      type: String,
      required: true,
      match: /^[0-9a-f]{64}$/,
    },
    backupCreatedAt: {
      type: Date,
      required: true,
    },
    envelope: {
      type: envelopeSubSchema,
      required: true,
    },
  },
  {
    collection: "encrypted_backups",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

encryptedBackupSchema.index({ userId: 1, createdAt: -1 });

export type EncryptedBackupDocument = HydratedDocument<EncryptedBackupRecord>;

export const EncryptedBackupModel: Model<EncryptedBackupRecord> =
  model<EncryptedBackupRecord>("EncryptedBackup", encryptedBackupSchema);
