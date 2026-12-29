import { Schema, model, type HydratedDocument, type Model, type Types } from "mongoose";

/**
 * Stores ONLY the encrypted vault blob, cryptographic header parameters,
 * and optimistic concurrency revision counter. Plaintext vault contents and
 * Vault Encryption Keys must never be stored in this collection.
 */
export interface EncryptedVault {
  userId: Types.ObjectId;
  vaultId: string;
  revision: number;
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

const encryptedVaultSchema = new Schema<EncryptedVault>(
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
    revision: {
      type: Number,
      required: true,
      min: 1,
    },
    version: {
      type: Number,
      required: true,
      enum: [1],
    },
    kdf: {
      type: String,
      required: true,
      enum: ["argon2id"],
    },
    kdfParams: {
      type: kdfParamsSubSchema,
      required: true,
    },
    salt: {
      type: String,
      required: true,
      minlength: 43,
      maxlength: 43,
    },
    cipher: {
      type: String,
      required: true,
      enum: ["aes-256-gcm"],
    },
    nonce: {
      type: String,
      required: true,
      minlength: 16,
      maxlength: 16,
    },
    ciphertext: {
      type: String,
      required: true,
      minlength: 1,
    },
    tag: {
      type: String,
      required: true,
      minlength: 22,
      maxlength: 22,
    },
  },
  {
    collection: "encrypted_vaults",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

encryptedVaultSchema.index({ userId: 1, vaultId: 1 }, { unique: true });

export type EncryptedVaultDocument = HydratedDocument<EncryptedVault>;

export const EncryptedVaultModel: Model<EncryptedVault> = model<EncryptedVault>(
  "EncryptedVault",
  encryptedVaultSchema,
);
