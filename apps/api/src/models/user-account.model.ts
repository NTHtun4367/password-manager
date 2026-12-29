import { Schema, model, type HydratedDocument, type Model } from "mongoose";

export interface UserAccount {
  email: string;
  authVerifier: string;
  kdf: "argon2id";
  kdfSalt: string;
  kdfParams: {
    memoryKiB: number;
    iterations: number;
    parallelism: number;
  };
  status: "active" | "disabled";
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

const userAccountSchema = new Schema<UserAccount>(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      maxlength: 320,
    },
    authVerifier: {
      type: String,
      required: true,
      select: false,
    },
    kdf: {
      type: String,
      required: true,
      enum: ["argon2id"],
      default: "argon2id",
    },
    kdfSalt: {
      type: String,
      required: true,
      minlength: 43,
      maxlength: 43,
    },
    kdfParams: {
      type: kdfParamsSubSchema,
      required: true,
    },
    status: {
      type: String,
      required: true,
      enum: ["active", "disabled"],
      default: "active",
    },
  },
  {
    collection: "user_accounts",
    strict: true,
    timestamps: true,
    versionKey: false,
  },
);

export type UserAccountDocument = HydratedDocument<UserAccount>;

export const UserAccountModel: Model<UserAccount> = model<UserAccount>(
  "UserAccount",
  userAccountSchema,
);
