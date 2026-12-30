import { Router, type Router as ExpressRouter } from "express";
import { Types } from "mongoose";
import {
  getVaultResponseSchema,
  putVaultRequestSchema,
  putVaultResponseSchema,
  type ApiErrorResponse,
  type PutVaultRequest,
} from "@vaultzero/shared";
import type { AppEnv } from "../config/env.js";
import { recordAuditEvent } from "../lib/audit.js";
import {
  requireAuth,
  type AuthenticatedContext,
} from "../middleware/auth.js";
import { validateBody } from "../middleware/validate.js";
import { EncryptedVaultModel } from "../models/encrypted-vault.model.js";
import { VaultMetadataModel } from "../models/vault-metadata.model.js";

function getRequestId(locals: Record<string, unknown>): string | undefined {
  const value = locals["requestId"];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function getAuth(locals: Record<string, unknown>): AuthenticatedContext {
  return locals["auth"] as AuthenticatedContext;
}

function isDuplicateKeyError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === 11000
  );
}

export function createVaultRouter(env: AppEnv): ExpressRouter {
  const router = Router();

  router.use(requireAuth(env));

  router.get("/", async (_req, res) => {
    const auth = getAuth(res.locals);
    const requestId = getRequestId(res.locals);
    const userId = new Types.ObjectId(auth.userId);

    const [vault, metadata] = await Promise.all([
      EncryptedVaultModel.findOne({ userId }).sort({ updatedAt: -1 }).lean(),
      VaultMetadataModel.findOne({ userId })
        .sort({ currentRevision: -1 })
        .lean(),
    ]);

    if (!vault) {
      if (metadata && metadata.currentRevision > 0) {
        await recordAuditEvent(userId, "vault.conflict", auth.sessionId);
        const rollback: ApiErrorResponse = {
          error: {
            code: "CONFLICT",
            message: "Potential vault rollback detected on server storage.",
            ...(requestId ? { requestId } : {}),
            details: { currentRevision: [String(metadata.currentRevision)] },
          },
        };
        res.status(409).json(rollback);
        return;
      }

      const empty = getVaultResponseSchema.parse({
        vaultId: null,
        revision: 0,
        updatedAt: null,
        envelope: null,
      });
      res.status(200).json(empty);
      return;
    }

    if (metadata && vault.revision < metadata.currentRevision) {
      await recordAuditEvent(userId, "vault.conflict", auth.sessionId);
      const rollback: ApiErrorResponse = {
        error: {
          code: "CONFLICT",
          message: "Potential vault rollback detected on server storage.",
          ...(requestId ? { requestId } : {}),
          details: { currentRevision: [String(metadata.currentRevision)] },
        },
      };
      res.status(409).json(rollback);
      return;
    }

    const payload = getVaultResponseSchema.parse({
      vaultId: vault.vaultId,
      revision: vault.revision,
      updatedAt: vault.updatedAt.toISOString(),
      envelope: {
        version: vault.version,
        kdf: vault.kdf,
        kdfParams: vault.kdfParams,
        salt: vault.salt,
        cipher: vault.cipher,
        nonce: vault.nonce,
        ciphertext: vault.ciphertext,
        tag: vault.tag,
      },
    });

    res.status(200).json(payload);
  });

  router.put("/", validateBody(putVaultRequestSchema), async (req, res) => {
    const auth = getAuth(res.locals);
    const requestId = getRequestId(res.locals);
    const userId = new Types.ObjectId(auth.userId);
    const { vaultId, expectedRevision, envelope } = req.body as PutVaultRequest;
    const ciphertextSizeBytes = Math.floor((envelope.ciphertext.length * 3) / 4);
    const now = new Date();

    if (expectedRevision >= 0xffff_ffff) {
      const overflow: ApiErrorResponse = {
        error: {
          code: "CONFLICT",
          message: "Vault revision limit reached. Re-key or rotate vault identifier.",
          ...(requestId ? { requestId } : {}),
          details: { currentRevision: [String(expectedRevision)] },
        },
      };
      res.status(409).json(overflow);
      return;
    }

    if (expectedRevision === 0) {
      const [existingAny, existingMeta] = await Promise.all([
        EncryptedVaultModel.findOne({ userId }).lean(),
        VaultMetadataModel.findOne({ userId })
          .sort({ currentRevision: -1 })
          .lean(),
      ]);
      if (existingAny || (existingMeta && existingMeta.currentRevision > 0)) {
        await recordAuditEvent(userId, "vault.conflict", auth.sessionId);
        const conflict: ApiErrorResponse = {
          error: {
            code: "CONFLICT",
            message: "Vault revision conflict. Pull the latest encrypted vault and retry.",
            ...(requestId ? { requestId } : {}),
            details: {
              currentRevision: [
                String(
                  Math.max(
                    existingAny?.revision ?? 0,
                    existingMeta?.currentRevision ?? 0,
                  ),
                ),
              ],
            },
          },
        };
        res.status(409).json(conflict);
        return;
      }

      try {
        const created = await EncryptedVaultModel.create({
          userId,
          vaultId,
          revision: 1,
          version: envelope.version,
          kdf: envelope.kdf,
          kdfParams: envelope.kdfParams,
          salt: envelope.salt,
          cipher: envelope.cipher,
          nonce: envelope.nonce,
          ciphertext: envelope.ciphertext,
          tag: envelope.tag,
        });

        await VaultMetadataModel.findOneAndUpdate(
          { userId, vaultId },
          {
            $set: {
              currentRevision: 1,
              ciphertextSizeBytes,
              lastSyncedAt: now,
            },
          },
          { upsert: true, returnDocument: "after", runValidators: true },
        );

        await recordAuditEvent(userId, "vault.updated", auth.sessionId);

        res.status(200).json(
          putVaultResponseSchema.parse({
            vaultId: created.vaultId,
            revision: created.revision,
            updatedAt: created.updatedAt.toISOString(),
          }),
        );
        return;
      } catch (error) {
        if (isDuplicateKeyError(error)) {
          await recordAuditEvent(userId, "vault.conflict", auth.sessionId);
          const current = await EncryptedVaultModel.findOne({ userId, vaultId }).lean();
          const conflict: ApiErrorResponse = {
            error: {
              code: "CONFLICT",
              message: "Vault revision conflict. Pull the latest encrypted vault and retry.",
              ...(requestId ? { requestId } : {}),
              details: { currentRevision: [String(current?.revision ?? 1)] },
            },
          };
          res.status(409).json(conflict);
          return;
        }
        throw error;
      }
    }

    // Atomic optimistic concurrency control: succeeds ONLY if { userId, vaultId, revision } matches.
    const updated = await EncryptedVaultModel.findOneAndUpdate(
      { userId, vaultId, revision: expectedRevision },
      {
        $set: {
          version: envelope.version,
          kdf: envelope.kdf,
          kdfParams: envelope.kdfParams,
          salt: envelope.salt,
          cipher: envelope.cipher,
          nonce: envelope.nonce,
          ciphertext: envelope.ciphertext,
          tag: envelope.tag,
        },
        $inc: { revision: 1 },
      },
      { returnDocument: "after", runValidators: true },
    ).lean();

    if (!updated) {
      const current = await EncryptedVaultModel.findOne({ userId }).lean();
      await recordAuditEvent(userId, "vault.conflict", auth.sessionId);
      const conflict: ApiErrorResponse = {
        error: {
          code: "CONFLICT",
          message: "Vault revision conflict. Pull the latest encrypted vault and retry.",
          ...(requestId ? { requestId } : {}),
          details: { currentRevision: [String(current?.revision ?? 0)] },
        },
      };
      res.status(409).json(conflict);
      return;
    }

    await VaultMetadataModel.findOneAndUpdate(
      { userId, vaultId },
      {
        $set: {
          ciphertextSizeBytes,
          lastSyncedAt: now,
        },
        $max: {
          currentRevision: updated.revision,
        },
      },
      { upsert: true, returnDocument: "after", runValidators: true },
    );

    await recordAuditEvent(userId, "vault.updated", auth.sessionId);

    res.status(200).json(
      putVaultResponseSchema.parse({
        vaultId: updated.vaultId,
        revision: updated.revision,
        updatedAt: updated.updatedAt.toISOString(),
      }),
    );
  });

  return router;
}
