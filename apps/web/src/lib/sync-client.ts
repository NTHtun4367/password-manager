import {
  ARGON2ID_PRODUCTION_PROFILE,
  KdfDowngradeError,
  assertArgon2idMinimumFloor,
  assertEnvelopeMeetsKdfFloor,
  decodeBase64Url,
  deriveVaultKeysAsync,
  encodeBase64Url,
  randomBytes,
  zeroize,
} from "@vaultzero/crypto";
import {
  API_PREFIX,
  CRYPTO_BYTE_LENGTHS,
  authSessionResponseSchema,
  getVaultResponseSchema,
  listSessionsResponseSchema,
  preloginResponseSchema,
  putVaultResponseSchema,
  type Argon2idParams,
  type AuthSessionResponse,
  type DeviceSessionSummary,
  type EncryptedVaultEnvelope,
  type GetVaultResponse,
} from "@vaultzero/shared";

export type SyncResult<T> =
  | { status: "ok"; data: T }
  | { status: "offline"; message: string }
  | { status: "unauthorized"; message: string }
  | { status: "conflict"; currentRevision: number; message: string }
  | {
      status: "rollback";
      currentRevision: number;
      expectedMinRevision: number;
      message: string;
    }
  | { status: "error"; message: string };

export interface PullVaultOptions {
  accountId?: string;
  minRevision?: number;
}

export interface SyncClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  kdfParams?: Argon2idParams;
}

const DEFAULT_API_ORIGIN = "http://localhost:4000";

export function resolveApiBaseUrl(rawUrl?: string): string {
  const candidate = (
    rawUrl ??
    process.env.NEXT_PUBLIC_API_URL ??
    process.env.NEXT_PUBLIC_API_BASE_URL ??
    DEFAULT_API_ORIGIN
  )
    .trim()
    .replace(/\/+$/, "");

  if (candidate.length === 0) {
    return `${DEFAULT_API_ORIGIN}${API_PREFIX}`;
  }
  if (candidate.endsWith(API_PREFIX)) {
    return candidate;
  }
  return `${candidate}${API_PREFIX}`;
}

function isNetworkError(error: unknown): boolean {
  return error instanceof TypeError;
}

function extractCurrentRevision(body: unknown): number {
  if (
    typeof body === "object" &&
    body !== null &&
    "error" in body &&
    typeof body.error === "object" &&
    body.error !== null &&
    "details" in body.error &&
    typeof body.error.details === "object" &&
    body.error.details !== null &&
    "currentRevision" in body.error.details &&
    Array.isArray(body.error.details.currentRevision)
  ) {
    const first = body.error.details.currentRevision[0];
    const parsed = Number(first);
    if (Number.isInteger(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  return 0;
}

/**
 * Zero-knowledge sync HTTP client.
 * - Derives AuthKey client-side via Argon2id + HKDF-SHA-256; NEVER transmits
 *   the master password or VaultEncryptionKey.
 * - Keeps JWT access tokens strictly in caller memory (never localStorage/sessionStorage).
 * - Handles offline/network errors gracefully without throwing.
 */
export class ZeroKnowledgeSyncClient {
  readonly #baseUrl: string;
  readonly #fetch: typeof fetch;
  readonly #kdfParams: Argon2idParams;
  readonly #highestVerifiedRevisions = new Map<string, number>();

  constructor(options: SyncClientOptions = {}) {
    this.#baseUrl = resolveApiBaseUrl(options.baseUrl);
    this.#fetch = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.#kdfParams = options.kdfParams ?? ARGON2ID_PRODUCTION_PROFILE;
  }

  get baseUrl(): string {
    return this.#baseUrl;
  }

  getHighestVerifiedRevision(accountId: string): number {
    return this.#highestVerifiedRevisions.get(accountId) ?? 0;
  }

  recordVerifiedRevision(accountId: string, revision: number): void {
    if (!accountId || !Number.isInteger(revision) || revision < 0) {
      return;
    }
    const prev = this.#highestVerifiedRevisions.get(accountId) ?? 0;
    if (revision > prev) {
      this.#highestVerifiedRevisions.set(accountId, revision);
    }
  }

  async #requestJson(
    path: string,
    init: RequestInit,
  ): Promise<
    | { ok: true; status: number; data: unknown }
    | { ok: false; result: Exclude<SyncResult<never>, { status: "ok" }> }
  > {
    let response: Response;
    try {
      response = await this.#fetch(`${this.#baseUrl}${path}`, {
        credentials: "include",
        ...init,
      });
    } catch (error) {
      if (isNetworkError(error)) {
        return {
          ok: false,
          result: {
            status: "offline",
            message: `Sync server is unreachable at ${this.#baseUrl}. Local vault remains available offline.`,
          },
        };
      }
      return {
        ok: false,
        result: { status: "error", message: "Sync request failed unexpectedly." },
      };
    }

    if (response.status === 204) {
      return { ok: true, status: 204, data: null };
    }

    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }

    if (response.status === 401) {
      return {
        ok: false,
        result: {
          status: "unauthorized",
          message: "Sync session expired or unauthorized. Please sign in again.",
        },
      };
    }

    if (response.status === 409) {
      return {
        ok: false,
        result: {
          status: "conflict",
          currentRevision: extractCurrentRevision(body),
          message: "Remote vault has a newer revision. Pull and resolve the conflict before pushing.",
        },
      };
    }

    if (!response.ok) {
      const serverMsg =
        typeof body === "object" &&
        body !== null &&
        "error" in body &&
        typeof body.error === "object" &&
        body.error !== null &&
        "message" in body.error &&
        typeof body.error.message === "string"
          ? body.error.message
          : "Sync server rejected the request.";
      return { ok: false, result: { status: "error", message: serverMsg } };
    }

    return { ok: true, status: response.status, data: body };
  }

  async register(
    email: string,
    masterPassword: string,
    deviceName: string,
  ): Promise<SyncResult<AuthSessionResponse>> {
    const salt = randomBytes(CRYPTO_BYTE_LENGTHS.salt);
    const derived = await deriveVaultKeysAsync(masterPassword, salt, this.#kdfParams);
    let authKeyB64: string;
    try {
      authKeyB64 = encodeBase64Url(derived.authKey);
    } finally {
      // Zeroize both keys immediately after encoding AuthKey for transmission.
      zeroize(derived.vaultEncryptionKey);
      zeroize(derived.authKey);
    }

    const res = await this.#requestJson("/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        authKey: authKeyB64,
        kdfSalt: encodeBase64Url(salt),
        kdfParams: this.#kdfParams,
        deviceName,
      }),
    });
    if (!res.ok) {
      return res.result;
    }

    const parsed = authSessionResponseSchema.safeParse(res.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid registration response from server." };
    }
    return { status: "ok", data: parsed.data };
  }

  async login(
    email: string,
    masterPassword: string,
    deviceName: string,
  ): Promise<SyncResult<AuthSessionResponse>> {
    const preloginRes = await this.#requestJson("/auth/prelogin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    if (!preloginRes.ok) {
      return preloginRes.result;
    }

    try {
      if (
        typeof preloginRes.data === "object" &&
        preloginRes.data !== null
      ) {
        const raw = preloginRes.data as Record<string, unknown>;
        assertEnvelopeMeetsKdfFloor({
          kdf: raw["kdf"],
          kdfParams: raw["kdfParams"],
          salt: raw["kdfSalt"],
        });
        assertArgon2idMinimumFloor(raw["kdfParams"]);
      }
    } catch (error) {
      if (error instanceof KdfDowngradeError) {
        return { status: "error", message: error.message };
      }
      throw error;
    }

    const prelogin = preloginResponseSchema.safeParse(preloginRes.data);
    if (!prelogin.success) {
      return { status: "error", message: "Invalid prelogin response from server." };
    }

    const salt = decodeBase64Url(prelogin.data.kdfSalt);
    const derived = await deriveVaultKeysAsync(
      masterPassword,
      salt,
      prelogin.data.kdfParams,
    );
    let authKeyB64: string;
    try {
      authKeyB64 = encodeBase64Url(derived.authKey);
    } finally {
      zeroize(derived.vaultEncryptionKey);
      zeroize(derived.authKey);
    }

    const loginRes = await this.#requestJson("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        authKey: authKeyB64,
        deviceName,
      }),
    });
    if (!loginRes.ok) {
      return loginRes.result;
    }

    const parsed = authSessionResponseSchema.safeParse(loginRes.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid login response from server." };
    }
    return { status: "ok", data: parsed.data };
  }

  /**
   * Mints a fresh short-lived in-memory access token using the rotating
   * HttpOnly, SameSite=Strict refresh cookie (never stored in localStorage).
   */
  async refreshSession(): Promise<SyncResult<AuthSessionResponse>> {
    const res = await this.#requestJson("/auth/refresh", {
      method: "POST",
    });
    if (!res.ok) {
      return res.result;
    }

    const parsed = authSessionResponseSchema.safeParse(res.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid session refresh response from server." };
    }
    return { status: "ok", data: parsed.data };
  }

  /**
   * Revokes the current device session on the server and clears the HttpOnly cookie.
   */
  async logout(): Promise<SyncResult<null>> {
    const res = await this.#requestJson("/auth/logout", {
      method: "POST",
    });
    if (!res.ok) {
      return res.result;
    }
    return { status: "ok", data: null };
  }

  async pullVault(
    accessToken: string,
    options: PullVaultOptions = {},
  ): Promise<SyncResult<GetVaultResponse>> {
    const res = await this.#requestJson("/vault", {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      return res.result;
    }

    if (
      typeof res.data === "object" &&
      res.data !== null &&
      "envelope" in res.data &&
      (res.data as { envelope: unknown }).envelope !== null
    ) {
      try {
        assertEnvelopeMeetsKdfFloor((res.data as { envelope: unknown }).envelope);
      } catch (error) {
        if (error instanceof KdfDowngradeError) {
          return { status: "error", message: error.message };
        }
        throw error;
      }
    }

    const parsed = getVaultResponseSchema.safeParse(res.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid encrypted vault response from server." };
    }

    const trackedMin = options.accountId
      ? (this.#highestVerifiedRevisions.get(options.accountId) ?? 0)
      : 0;
    const expectedMinRevision = Math.max(trackedMin, options.minRevision ?? 0);
    if (parsed.data.revision < expectedMinRevision) {
      return {
        status: "rollback",
        currentRevision: parsed.data.revision,
        expectedMinRevision,
        message: `Potential vault rollback detected: server returned revision ${parsed.data.revision}, which is lower than the last verified revision ${expectedMinRevision}.`,
      };
    }

    return { status: "ok", data: parsed.data };
  }

  async pushVault(
    accessToken: string,
    vaultId: string,
    expectedRevision: number,
    envelope: EncryptedVaultEnvelope,
  ): Promise<SyncResult<{ vaultId: string; revision: number; updatedAt: string }>> {
    const res = await this.#requestJson("/vault", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({ vaultId, expectedRevision, envelope }),
    });
    if (!res.ok) {
      return res.result;
    }

    const parsed = putVaultResponseSchema.safeParse(res.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid vault push response from server." };
    }
    return { status: "ok", data: parsed.data };
  }

  async listSessions(
    accessToken: string,
  ): Promise<SyncResult<DeviceSessionSummary[]>> {
    const res = await this.#requestJson("/sessions", {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      return res.result;
    }

    const parsed = listSessionsResponseSchema.safeParse(res.data);
    if (!parsed.success) {
      return { status: "error", message: "Invalid sessions response from server." };
    }
    return { status: "ok", data: parsed.data.sessions };
  }

  async revokeSession(
    accessToken: string,
    sessionId: string,
  ): Promise<SyncResult<null>> {
    const res = await this.#requestJson(`/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      return res.result;
    }
    return { status: "ok", data: null };
  }
}
