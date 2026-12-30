"use client";

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import {
  AlertTriangle,
  Cloud,
  Eye,
  EyeOff,
  Lock,
  Upload,
} from "lucide-react";
import {
  CryptoAuthenticationError,
  openVaultEnvelope,
  verifyVaultMasterPassword,
  zeroize,
} from "@vaultzero/crypto";
import type {
  AuthSessionResponse,
  DeviceSessionSummary,
} from "@vaultzero/shared";
import { VaultZeroLogo } from "@/components/brand/VaultZeroLogo";
import { ThemeToggle } from "@/components/theme/ThemeToggle";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  SecretClipboardController,
  type ClipboardStatus,
} from "@/lib/clipboard";
import { ZeroKnowledgeSyncClient } from "@/lib/sync-client";
import { estimatePasswordEntropyBits } from "@/lib/vault-entries";
import {
  DEFAULT_AUTO_LOCK_TIMEOUT_MS,
  MIN_MASTER_PASSWORD_LENGTH,
  VaultSessionManager,
  type VaultLockReason,
  type VaultSessionSnapshot,
} from "@/lib/vault-session";
import { createBrowserVaultStorage } from "@/lib/vault-storage";
import { RestoreBackupDialog } from "./BackupDialogs";
import {
  LOCAL_ONLY_SYNC_STATUS,
  SyncDialog,
  SyncErrorBanner,
  SyncStatusBadge,
  type SyncStatus,
} from "./SyncPanel";
import { VaultWorkspace } from "./VaultWorkspace";

const INITIAL_SNAPSHOT: VaultSessionSnapshot = Object.freeze({
  status: "initializing",
  storageMode: "memory-only",
  isBusy: true,
  error: null,
  lastLockReason: null,
  entryCount: 0,
  revision: null,
  autoLockTimeoutMs: DEFAULT_AUTO_LOCK_TIMEOUT_MS,
  entries: Object.freeze([]),
});

const LOCK_REASON_LABELS: Record<VaultLockReason, string> = {
  manual: "Vault locked manually.",
  inactivity: "Auto-locked after inactivity timeout.",
  suspend: "Auto-locked when the system entered sleep/suspend.",
  "lock-screen": "Auto-locked when the OS screen was locked.",
  pagehide: "Auto-locked when the page was hidden.",
};

function BrandHeader({
  storageLabel,
  syncStatus,
  onOpenSync,
}: {
  storageLabel: string;
  syncStatus: SyncStatus;
  onOpenSync: () => void;
}) {
  return (
    <>
      <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b bg-card/80 px-4 backdrop-blur-md sm:px-6">
        <VaultZeroLogo
          size={32}
          showWordmark
          subtitle="Zero-Knowledge Vault"
        />

        <div className="flex items-center gap-2.5">
          <SyncStatusBadge status={syncStatus} onClick={onOpenSync} />
          <span className="hidden rounded-full border bg-muted/60 px-2.5 py-1 text-[11px] font-medium text-muted-foreground md:inline-flex">
            {storageLabel}
          </span>
          <ThemeToggle />
        </div>
      </header>
      <SyncErrorBanner status={syncStatus} onOpenSync={onOpenSync} />
    </>
  );
}

function PasswordStrengthMeter({ password }: { password: string }) {
  if (!password) {
    return null;
  }
  const bits = estimatePasswordEntropyBits(password);
  const score = bits >= 90 ? 4 : bits >= 68 ? 3 : bits >= 48 ? 2 : 1;
  const label =
    score === 4
      ? "Very strong"
      : score === 3
        ? "Strong"
        : score === 2
          ? "Good"
          : "Weak";
  const barColor =
    score === 4
      ? "bg-success"
      : score === 3
        ? "bg-primary"
        : score === 2
          ? "bg-warning"
          : "bg-destructive";

  return (
    <div className="flex flex-col gap-1.5 pt-0.5">
      <div className="grid grid-cols-4 gap-1.5">
        {[1, 2, 3, 4].map((segment) => (
          <div
            key={segment}
            className={`h-1.5 rounded-full transition-colors ${
              segment <= score ? barColor : "bg-muted"
            }`}
          />
        ))}
      </div>
      <div className="flex items-center justify-between text-[11px] text-muted-foreground">
        <span>Strength: {label}</span>
        <span className="font-mono tabular-nums">~{bits} bits</span>
      </div>
    </div>
  );
}

export function VaultLifecycleShell() {
  const managerRef = useRef<VaultSessionManager | null>(null);
  const clipboardRef = useRef<SecretClipboardController | null>(null);
  const syncClientRef = useRef<ZeroKnowledgeSyncClient | null>(null);
  const syncSessionRef = useRef<AuthSessionResponse | null>(null);
  const remoteRevisionRef = useRef<number>(0);
  const pushChainRef = useRef<Promise<void>>(Promise.resolve());
  const storeListenersRef = useRef(new Set<() => void>());

  const [syncClient] = useState(() => new ZeroKnowledgeSyncClient());
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [clipboardStatus, setClipboardStatus] = useState<ClipboardStatus | null>(
    null,
  );
  const [showRestoreDialog, setShowRestoreDialog] = useState(false);
  const [showSyncDialog, setShowSyncDialog] = useState(false);
  const [syncSession, setSyncSession] = useState<AuthSessionResponse | null>(null);
  const [syncDevices, setSyncDevices] = useState<DeviceSessionSummary[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus>(LOCAL_ONLY_SYNC_STATUS);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncDialogMessage, setSyncDialogMessage] = useState<string | null>(null);
  const [syncDialogError, setSyncDialogError] = useState<string | null>(null);
  const lastActivityAtRef = useRef(0);

  const subscribe = useCallback((listener: () => void) => {
    const listeners = storeListenersRef.current;
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);

  const getSnapshot = useCallback(
    () => (managerRef.current ? managerRef.current.getSnapshot() : INITIAL_SNAPSHOT),
    [],
  );

  const setActiveSyncSession = useCallback((next: AuthSessionResponse | null) => {
    syncSessionRef.current = next;
    setSyncSession(next);
    if (!next) {
      setSyncDevices([]);
      remoteRevisionRef.current = 0;
    }
  }, []);

  const setSyncedStatus = useCallback(
    (email: string, remoteRevision: number, lastSyncedAt: string | null) => {
      remoteRevisionRef.current = remoteRevision;
      setSyncStatus({
        state: "synced",
        label: "Synced with MongoDB",
        message: null,
        email,
        remoteRevision,
        lastSyncedAt,
      });
    },
    [],
  );

  const setSyncErrorStatus = useCallback((message: string, label = "Sync Error") => {
    const active = syncSessionRef.current;
    setSyncStatus({
      state: "error",
      label,
      message,
      email: active?.user.email ?? null,
      remoteRevision: remoteRevisionRef.current,
      lastSyncedAt: null,
    });
  }, []);

  const refreshAccessSession = useCallback(async (): Promise<AuthSessionResponse | null> => {
    const client = syncClientRef.current;
    if (!client) return null;
    const refreshed = await client.refreshSession();
    if (refreshed.status !== "ok") {
      return null;
    }
    setActiveSyncSession(refreshed.data);
    return refreshed.data;
  }, [setActiveSyncSession]);

  const pullVaultWithRollbackGuard = useCallback(
    async (session: AuthSessionResponse) => {
      const client = syncClientRef.current;
      const manager = managerRef.current;
      if (!client || !manager) {
        return {
          status: "error" as const,
          message: "Sync client unavailable.",
        };
      }
      const minRevision = Math.max(
        manager.getVerifiedSyncRevision(session.user.id),
        client.getHighestVerifiedRevision(session.user.id),
      );
      let result = await client.pullVault(session.accessToken, {
        accountId: session.user.id,
        minRevision,
      });
      if (result.status === "unauthorized") {
        const refreshed = await refreshAccessSession();
        if (refreshed) {
          result = await client.pullVault(refreshed.accessToken, {
            accountId: refreshed.user.id,
            minRevision,
          });
        }
      }
      return result;
    },
    [refreshAccessSession],
  );

  const refreshSyncDevices = useCallback(async (accessToken: string) => {
    const client = syncClientRef.current;
    if (!client) return;
    const result = await client.listSessions(accessToken);
    if (result.status === "ok") {
      setSyncDevices(result.data);
    }
  }, []);

  const performSyncPush = useCallback(async (): Promise<{
    ok: boolean;
    message: string;
  }> => {
    const client = syncClientRef.current;
    const session = syncSessionRef.current;
    const manager = managerRef.current;
    if (!client || !session) {
      return { ok: false, message: "Sign in to sync before pushing." };
    }
    if (!manager || manager.getSnapshot().status !== "unlocked") {
      return { ok: false, message: "Unlock the vault before pushing changes." };
    }

    const localRecord = await manager.getEncryptedRecord();
    if (!localRecord) {
      const message = "No local encrypted vault record is available to push.";
      setSyncErrorStatus(message);
      return { ok: false, message };
    }

    const expectedRevision = remoteRevisionRef.current;
    const targetRevision = expectedRevision + 1;
    let recordToPush = localRecord;
    let mutationSeq = manager.getMutationSeq();

    // Ensure the envelope AAD matches the sync server's { accountId, vaultId, revision }.
    if (
      localRecord.accountId !== session.user.id ||
      localRecord.revision !== targetRevision
    ) {
      const sealed = await manager.sealForSync(session.user.id, targetRevision);
      if (!sealed.ok) {
        setSyncErrorStatus(sealed.error);
        return { ok: false, message: sealed.error };
      }
      recordToPush = sealed.record;
      mutationSeq = sealed.mutationSeq;
    }

    setSyncStatus({
      state: "syncing",
      label: "Syncing…",
      message: null,
      email: session.user.email,
      remoteRevision: expectedRevision,
      lastSyncedAt: null,
    });

    let res = await client.pushVault(
      session.accessToken,
      recordToPush.vaultId,
      expectedRevision,
      recordToPush.envelope,
    );

    if (res.status === "unauthorized") {
      const refreshed = await refreshAccessSession();
      if (refreshed) {
        res = await client.pushVault(
          refreshed.accessToken,
          recordToPush.vaultId,
          expectedRevision,
          recordToPush.envelope,
        );
      }
    }

    if (res.status === "unauthorized") {
      setActiveSyncSession(null);
      setSyncErrorStatus(res.message);
      return { ok: false, message: res.message };
    }
    if (res.status === "conflict") {
      if (res.currentRevision >= remoteRevisionRef.current) {
        remoteRevisionRef.current = res.currentRevision;
      }
      const message = `${res.message} (server revision: ${res.currentRevision}).`;
      setSyncErrorStatus(message);
      return { ok: false, message };
    }
    if (res.status !== "ok") {
      setSyncErrorStatus(res.message);
      return { ok: false, message: res.message };
    }

    const confirmedRecord = {
      ...recordToPush,
      revision: res.data.revision,
      updatedAt: res.data.updatedAt,
    };
    await manager.commitSyncedRecord(confirmedRecord, mutationSeq);
    client.recordVerifiedRevision(session.user.id, res.data.revision);
    setSyncedStatus(session.user.email, res.data.revision, res.data.updatedAt);

    return {
      ok: true,
      message: `Synced with MongoDB (server revision ${res.data.revision}).`,
    };
  }, [refreshAccessSession, setActiveSyncSession, setSyncErrorStatus, setSyncedStatus]);

  const enqueueSyncPush = useCallback((): Promise<{ ok: boolean; message: string }> => {
    const nextTask = pushChainRef.current.then(
      () => performSyncPush(),
      () => performSyncPush(),
    );
    pushChainRef.current = nextTask.then(
      () => undefined,
      () => undefined,
    );
    return nextTask;
  }, [performSyncPush]);

  useEffect(() => {
    syncClientRef.current = syncClient;

    const notify = () => {
      for (const listener of storeListenersRef.current) {
        listener();
      }
    };

    const desktopBridge = window.vaultDesktop;
    const storage = createBrowserVaultStorage(desktopBridge);

    const clipboardController = new SecretClipboardController({
      desktopClipboard: desktopBridge?.clipboard,
      onStatusChange: (status) => setClipboardStatus(status),
    });
    clipboardRef.current = clipboardController;

    const sessionManager = new VaultSessionManager({
      storage,
      ...(desktopBridge
        ? {
            subscribeSystemLock: (listener) =>
              desktopBridge.onSystemLock(listener),
          }
        : {}),
    });

    managerRef.current = sessionManager;
    const unsubscribeSession = sessionManager.subscribe(notify);
    notify();
    void sessionManager.initialize();

    const handleActivity = () => {
      const now = Date.now();
      if (now - lastActivityAtRef.current < 1_000) {
        return;
      }
      lastActivityAtRef.current = now;
      sessionManager.recordActivity();
    };

    const handlePageHide = () => {
      sessionManager.lock("pagehide");
      void clipboardController.clearNow();
      // Never retain sync JWT tokens across page unload/refresh.
      syncSessionRef.current = null;
      remoteRevisionRef.current = 0;
    };

    window.addEventListener("pointerdown", handleActivity, { passive: true });
    window.addEventListener("keydown", handleActivity, { passive: true });
    window.addEventListener("focus", handleActivity, { passive: true });
    window.addEventListener("pagehide", handlePageHide);

    return () => {
      window.removeEventListener("pointerdown", handleActivity);
      window.removeEventListener("keydown", handleActivity);
      window.removeEventListener("focus", handleActivity);
      window.removeEventListener("pagehide", handlePageHide);
      unsubscribeSession();
      clipboardController.dispose();
      clipboardRef.current = null;
      sessionManager.dispose();
      managerRef.current = null;
      syncClientRef.current = null;
    };
  }, [syncClient]);

  const snapshot = useSyncExternalStore(subscribe, getSnapshot, () => INITIAL_SNAPSHOT);

  async function handleSyncAuth(
    mode: "login" | "register",
    email: string,
    password: string,
    deviceName: string,
  ) {
    const client = syncClientRef.current;
    const manager = managerRef.current;
    if (!client || !manager) return;

    setSyncBusy(true);
    setSyncDialogError(null);
    setSyncDialogMessage(null);
    setSyncStatus({
      state: "syncing",
      label: "Syncing…",
      message: null,
      email: email || null,
      remoteRevision: remoteRevisionRef.current,
      lastSyncedAt: null,
    });

    try {
      const authResult =
        mode === "register"
          ? await client.register(email, password, deviceName)
          : await client.login(email, password, deviceName);

      if (authResult.status !== "ok") {
        setSyncDialogError(authResult.message);
        setSyncErrorStatus(authResult.message);
        return;
      }

      const activeSync = authResult.data;
      setActiveSyncSession(activeSync);
      void refreshSyncDevices(activeSync.accessToken);

      const remoteResult = await pullVaultWithRollbackGuard(activeSync);
      if (remoteResult.status !== "ok") {
        if (remoteResult.status === "unauthorized") {
          setActiveSyncSession(null);
        }
        setSyncDialogError(remoteResult.message);
        setSyncErrorStatus(
          remoteResult.message,
          remoteResult.status === "rollback" ? "Rollback Detected" : "Sync Error",
        );
        return;
      }

      remoteRevisionRef.current = remoteResult.data.revision;

      // Empty remote vault in MongoDB: auto-push local vault if currently unlocked.
      if (
        !remoteResult.data.envelope ||
        !remoteResult.data.vaultId ||
        !remoteResult.data.updatedAt
      ) {
        if (manager.getSnapshot().status === "unlocked") {
          const pushed = await enqueueSyncPush();
          if (pushed.ok) {
            setSyncDialogMessage(
              `Signed in as ${activeSync.user.email}. ${pushed.message}`,
            );
          } else {
            setSyncDialogError(pushed.message);
          }
        } else {
          setSyncedStatus(activeSync.user.email, 0, null);
          setSyncDialogMessage(
            `Signed in as ${activeSync.user.email}. No remote vault exists yet — create or unlock your vault to push it to MongoDB.`,
          );
        }
        return;
      }

      const localSnapshot = manager.getSnapshot();
      const localRecord = await manager.getEncryptedRecord();
      const sameAccount = localRecord?.accountId === activeSync.user.id;
      const sameVault = localRecord?.vaultId === remoteResult.data.vaultId;

      // Already up to date with MongoDB.
      if (
        localSnapshot.status === "unlocked" &&
        sameAccount &&
        sameVault &&
        localRecord.revision === remoteResult.data.revision
      ) {
        client.recordVerifiedRevision(
          activeSync.user.id,
          remoteResult.data.revision,
        );
        setSyncedStatus(
          activeSync.user.email,
          remoteResult.data.revision,
          remoteResult.data.updatedAt,
        );
        setSyncDialogMessage(
          `Synced with MongoDB (server revision ${remoteResult.data.revision}).`,
        );
        return;
      }

      // Local vault has newer unsynced changes for this exact account: push automatically.
      if (
        localSnapshot.status === "unlocked" &&
        sameAccount &&
        sameVault &&
        localRecord.revision > remoteResult.data.revision
      ) {
        const pushed = await enqueueSyncPush();
        if (pushed.ok) {
          setSyncDialogMessage(pushed.message);
        } else {
          setSyncDialogError(pushed.message);
        }
        return;
      }

      // Auto-pull remote vault when locked, uninitialized, empty locally, or older same-account copy.
      const shouldAutoPull =
        localSnapshot.status !== "unlocked" ||
        localSnapshot.entryCount === 0 ||
        (sameAccount && localRecord.revision < remoteResult.data.revision);

      if (shouldAutoPull) {
        const applied = await manager.applyRemoteVault(
          {
            accountId: activeSync.user.id,
            vaultId: remoteResult.data.vaultId,
            revision: remoteResult.data.revision,
            updatedAt: remoteResult.data.updatedAt,
            envelope: remoteResult.data.envelope,
          },
          password,
        );
        if (!applied.ok) {
          const message = `Signed in, but could not decrypt remote vault (rev ${remoteResult.data.revision}): ${applied.error}`;
          setSyncDialogError(message);
          setSyncErrorStatus(message);
          return;
        }
        client.recordVerifiedRevision(
          activeSync.user.id,
          remoteResult.data.revision,
        );
        setSyncedStatus(
          activeSync.user.email,
          remoteResult.data.revision,
          remoteResult.data.updatedAt,
        );
        setSyncDialogMessage(
          `Pulled and unlocked remote vault from MongoDB (revision ${remoteResult.data.revision}).`,
        );
        return;
      }

      // Non-empty local vault from a different accountId: preserve local data and let user choose.
      const message = `Remote vault found in MongoDB (rev ${remoteResult.data.revision}). Use "Pull & decrypt" to load it or "Push encrypted vault" to overwrite it with your current local vault.`;
      setSyncStatus({
        state: "error",
        label: "Sync Error",
        message: "Local and remote vaults differ. Open Sync settings to choose push or pull.",
        email: activeSync.user.email,
        remoteRevision: remoteResult.data.revision,
        lastSyncedAt: remoteResult.data.updatedAt,
      });
      setSyncDialogMessage(message);
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleSyncPush() {
    setSyncBusy(true);
    setSyncDialogError(null);
    setSyncDialogMessage(null);
    try {
      const result = await enqueueSyncPush();
      if (result.ok) {
        setSyncDialogMessage(result.message);
      } else {
        setSyncDialogError(result.message);
      }
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleSyncPull(pullPassword: string) {
    const client = syncClientRef.current;
    const session = syncSessionRef.current;
    const manager = managerRef.current;
    if (!client || !session || !manager) return;

    setSyncBusy(true);
    setSyncDialogError(null);
    setSyncDialogMessage(null);
    setSyncStatus({
      state: "syncing",
      label: "Syncing…",
      message: null,
      email: session.user.email,
      remoteRevision: remoteRevisionRef.current,
      lastSyncedAt: null,
    });

    try {
      const res = await pullVaultWithRollbackGuard(session);
      if (res.status === "unauthorized") {
        setActiveSyncSession(null);
        setSyncDialogError(res.message);
        setSyncErrorStatus(res.message);
        return;
      }
      if (res.status !== "ok") {
        setSyncDialogError(res.message);
        setSyncErrorStatus(
          res.message,
          res.status === "rollback" ? "Rollback Detected" : "Sync Error",
        );
        return;
      }

      remoteRevisionRef.current = res.data.revision;

      if (!res.data.envelope || !res.data.vaultId || !res.data.updatedAt) {
        setSyncedStatus(session.user.email, 0, null);
        setSyncDialogMessage(
          "No remote encrypted vault exists yet. Push to create one.",
        );
        return;
      }

      if (!pullPassword) {
        const message = "Enter your master password to decrypt the pulled vault.";
        setSyncDialogError(message);
        setSyncedStatus(session.user.email, res.data.revision, res.data.updatedAt);
        return;
      }

      const applied = await manager.applyRemoteVault(
        {
          accountId: session.user.id,
          vaultId: res.data.vaultId,
          revision: res.data.revision,
          updatedAt: res.data.updatedAt,
          envelope: res.data.envelope,
        },
        pullPassword,
      );

      if (!applied.ok) {
        setSyncDialogError(applied.error);
        setSyncErrorStatus(applied.error);
        return;
      }

      client.recordVerifiedRevision(session.user.id, res.data.revision);
      setSyncedStatus(session.user.email, res.data.revision, res.data.updatedAt);
      setSyncDialogMessage(
        `Pulled and verified remote revision ${res.data.revision} from MongoDB.`,
      );
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleRevokeSyncSession(sessionId: string) {
    const client = syncClientRef.current;
    const session = syncSessionRef.current;
    if (!client || !session) return;

    setSyncBusy(true);
    setSyncDialogError(null);
    setSyncDialogMessage(null);
    try {
      const res = await client.revokeSession(session.accessToken, sessionId);
      if (res.status !== "ok") {
        setSyncDialogError(res.message);
        setSyncErrorStatus(res.message);
        return;
      }
      if (sessionId === session.session.id) {
        setActiveSyncSession(null);
        setSyncStatus(LOCAL_ONLY_SYNC_STATUS);
        setSyncDialogMessage("Current device session revoked.");
        return;
      }
      await refreshSyncDevices(session.accessToken);
      setSyncDialogMessage("Device session revoked.");
    } finally {
      setSyncBusy(false);
    }
  }

  function handleSyncSignOut() {
    void syncClientRef.current?.logout();
    setActiveSyncSession(null);
    setSyncStatus(LOCAL_ONLY_SYNC_STATUS);
    setSyncDialogError(null);
    setSyncDialogMessage("Signed out. Vault remains available locally.");
  }

  async function handleCreateSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const manager = managerRef.current;
    if (!manager) {
      return;
    }
    const candidatePassword = masterPassword;
    const candidateConfirm = confirmPassword;
    setMasterPassword("");
    setConfirmPassword("");
    setShowPassword(false);
    const created = await manager.createVault(
      candidatePassword,
      candidateConfirm,
      acknowledged,
    );
    if (created && syncSessionRef.current) {
      void enqueueSyncPush();
    }
  }

  async function handleUnlockSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const manager = managerRef.current;
    if (!manager) {
      return;
    }
    const candidatePassword = masterPassword;
    setMasterPassword("");
    setShowPassword(false);

    const activeSync = syncSessionRef.current;
    const client = syncClientRef.current;

    // When signed into sync, pull the latest encrypted vault from MongoDB on unlock.
    if (activeSync && client) {
      setSyncStatus({
        state: "syncing",
        label: "Syncing…",
        message: null,
        email: activeSync.user.email,
        remoteRevision: remoteRevisionRef.current,
        lastSyncedAt: null,
      });

      const remote = await pullVaultWithRollbackGuard(activeSync);
      if (remote.status === "unauthorized") {
        setActiveSyncSession(null);
        setSyncErrorStatus(remote.message);
        await manager.unlockVault(candidatePassword);
        return;
      }
      if (remote.status !== "ok") {
        setSyncErrorStatus(
          remote.message,
          remote.status === "rollback" ? "Rollback Detected" : "Sync Error",
        );
        if (remote.status === "rollback") {
          setSyncDialogError(remote.message);
        }
        await manager.unlockVault(candidatePassword);
        return;
      }

      remoteRevisionRef.current = remote.data.revision;

      if (remote.data.envelope && remote.data.vaultId && remote.data.updatedAt) {
        const applied = await manager.applyRemoteVault(
          {
            accountId: activeSync.user.id,
            vaultId: remote.data.vaultId,
            revision: remote.data.revision,
            updatedAt: remote.data.updatedAt,
            envelope: remote.data.envelope,
          },
          candidatePassword,
        );
        if (applied.ok) {
          client.recordVerifiedRevision(
            activeSync.user.id,
            remote.data.revision,
          );
          setSyncedStatus(
            activeSync.user.email,
            remote.data.revision,
            remote.data.updatedAt,
          );
          return;
        }
        // Fallback to local unlock if local record belongs to a different account.
        const localRecord = await manager.getEncryptedRecord();
        if (localRecord && localRecord.accountId !== activeSync.user.id) {
          const unlockedLocal = await manager.unlockVault(candidatePassword);
          if (unlockedLocal) {
            setSyncErrorStatus(
              "Remote vault could not be decrypted with this password; unlocked local copy instead.",
            );
          }
          return;
        }
        setSyncErrorStatus(applied.error);
        await manager.unlockVault(candidatePassword);
        return;
      }

      const unlockedLocal = await manager.unlockVault(candidatePassword);
      if (unlockedLocal) {
        void enqueueSyncPush();
      } else {
        setSyncedStatus(activeSync.user.email, 0, null);
      }
      return;
    }

    await manager.unlockVault(candidatePassword);
  }

  function handleLock() {
    setMasterPassword("");
    setConfirmPassword("");
    setShowPassword(false);
    managerRef.current?.lock("manual");
  }

  const storageLabel =
    snapshot.storageMode === "electron-userdata"
      ? "Local Encrypted Storage"
      : snapshot.storageMode === "browser-indexeddb"
        ? "Browser Encrypted Storage"
        : "In-Memory Browser Preview";

  const syncDialogNode = showSyncDialog ? (
    <SyncDialog
      apiBaseUrl={syncClient.baseUrl}
      session={syncSession}
      devices={syncDevices}
      syncStatus={syncStatus}
      busy={syncBusy}
      isVaultUnlocked={snapshot.status === "unlocked"}
      statusMessage={syncDialogMessage}
      errorMessage={syncDialogError}
      onAuth={handleSyncAuth}
      onSignOut={handleSyncSignOut}
      onPush={handleSyncPush}
      onPull={handleSyncPull}
      onRevokeSession={handleRevokeSyncSession}
      onClose={() => setShowSyncDialog(false)}
    />
  ) : null;

  if (snapshot.status === "unlocked") {
    return (
      <>
        <VaultWorkspace
          entries={snapshot.entries}
          revision={snapshot.revision}
          autoLockTimeoutMs={snapshot.autoLockTimeoutMs}
          storageLabel={storageLabel}
          isBusy={snapshot.isBusy}
          clipboardStatus={clipboardStatus}
          syncStatus={syncStatus}
          onOpenSync={() => setShowSyncDialog(true)}
          onVerifyMasterPassword={async (candidatePassword) => {
            const manager = managerRef.current;
            if (!manager) {
              throw new Error("Vault session is unavailable.");
            }
            if (typeof manager.verifyMasterPassword === "function") {
              return manager.verifyMasterPassword(candidatePassword);
            }
            // Handle stale React Fast Refresh instances created before verifyMasterPassword existed.
            if (candidatePassword.length === 0) {
              return false;
            }
            if (manager.getSnapshot().status !== "unlocked") {
              throw new Error("Vault is locked. Unlock your vault and try again.");
            }
            const record =
              typeof manager.getEncryptedRecord === "function"
                ? await manager.getEncryptedRecord()
                : await createBrowserVaultStorage(window.vaultDesktop).readEncrypted();
            if (!record) {
              throw new Error(
                "No encrypted vault record found. Please refresh the page and unlock again.",
              );
            }
            const context = {
              accountId: record.accountId,
              vaultId: record.vaultId,
              revision: record.revision,
            };
            let ok = false;
            if (typeof verifyVaultMasterPassword === "function") {
              ok = await verifyVaultMasterPassword(
                record.envelope,
                candidatePassword,
                context,
              );
            } else {
              let openedKey: Uint8Array<ArrayBuffer> | null = null;
              try {
                const opened = await openVaultEnvelope(
                  record.envelope,
                  candidatePassword,
                  context,
                );
                openedKey = opened.vaultEncryptionKey;
                ok = true;
              } catch (error) {
                if (error instanceof CryptoAuthenticationError) {
                  ok = false;
                } else {
                  throw error;
                }
              } finally {
                if (openedKey !== null) {
                  zeroize(openedKey);
                }
              }
            }
            if (manager.getSnapshot().status !== "unlocked") {
              throw new Error("Vault locked while verifying. Unlock your vault and try again.");
            }
            if (ok) {
              manager.recordActivity();
            }
            return ok;
          }}
          onAddEntry={async (input) => {
            const manager = managerRef.current;
            if (!manager) {
              return { ok: false, error: "Vault session is unavailable." };
            }
            const result = await manager.addEntry(input);
            if (result.ok && syncSessionRef.current) {
              void enqueueSyncPush();
            }
            return result;
          }}
          onUpdateEntry={async (id, input) => {
            const manager = managerRef.current;
            if (!manager) {
              return { ok: false, error: "Vault session is unavailable." };
            }
            const result = await manager.updateEntry(id, input);
            if (result.ok && syncSessionRef.current) {
              void enqueueSyncPush();
            }
            return result;
          }}
          onDeleteEntry={async (id) => {
            const manager = managerRef.current;
            if (!manager) {
              return { ok: false, error: "Vault session is unavailable." };
            }
            const result = await manager.deleteEntry(id);
            if (result.ok && syncSessionRef.current) {
              void enqueueSyncPush();
            }
            return result;
          }}
          onExportBackup={async (backupPassphrase, confirmPassphrase) => {
            const manager = managerRef.current;
            if (!manager) {
              return { ok: false, error: "Vault session is unavailable." };
            }
            return manager.exportBackup(backupPassphrase, confirmPassphrase);
          }}
          onRestoreBackup={async (rawJson, backupPassphrase, mode) => {
            const manager = managerRef.current;
            if (!manager) {
              return { ok: false, error: "Vault session is unavailable." };
            }
            const result = await manager.restoreFromBackup(
              rawJson,
              backupPassphrase,
              mode,
            );
            if (result.ok && syncSessionRef.current) {
              void enqueueSyncPush();
            }
            return result;
          }}
          onCopySecret={(value, label) => {
            void clipboardRef.current?.copySecret(value, label);
          }}
          onClearClipboard={() => {
            void clipboardRef.current?.clearNow();
          }}
          onLock={handleLock}
        />
        {syncDialogNode}
      </>
    );
  }

  return (
    <div className="saas-backdrop flex min-h-screen flex-col">
      <BrandHeader
        storageLabel={storageLabel}
        syncStatus={syncStatus}
        onOpenSync={() => setShowSyncDialog(true)}
      />

      <main className="flex flex-1 flex-col items-center justify-center px-4 py-8">
        <div className="w-full max-w-md">
          {snapshot.status === "initializing" ? (
            <Card className="shadow-sm">
              <CardHeader className="items-center py-10 text-center">
                <VaultZeroLogo size={48} className="mb-2 animate-pulse" />
                <CardTitle>Checking local vault…</CardTitle>
                <CardDescription>
                  Preparing encrypted client workspace.
                </CardDescription>
              </CardHeader>
            </Card>
          ) : snapshot.status === "needs_setup" ? (
            <Card className="border-border/80 shadow-lg shadow-black/[0.03] dark:shadow-black/30">
              <CardHeader className="gap-3 pb-4">
                <VaultZeroLogo size={44} />
                <div className="flex flex-col gap-1.5">
                  <CardTitle className="text-xl tracking-tight">
                    Create Local Encrypted Vault
                  </CardTitle>
                  <CardDescription>
                    Derive your encryption key locally with Argon2id and protect
                    every credential with AES-256-GCM.
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <form
                  onSubmit={(e) => void handleCreateSubmit(e)}
                  className="flex flex-col gap-4"
                >
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-xl border border-warning/30 bg-warning-muted p-3 text-xs leading-relaxed text-foreground"
                  >
                    <AlertTriangle
                      className="mt-0.5 size-4 shrink-0 text-warning"
                      aria-hidden="true"
                    />
                    <p>
                      <strong>No password recovery:</strong> Forgotten master
                      passwords are unrecoverable by design. Keep an encrypted{" "}
                      <code className="font-mono">.pmvault.json</code> backup for
                      recovery.
                    </p>
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="create-master-password">Master Password</Label>
                    <div className="relative flex items-center">
                      <Input
                        id="create-master-password"
                        type={showPassword ? "text" : "password"}
                        autoComplete="new-password"
                        spellCheck={false}
                        required
                        minLength={MIN_MASTER_PASSWORD_LENGTH}
                        value={masterPassword}
                        onChange={(e) => setMasterPassword(e.target.value)}
                        placeholder={`At least ${MIN_MASTER_PASSWORD_LENGTH} characters`}
                        disabled={snapshot.isBusy}
                        className="pr-10"
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="absolute right-0.5 size-8 text-muted-foreground hover:bg-transparent"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? (
                          <EyeOff className="size-4" aria-hidden="true" />
                        ) : (
                          <Eye className="size-4" aria-hidden="true" />
                        )}
                      </Button>
                    </div>
                    <PasswordStrengthMeter password={masterPassword} />
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="confirm-master-password">
                      Confirm Master Password
                    </Label>
                    <Input
                      id="confirm-master-password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="new-password"
                      spellCheck={false}
                      required
                      minLength={MIN_MASTER_PASSWORD_LENGTH}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your master password"
                      disabled={snapshot.isBusy}
                    />
                  </div>

                  <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border bg-muted/35 p-3 text-xs leading-relaxed text-muted-foreground transition-colors hover:bg-muted/60">
                    <input
                      type="checkbox"
                      checked={acknowledged}
                      onChange={(e) => setAcknowledged(e.target.checked)}
                      disabled={snapshot.isBusy}
                      className="mt-0.5 size-4 shrink-0 accent-primary"
                    />
                    <span>
                      I understand that VaultZero cannot reset or recover a
                      forgotten master password.
                    </span>
                  </label>

                  {snapshot.error ? (
                    <p
                      role="alert"
                      className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                    >
                      {snapshot.error}
                    </p>
                  ) : null}

                  <div className="flex flex-col gap-2.5 pt-1">
                    <Button
                      type="submit"
                      size="lg"
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      {snapshot.isBusy
                        ? "Deriving Key & Encrypting…"
                        : "Create Vault"}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setShowSyncDialog(true)}
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      <Cloud className="size-4" aria-hidden="true" />
                      Sign in to sync
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setShowRestoreDialog(true)}
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      <Upload className="size-4" aria-hidden="true" />
                      Restore backup
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>
          ) : snapshot.status === "locked" ? (
            <Card className="border-border/80 shadow-lg shadow-black/[0.03] dark:shadow-black/30">
              <CardHeader className="gap-3 pb-4">
                <VaultZeroLogo size={44} />
                <div className="flex flex-col gap-1.5">
                  <CardTitle className="text-xl tracking-tight">
                    Unlock Vault
                  </CardTitle>
                  <CardDescription>
                    Enter your master password to decrypt your vault strictly in
                    client memory.
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <form
                  onSubmit={(e) => void handleUnlockSubmit(e)}
                  className="flex flex-col gap-4"
                >
                  {snapshot.lastLockReason ? (
                    <div className="flex items-center gap-2 rounded-lg border bg-muted/45 px-3 py-2 text-xs text-muted-foreground">
                      <Lock className="size-3.5 shrink-0" aria-hidden="true" />
                      <span>{LOCK_REASON_LABELS[snapshot.lastLockReason]}</span>
                    </div>
                  ) : null}

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="unlock-master-password">Master Password</Label>
                    <div className="relative flex items-center">
                      <Input
                        id="unlock-master-password"
                        type={showPassword ? "text" : "password"}
                        autoComplete="current-password"
                        spellCheck={false}
                        required
                        value={masterPassword}
                        onChange={(e) => setMasterPassword(e.target.value)}
                        placeholder="Enter your master password"
                        disabled={snapshot.isBusy}
                        className="pr-10"
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="absolute right-0.5 size-8 text-muted-foreground hover:bg-transparent"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? (
                          <EyeOff className="size-4" aria-hidden="true" />
                        ) : (
                          <Eye className="size-4" aria-hidden="true" />
                        )}
                      </Button>
                    </div>
                  </div>

                  {snapshot.error ? (
                    <p
                      role="alert"
                      className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                    >
                      {snapshot.error}
                    </p>
                  ) : null}

                  <div className="flex flex-col gap-2.5 pt-1">
                    <Button
                      type="submit"
                      size="lg"
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      {snapshot.isBusy ? "Unlocking…" : "Unlock Vault"}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setShowSyncDialog(true)}
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      <Cloud className="size-4" aria-hidden="true" />
                      {syncSession ? "Sync settings" : "Sign in to sync"}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setShowRestoreDialog(true)}
                      disabled={snapshot.isBusy}
                      className="w-full"
                    >
                      <Upload className="size-4" aria-hidden="true" />
                      Restore backup
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>
          ) : (
            <Card className="border-destructive/30 shadow-sm">
              <CardHeader>
                <CardTitle className="text-destructive">
                  Vault Storage Error
                </CardTitle>
                <CardDescription>
                  {snapshot.error ?? "Unable to initialize encrypted vault storage."}
                </CardDescription>
              </CardHeader>
            </Card>
          )}

          <p className="mt-5 text-center text-[11px] leading-relaxed text-muted-foreground">
            Argon2id · HKDF-SHA-256 · AES-256-GCM
            <br />
            Keys never leave this device
          </p>
        </div>

        {showRestoreDialog ? (
          <RestoreBackupDialog
            isBusy={snapshot.isBusy}
            isVaultUnlocked={false}
            onRestore={async (rawJson, backupPassphrase, mode) => {
              const manager = managerRef.current;
              if (!manager) {
                return { ok: false, error: "Vault session is unavailable." };
              }
              return manager.restoreFromBackup(rawJson, backupPassphrase, mode);
            }}
            onClose={() => setShowRestoreDialog(false)}
          />
        ) : null}

        {syncDialogNode}
      </main>
    </div>
  );
}
