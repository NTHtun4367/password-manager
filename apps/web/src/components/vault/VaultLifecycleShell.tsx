"use client";

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { AlertTriangle, KeyRound, Lock, ShieldCheck, Unlock } from "lucide-react";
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
  DEFAULT_AUTO_LOCK_TIMEOUT_MS,
  MIN_MASTER_PASSWORD_LENGTH,
  VaultSessionManager,
  type VaultLockReason,
  type VaultSessionSnapshot,
} from "@/lib/vault-session";
import {
  createDesktopVaultStorage,
  createMemoryVaultStorage,
} from "@/lib/vault-storage";

const INITIAL_SNAPSHOT: VaultSessionSnapshot = Object.freeze({
  status: "initializing",
  storageMode: "memory-only",
  isBusy: true,
  error: null,
  lastLockReason: null,
  entryCount: 0,
  revision: null,
  autoLockTimeoutMs: DEFAULT_AUTO_LOCK_TIMEOUT_MS,
});

const LOCK_REASON_LABELS: Record<VaultLockReason, string> = {
  manual: "Vault locked manually.",
  inactivity: "Vault auto-locked after inactivity timeout.",
  suspend: "Vault auto-locked because the system entered sleep/suspend.",
  "lock-screen": "Vault auto-locked because the OS screen was locked.",
  pagehide: "Vault auto-locked when the page was hidden.",
};

function formatTimeoutMinutes(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  return `${minutes} min`;
}

export function VaultLifecycleShell() {
  const managerRef = useRef<VaultSessionManager | null>(null);
  const storeListenersRef = useRef(new Set<() => void>());
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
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

  useEffect(() => {
    const notify = () => {
      for (const listener of storeListenersRef.current) {
        listener();
      }
    };

    const desktopBridge = window.vaultDesktop;
    const storage = desktopBridge
      ? createDesktopVaultStorage(desktopBridge)
      : createMemoryVaultStorage();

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
      sessionManager.dispose();
      managerRef.current = null;
    };
  }, []);

  const snapshot = useSyncExternalStore(subscribe, getSnapshot, () => INITIAL_SNAPSHOT);

  async function handleCreateSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const manager = managerRef.current;
    if (!manager) {
      return;
    }
    const candidatePassword = masterPassword;
    const candidateConfirm = confirmPassword;
    // Clear password fields from React state immediately before async derivation.
    setMasterPassword("");
    setConfirmPassword("");
    await manager.createVault(candidatePassword, candidateConfirm, acknowledged);
  }

  async function handleUnlockSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const manager = managerRef.current;
    if (!manager) {
      return;
    }
    const candidatePassword = masterPassword;
    setMasterPassword("");
    await manager.unlockVault(candidatePassword);
  }

  function handleLock() {
    setMasterPassword("");
    setConfirmPassword("");
    managerRef.current?.lock("manual");
  }

  const storageLabel =
    snapshot.storageMode === "electron-userdata"
      ? "Electron encrypted userData file (atomic write)"
      : "In-memory session only (browser preview — not persisted)";

  if (snapshot.status === "initializing") {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="size-4 text-muted-foreground" aria-hidden="true" />
            Checking Local Vault…
          </CardTitle>
          <CardDescription>
            Inspecting encrypted vault storage status.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (snapshot.status === "needs_setup") {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-muted-foreground" aria-hidden="true" />
            Create Local Encrypted Vault
          </CardTitle>
          <CardDescription>
            Your master password derives the Vault Encryption Key locally via
            Argon2id + HKDF-SHA-256 and is never stored or transmitted.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleCreateSubmit(e)} className="flex flex-col gap-4">
            <div
              role="alert"
              className="flex items-start gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm"
            >
              <AlertTriangle
                className="mt-0.5 size-4 shrink-0 text-destructive"
                aria-hidden="true"
              />
              <p className="text-foreground">
                <strong>No password recovery:</strong> Forgotten master passwords are
                unrecoverable by design. Your vault can only be recovered from a
                previously exported encrypted backup and its passphrase.
              </p>
            </div>

            <div className="flex flex-col gap-2">
              <Label htmlFor="create-master-password">Master Password</Label>
              <Input
                id="create-master-password"
                type="password"
                autoComplete="new-password"
                spellCheck={false}
                required
                minLength={MIN_MASTER_PASSWORD_LENGTH}
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                placeholder={`At least ${MIN_MASTER_PASSWORD_LENGTH} characters`}
                disabled={snapshot.isBusy}
              />
            </div>

            <div className="flex flex-col gap-2">
              <Label htmlFor="confirm-master-password">Confirm Master Password</Label>
              <Input
                id="confirm-master-password"
                type="password"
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

            <label className="flex items-start gap-2 text-sm text-muted-foreground">
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(e) => setAcknowledged(e.target.checked)}
                disabled={snapshot.isBusy}
                className="mt-1 size-4 accent-primary"
              />
              <span>
                I understand that VaultZero cannot reset or recover a forgotten
                master password.
              </span>
            </label>

            {snapshot.error ? (
              <p role="alert" className="text-sm text-destructive">
                {snapshot.error}
              </p>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="font-mono text-xs text-muted-foreground">
                Storage: {storageLabel}
              </span>
              <Button type="submit" disabled={snapshot.isBusy}>
                {snapshot.isBusy ? "Deriving Key & Encrypting…" : "Create Vault"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    );
  }

  if (snapshot.status === "locked") {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="size-4 text-muted-foreground" aria-hidden="true" />
            Unlock Vault
          </CardTitle>
          <CardDescription>
            Enter your master password to decrypt the vault envelope in memory.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleUnlockSubmit(e)} className="flex flex-col gap-4">
            {snapshot.lastLockReason ? (
              <p className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                {LOCK_REASON_LABELS[snapshot.lastLockReason]}
              </p>
            ) : null}

            <div className="flex flex-col gap-2">
              <Label htmlFor="unlock-master-password">Master Password</Label>
              <Input
                id="unlock-master-password"
                type="password"
                autoComplete="current-password"
                spellCheck={false}
                required
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                placeholder="Enter your master password"
                disabled={snapshot.isBusy}
              />
            </div>

            {snapshot.error ? (
              <p role="alert" className="text-sm text-destructive">
                {snapshot.error}
              </p>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="font-mono text-xs text-muted-foreground">
                Storage: {storageLabel}
              </span>
              <Button type="submit" disabled={snapshot.isBusy}>
                {snapshot.isBusy ? "Unlocking…" : "Unlock Vault"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    );
  }

  if (snapshot.status === "unlocked") {
    return (
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle className="flex items-center gap-2">
                <Unlock className="size-4 text-muted-foreground" aria-hidden="true" />
                Vault Unlocked (In-Memory Session)
              </CardTitle>
              <CardDescription>
                Encryption key lives strictly in volatile memory and is zeroized on
                lock, inactivity ({formatTimeoutMinutes(snapshot.autoLockTimeoutMs)}),
                or OS suspend/screen lock.
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={handleLock}>
              <Lock className="size-4" aria-hidden="true" />
              Lock Vault
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-6 font-mono text-xs text-muted-foreground">
          <span>Entries: {snapshot.entryCount}</span>
          <span>Revision: {snapshot.revision ?? "-"}</span>
          <span>Storage: {storageLabel}</span>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-destructive">Vault Storage Error</CardTitle>
        <CardDescription>
          {snapshot.error ?? "Unable to initialize encrypted vault storage."}
        </CardDescription>
      </CardHeader>
    </Card>
  );
}
