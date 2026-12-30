"use client";

import { useState } from "react";
import {
  AlertCircle,
  Cloud,
  CloudOff,
  RefreshCw,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  AuthSessionResponse,
  DeviceSessionSummary,
} from "@vaultzero/shared";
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

export type SyncConnectionState =
  | "local-only"
  | "syncing"
  | "synced"
  | "error";

export interface SyncStatus {
  state: SyncConnectionState;
  label: string;
  message: string | null;
  email: string | null;
  remoteRevision: number;
  lastSyncedAt: string | null;
}

export const LOCAL_ONLY_SYNC_STATUS: SyncStatus = Object.freeze({
  state: "local-only",
  label: "Local Only",
  message: null,
  email: null,
  remoteRevision: 0,
  lastSyncedAt: null,
});

export interface SyncStatusBadgeProps {
  status: SyncStatus;
  onClick?: (() => void) | undefined;
}

export function SyncStatusBadge({ status, onClick }: SyncStatusBadgeProps) {
  const toneClass =
    status.state === "synced"
      ? "border-success/35 bg-success-muted text-success"
      : status.state === "error"
        ? "border-destructive/35 bg-destructive/10 text-destructive"
        : status.state === "syncing"
          ? "border-primary/35 bg-primary/10 text-primary"
          : "border-border bg-muted/60 text-muted-foreground";

  const tooltip = [
    status.label,
    status.email ? `Account: ${status.email}` : null,
    status.state === "synced" ? `Server rev ${status.remoteRevision}` : null,
    status.lastSyncedAt
      ? `Last sync: ${new Date(status.lastSyncedAt).toLocaleString()}`
      : null,
    status.message,
  ]
    .filter(Boolean)
    .join(" · ");

  const icon =
    status.state === "synced" ? (
      <Cloud className="size-3.5 shrink-0" aria-hidden="true" />
    ) : status.state === "syncing" ? (
      <RefreshCw className="size-3.5 shrink-0 animate-spin" aria-hidden="true" />
    ) : status.state === "error" ? (
      <AlertCircle className="size-3.5 shrink-0" aria-hidden="true" />
    ) : (
      <CloudOff className="size-3.5 shrink-0" aria-hidden="true" />
    );

  const content = (
    <>
      {icon}
      <span className="truncate">{status.label}</span>
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={tooltip}
        data-testid="sync-status-indicator"
        className={`inline-flex max-w-[200px] items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${toneClass}`}
      >
        {content}
      </button>
    );
  }

  return (
    <span
      title={tooltip}
      data-testid="sync-status-indicator"
      className={`inline-flex max-w-[200px] items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${toneClass}`}
    >
      {content}
    </span>
  );
}

export interface SyncErrorBannerProps {
  status: SyncStatus;
  onOpenSync?: (() => void) | undefined;
}

export function SyncErrorBanner({ status, onOpenSync }: SyncErrorBannerProps) {
  if (status.state !== "error" || !status.message) {
    return null;
  }

  return (
    <div
      role="alert"
      data-testid="sync-error-banner"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/30 bg-destructive/10 px-4 py-2 text-xs text-destructive sm:px-6"
    >
      <span className="flex min-w-0 items-center gap-2">
        <AlertCircle className="size-4 shrink-0" aria-hidden="true" />
        <span className="break-words">
          <strong>Sync Error:</strong> {status.message}
        </span>
      </span>
      {onOpenSync ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-6 border-destructive/35 px-2 text-xs text-destructive hover:bg-destructive/10"
          onClick={onOpenSync}
        >
          Sync settings
        </Button>
      ) : null}
    </div>
  );
}

export interface SyncDialogProps {
  apiBaseUrl: string;
  session: AuthSessionResponse | null;
  devices: ReadonlyArray<DeviceSessionSummary>;
  syncStatus: SyncStatus;
  busy: boolean;
  isVaultUnlocked: boolean;
  statusMessage: string | null;
  errorMessage: string | null;
  onAuth: (
    mode: "login" | "register",
    email: string,
    masterPassword: string,
    deviceName: string,
  ) => Promise<void>;
  onSignOut: () => void;
  onPush: () => Promise<void>;
  onPull: (masterPassword: string) => Promise<void>;
  onRevokeSession: (sessionId: string) => Promise<void>;
  onClose: () => void;
}

export function SyncDialog({
  apiBaseUrl,
  session,
  devices,
  syncStatus,
  busy,
  isVaultUnlocked,
  statusMessage,
  errorMessage,
  onAuth,
  onSignOut,
  onPush,
  onPull,
  onRevokeSession,
  onClose,
}: SyncDialogProps) {
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [deviceName, setDeviceName] = useState("VaultZero Web");
  const [pullPassword, setPullPassword] = useState("");

  async function handleAuthSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const pw = password;
    setPassword("");
    await onAuth(authMode, email.trim(), pw, deviceName.trim() || "VaultZero Web");
  }

  async function handlePullClick() {
    const pw = pullPassword;
    setPullPassword("");
    await onPull(pw);
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm dark:bg-black/65"
      onKeyDown={(e) => {
        if (e.key === "Escape") onClose();
      }}
    >
      <Card
        role="dialog"
        aria-modal="true"
        aria-labelledby="sync-dialog-title"
        className="max-h-[90vh] w-full max-w-lg overflow-y-auto shadow-lg"
      >
        <CardHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle id="sync-dialog-title" className="flex items-center gap-2">
                  {syncStatus.state === "error" ? (
                    <AlertCircle className="size-4 text-destructive" aria-hidden="true" />
                  ) : syncStatus.state === "synced" ? (
                    <Cloud className="size-4 text-success" aria-hidden="true" />
                  ) : (
                    <CloudOff className="size-4 text-muted-foreground" aria-hidden="true" />
                  )}
                  Zero-Knowledge Sync
                </CardTitle>
                <SyncStatusBadge status={syncStatus} />
              </div>
              <CardDescription>
                Only your HKDF-derived Auth Key and encrypted vault blob leave this
                device. Your local vault continues working offline.
              </CardDescription>
              <p className="font-mono text-[11px] text-muted-foreground">
                API: {apiBaseUrl}
              </p>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={onClose}
              aria-label="Close dialog"
            >
              <X className="size-4" aria-hidden="true" />
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {!session ? (
            <form onSubmit={(e) => void handleAuthSubmit(e)} className="flex flex-col gap-3">
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={authMode === "login" ? "default" : "outline"}
                  onClick={() => setAuthMode("login")}
                >
                  Sign in
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={authMode === "register" ? "default" : "outline"}
                  onClick={() => setAuthMode("register")}
                >
                  Create sync account
                </Button>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="sync-email">Email</Label>
                <Input
                  id="sync-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  disabled={busy}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="sync-password">Master Password</Label>
                <Input
                  id="sync-password"
                  type="password"
                  autoComplete={authMode === "register" ? "new-password" : "current-password"}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={busy}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="sync-device">Device Name</Label>
                <Input
                  id="sync-device"
                  maxLength={128}
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  disabled={busy}
                />
              </div>
              <Button type="submit" disabled={busy}>
                {busy
                  ? "Deriving Auth Key…"
                  : authMode === "register"
                    ? "Register sync account"
                    : "Sign in to sync"}
              </Button>
            </form>
          ) : (
            <div className="flex flex-col gap-4">
              <div className="flex items-center justify-between gap-2 rounded-md border bg-muted/30 p-3 text-xs">
                <div className="min-w-0">
                  <p className="truncate font-medium text-foreground">
                    {session.user.email}
                  </p>
                  <p className="text-muted-foreground">
                    Server revision: {syncStatus.remoteRevision}
                    {syncStatus.lastSyncedAt
                      ? ` · Synced ${new Date(syncStatus.lastSyncedAt).toLocaleTimeString()}`
                      : ""}
                  </p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={onSignOut}
                  disabled={busy}
                >
                  Sign out
                </Button>
              </div>

              <div className="flex flex-col gap-2">
                <Label htmlFor="pull-password" className="text-xs text-muted-foreground">
                  Master password (required only when pulling &amp; decrypting remote changes)
                </Label>
                <Input
                  id="pull-password"
                  type="password"
                  autoComplete="current-password"
                  value={pullPassword}
                  onChange={(e) => setPullPassword(e.target.value)}
                  placeholder="Enter master password to pull"
                  disabled={busy}
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    onClick={() => void onPush()}
                    disabled={busy || !isVaultUnlocked}
                    title={
                      isVaultUnlocked
                        ? "Push encrypted vault to MongoDB"
                        : "Unlock vault before pushing local changes"
                    }
                  >
                    <Upload className="size-3.5" aria-hidden="true" />
                    Push encrypted vault
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void handlePullClick()}
                    disabled={busy}
                  >
                    <RefreshCw className="size-3.5" aria-hidden="true" />
                    Pull &amp; decrypt
                  </Button>
                </div>
              </div>

              {devices.length > 0 ? (
                <div className="flex flex-col gap-2 border-t pt-3">
                  <span className="text-xs font-medium text-muted-foreground">
                    Active Device Sessions
                  </span>
                  <ul className="flex flex-col gap-1.5">
                    {devices.map((device) => (
                      <li
                        key={device.id}
                        className="flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                      >
                        <div>
                          <p className="font-medium text-foreground">
                            {device.deviceName}
                            {device.current ? " (this session)" : ""}
                          </p>
                          <p className="text-muted-foreground">
                            Last seen: {new Date(device.lastSeenAt).toLocaleString()}
                          </p>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => void onRevokeSession(device.id)}
                          aria-label={`Revoke session ${device.deviceName}`}
                        >
                          <Trash2 className="size-3.5" aria-hidden="true" />
                        </Button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          )}

          {statusMessage ? (
            <p role="status" className="text-xs text-foreground">
              {statusMessage}
            </p>
          ) : null}
          {errorMessage ? (
            <p role="alert" className="text-xs text-destructive">
              {errorMessage}
            </p>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
