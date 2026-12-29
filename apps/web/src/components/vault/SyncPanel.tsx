"use client";

import { useState } from "react";
import { Cloud, CloudOff, RefreshCw, Trash2, Upload, X } from "lucide-react";
import type {
  AuthSessionResponse,
  DeviceSessionSummary,
  EncryptedVaultEnvelope,
  LocalVaultRecord,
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
import { ZeroKnowledgeSyncClient } from "@/lib/sync-client";

export interface SyncDialogProps {
  onGetLocalRecord: () => Promise<LocalVaultRecord | null>;
  onApplyRemoteVault: (
    remote: {
      accountId: string;
      vaultId: string;
      revision: number;
      updatedAt: string;
      envelope: EncryptedVaultEnvelope;
    },
    masterPassword: string,
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onClose: () => void;
}

export function SyncDialog({
  onGetLocalRecord,
  onApplyRemoteVault,
  onClose,
}: SyncDialogProps) {
  const [client] = useState(() => new ZeroKnowledgeSyncClient());
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [deviceName, setDeviceName] = useState("VaultZero Web");
  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [devices, setDevices] = useState<DeviceSessionSummary[]>([]);
  const [remoteRevision, setRemoteRevision] = useState<number>(0);
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isOffline, setIsOffline] = useState(false);
  const [pullPassword, setPullPassword] = useState("");

  async function refreshDevices(accessToken: string) {
    const result = await client.listSessions(accessToken);
    if (result.status === "ok") {
      setDevices(result.data);
      setIsOffline(false);
    } else if (result.status === "offline") {
      setIsOffline(true);
    }
  }

  async function handleAuthSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);

    const pw = password;
    setPassword("");

    const result =
      authMode === "register"
        ? await client.register(email, pw, deviceName)
        : await client.login(email, pw, deviceName);

    setBusy(false);

    if (result.status === "offline") {
      setIsOffline(true);
      setErrorMessage(result.message);
      return;
    }
    if (result.status !== "ok") {
      setErrorMessage(result.message);
      return;
    }

    setIsOffline(false);
    setSession(result.data);
    setStatusMessage(`Signed in as ${result.data.user.email} (in-memory token).`);
    await refreshDevices(result.data.accessToken);

    const remote = await client.pullVault(result.data.accessToken);
    if (remote.status === "ok") {
      setRemoteRevision(remote.data.revision);
    }
  }

  async function handlePush() {
    if (!session) return;
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);

    const localRecord = await onGetLocalRecord();
    if (!localRecord) {
      setBusy(false);
      setErrorMessage("No local encrypted vault record is available to push.");
      return;
    }

    const res = await client.pushVault(
      session.accessToken,
      localRecord.vaultId,
      remoteRevision,
      localRecord.envelope,
    );
    setBusy(false);

    if (res.status === "offline") {
      setIsOffline(true);
      setErrorMessage(res.message);
      return;
    }
    if (res.status === "conflict") {
      setRemoteRevision(res.currentRevision);
      setErrorMessage(
        `${res.message} (server revision: ${res.currentRevision}).`,
      );
      return;
    }
    if (res.status === "unauthorized") {
      setSession(null);
      setErrorMessage(res.message);
      return;
    }
    if (res.status !== "ok") {
      setErrorMessage(res.message);
      return;
    }

    setIsOffline(false);
    setRemoteRevision(res.data.revision);
    setStatusMessage(`Encrypted vault pushed (server revision ${res.data.revision}).`);
  }

  async function handlePull() {
    if (!session) return;
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);

    const res = await client.pullVault(session.accessToken);
    if (res.status === "offline") {
      setBusy(false);
      setIsOffline(true);
      setErrorMessage(res.message);
      return;
    }
    if (res.status === "unauthorized") {
      setBusy(false);
      setSession(null);
      setErrorMessage(res.message);
      return;
    }
    if (res.status !== "ok") {
      setBusy(false);
      setErrorMessage(res.message);
      return;
    }

    setIsOffline(false);
    setRemoteRevision(res.data.revision);

    if (!res.data.envelope || !res.data.vaultId || !res.data.updatedAt) {
      setBusy(false);
      setStatusMessage("No remote encrypted vault exists yet. Push to create one.");
      return;
    }

    const pw = pullPassword;
    setPullPassword("");
    if (!pw) {
      setBusy(false);
      setErrorMessage("Enter your master password to decrypt the pulled vault.");
      return;
    }

    const applied = await onApplyRemoteVault(
      {
        accountId: session.user.id,
        vaultId: res.data.vaultId,
        revision: res.data.revision,
        updatedAt: res.data.updatedAt,
        envelope: res.data.envelope,
      },
      pw,
    );
    setBusy(false);

    if (!applied.ok) {
      setErrorMessage(applied.error);
      return;
    }
    setStatusMessage(`Pulled and verified remote revision ${res.data.revision}.`);
  }

  async function handleRevokeSession(sessionId: string) {
    if (!session) return;
    setBusy(true);
    setErrorMessage(null);
    const res = await client.revokeSession(session.accessToken, sessionId);
    setBusy(false);
    if (res.status !== "ok") {
      setErrorMessage(res.message);
      return;
    }
    if (sessionId === session.session.id) {
      setSession(null);
      setDevices([]);
      setStatusMessage("Current device session revoked.");
      return;
    }
    await refreshDevices(session.accessToken);
    setStatusMessage("Device session revoked.");
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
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
              <CardTitle id="sync-dialog-title" className="flex items-center gap-2">
                {isOffline ? (
                  <CloudOff className="size-4 text-muted-foreground" aria-hidden="true" />
                ) : (
                  <Cloud className="size-4 text-muted-foreground" aria-hidden="true" />
                )}
                Zero-Knowledge Sync
              </CardTitle>
              <CardDescription>
                Only your HKDF-derived Auth Key and encrypted vault blob leave this
                device. Your local vault continues working offline.
              </CardDescription>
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
                  autoComplete="current-password"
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
                <div>
                  <p className="font-medium text-foreground">{session.user.email}</p>
                  <p className="text-muted-foreground">
                    Server revision: {remoteRevision}
                  </p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setSession(null);
                    setDevices([]);
                  }}
                >
                  Sign out
                </Button>
              </div>

              <div className="flex flex-col gap-2">
                <Label htmlFor="pull-password" className="text-xs text-muted-foreground">
                  Master password (required only when pulling & decrypting remote changes)
                </Label>
                <Input
                  id="pull-password"
                  type="password"
                  value={pullPassword}
                  onChange={(e) => setPullPassword(e.target.value)}
                  placeholder="Enter master password to pull"
                  disabled={busy}
                />
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" onClick={() => void handlePush()} disabled={busy}>
                    <Upload className="size-3.5" aria-hidden="true" />
                    Push encrypted vault
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void handlePull()}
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
                          onClick={() => void handleRevokeSession(device.id)}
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
