"use client";

import { useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Upload, X } from "lucide-react";
import type { EncryptedBackup } from "@vaultzero/shared";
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
  buildDefaultBackupFilename,
  downloadBackupInBrowser,
  parseAndValidateBackupJson,
} from "@/lib/backup";
import {
  MIN_MASTER_PASSWORD_LENGTH,
  type RestoreBackupMode,
} from "@/lib/vault-session";

export interface ExportBackupDialogProps {
  isBusy: boolean;
  onExport: (
    backupPassphrase: string,
    confirmPassphrase: string,
  ) => Promise<{ ok: true; backup: EncryptedBackup } | { ok: false; error: string }>;
  onClose: () => void;
}

export function ExportBackupDialog({
  isBusy,
  onExport,
  onClose,
}: ExportBackupDialogProps) {
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSuccessMessage(null);

    const pw = passphrase;
    const confirm = confirmPassphrase;
    setPassphrase("");
    setConfirmPassphrase("");

    const result = await onExport(pw, confirm);
    if (!result.ok) {
      setError(result.error);
      return;
    }

    const fileName = buildDefaultBackupFilename();
    const desktopBackup = window.vaultDesktop?.backup;

    try {
      if (desktopBackup) {
        const saveResult = await desktopBackup.saveEncrypted(
          result.backup,
          fileName,
        );
        if (saveResult.canceled) {
          return;
        }
        setSuccessMessage(
          `Encrypted backup saved as ${saveResult.fileName ?? fileName}.`,
        );
      } else {
        downloadBackupInBrowser(result.backup, fileName);
        setSuccessMessage(`Encrypted backup downloaded as ${fileName}.`);
      }
    } catch {
      setError("Failed to save encrypted backup file.");
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm dark:bg-black/65"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          onClose();
        }
      }}
    >
      <Card
        role="dialog"
        aria-modal="true"
        aria-labelledby="export-backup-title"
        className="w-full max-w-md shadow-lg"
      >
        <CardHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle id="export-backup-title" className="flex items-center gap-2">
                <Download className="size-4 text-muted-foreground" aria-hidden="true" />
                Export Encrypted Backup
              </CardTitle>
              <CardDescription>
                Saves an AES-256-GCM encrypted <code className="font-mono">.pmvault.json</code>{" "}
                file with a fresh salt and SHA-256 integrity checksum. Plaintext is never written.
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
        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="export-backup-password">Backup Password</Label>
              <Input
                id="export-backup-password"
                type="password"
                autoComplete="new-password"
                spellCheck={false}
                required
                minLength={MIN_MASTER_PASSWORD_LENGTH}
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={`At least ${MIN_MASTER_PASSWORD_LENGTH} characters`}
                disabled={isBusy}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="export-backup-confirm">Confirm Backup Password</Label>
              <Input
                id="export-backup-confirm"
                type="password"
                autoComplete="new-password"
                spellCheck={false}
                required
                minLength={MIN_MASTER_PASSWORD_LENGTH}
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                placeholder="Re-enter backup password"
                disabled={isBusy}
              />
            </div>

            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            ) : null}

            {successMessage ? (
              <p
                role="status"
                className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
              >
                <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
                {successMessage}
              </p>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-1">
              <Button type="button" variant="outline" onClick={onClose} disabled={isBusy}>
                Close
              </Button>
              <Button type="submit" disabled={isBusy}>
                {isBusy ? "Encrypting…" : "Export .pmvault.json"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

export interface RestoreBackupDialogProps {
  isBusy: boolean;
  isVaultUnlocked: boolean;
  onRestore: (
    rawJson: string,
    backupPassphrase: string,
    mode: RestoreBackupMode,
  ) => Promise<{ ok: true; restoredCount: number } | { ok: false; error: string }>;
  onClose: () => void;
}

export function RestoreBackupDialog({
  isBusy,
  isVaultUnlocked,
  onRestore,
  onClose,
}: RestoreBackupDialogProps) {
  const [loadedFileName, setLoadedFileName] = useState<string | null>(null);
  const [rawJson, setRawJson] = useState<string | null>(null);
  const [parsedHeader, setParsedHeader] = useState<Pick<
    EncryptedBackup,
    "version" | "createdAt" | "entryCount"
  > | null>(null);
  const [backupPassword, setBackupPassword] = useState("");
  const [mode, setMode] = useState<RestoreBackupMode>(
    isVaultUnlocked ? "merge" : "replace",
  );
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  function loadAndValidate(fileName: string, content: string) {
    setError(null);
    setSuccessMessage(null);
    const parsed = parseAndValidateBackupJson(content);
    if (!parsed.ok) {
      setLoadedFileName(fileName);
      setRawJson(null);
      setParsedHeader(null);
      setError(parsed.error);
      return;
    }

    setLoadedFileName(fileName);
    setRawJson(content);
    setParsedHeader({
      version: parsed.backup.version,
      createdAt: parsed.backup.createdAt,
      entryCount: parsed.backup.entryCount,
    });
  }

  async function handleOpenDesktopDialog() {
    const desktopBackup = window.vaultDesktop?.backup;
    if (!desktopBackup) {
      return;
    }
    setError(null);
    try {
      const result = await desktopBackup.openEncrypted();
      if (result.canceled) {
        return;
      }
      loadAndValidate(result.fileName, result.rawJson);
    } catch {
      setError("Unable to open the selected backup file.");
    }
  }

  async function handleBrowserFileChange(
    event: React.ChangeEvent<HTMLInputElement>,
  ) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) {
      return;
    }
    try {
      const text = await file.text();
      loadAndValidate(file.name, text);
    } catch {
      setError("Unable to read the selected backup file.");
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rawJson) {
      setError("Select a valid encrypted .pmvault.json backup file first.");
      return;
    }

    setError(null);
    setSuccessMessage(null);
    const pw = backupPassword;
    setBackupPassword("");

    const result = await onRestore(rawJson, pw, isVaultUnlocked ? mode : "replace");
    if (!result.ok) {
      setError(result.error);
      return;
    }

    setSuccessMessage(
      `Verified and restored ${result.restoredCount} ${result.restoredCount === 1 ? "entry" : "entries"}.`,
    );
    setRawJson(null);
    setParsedHeader(null);
  }

  const hasDesktopDialog =
    typeof window !== "undefined" && Boolean(window.vaultDesktop?.backup);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm dark:bg-black/65"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          onClose();
        }
      }}
    >
      <Card
        role="dialog"
        aria-modal="true"
        aria-labelledby="restore-backup-title"
        className="w-full max-w-md shadow-lg"
      >
        <CardHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle id="restore-backup-title" className="flex items-center gap-2">
                <Upload className="size-4 text-muted-foreground" aria-hidden="true" />
                Restore Encrypted Backup
              </CardTitle>
              <CardDescription>
                Strictly validates schema, SHA-256 checksum, and AES-256-GCM tag
                before touching your local vault.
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
        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              {hasDesktopDialog ? (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => void handleOpenDesktopDialog()}
                  disabled={isBusy}
                >
                  Choose .pmvault.json file…
                </Button>
              ) : (
                <>
                  <Label htmlFor="restore-backup-file">Backup file (.pmvault.json)</Label>
                  <Input
                    id="restore-backup-file"
                    type="file"
                    accept=".json,.pmvault.json,application/json"
                    onChange={(e) => void handleBrowserFileChange(e)}
                    disabled={isBusy}
                  />
                </>
              )}
              {loadedFileName && parsedHeader ? (
                <div className="rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
                  <p className="font-mono text-foreground">{loadedFileName}</p>
                  <p className="mt-1">
                    Format v{parsedHeader.version} · {parsedHeader.entryCount}{" "}
                    {parsedHeader.entryCount === 1 ? "entry" : "entries"} · Checksum verified
                  </p>
                  <p>Created: {new Date(parsedHeader.createdAt).toLocaleString()}</p>
                </div>
              ) : null}
            </div>

            {isVaultUnlocked ? (
              <fieldset className="flex flex-col gap-2">
                <legend className="text-xs font-medium text-muted-foreground">
                  Restore mode
                </legend>
                <div className="flex flex-col gap-1.5 text-sm">
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="restore-mode"
                      value="merge"
                      checked={mode === "merge"}
                      onChange={() => setMode("merge")}
                      disabled={isBusy}
                      className="accent-primary"
                    />
                    Merge entries into active vault (newer updated date wins)
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="restore-mode"
                      value="replace"
                      checked={mode === "replace"}
                      onChange={() => setMode("replace")}
                      disabled={isBusy}
                      className="accent-primary"
                    />
                    Replace active vault entries with backup
                  </label>
                </div>
              </fieldset>
            ) : (
              <div className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <AlertTriangle
                  className="mt-0.5 size-4 shrink-0 text-destructive"
                  aria-hidden="true"
                />
                <span>
                  Restoring while locked replaces the local vault only after the
                  backup decrypts successfully. The backup password becomes your
                  vault master password.
                </span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="restore-backup-password">Backup Password</Label>
              <Input
                id="restore-backup-password"
                type="password"
                autoComplete="current-password"
                spellCheck={false}
                required
                value={backupPassword}
                onChange={(e) => setBackupPassword(e.target.value)}
                placeholder="Enter the password that encrypted this backup"
                disabled={isBusy || !parsedHeader}
              />
            </div>

            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            ) : null}

            {successMessage ? (
              <p
                role="status"
                className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
              >
                <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
                {successMessage}
              </p>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-1">
              <Button type="button" variant="outline" onClick={onClose} disabled={isBusy}>
                Close
              </Button>
              <Button type="submit" disabled={isBusy || !parsedHeader}>
                {isBusy ? "Verifying & Restoring…" : "Verify & Restore"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
