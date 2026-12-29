"use client";

import { useMemo, useState } from "react";
import {
  Cloud,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Lock,
  Pencil,
  Plus,
  Search,
  Star,
  Trash2,
  Unlock,
  Upload,
} from "lucide-react";
import type {
  EncryptedBackup,
  EncryptedVaultEnvelope,
  LocalVaultRecord,
  VaultEntry,
} from "@vaultzero/shared";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import type { ClipboardStatus } from "@/lib/clipboard";
import type { RestoreBackupMode } from "@/lib/vault-session";
import {
  ALL_CATEGORIES,
  filterVaultEntries,
  getAvailableCategories,
  getDisplayHost,
  getEntryCategory,
  type LoginVaultEntry,
  type VaultLoginEntryInput,
} from "@/lib/vault-entries";
import { ExportBackupDialog, RestoreBackupDialog } from "./BackupDialogs";
import { EntryFormDialog } from "./EntryFormDialog";
import { SyncDialog } from "./SyncPanel";

export interface VaultWorkspaceProps {
  entries: ReadonlyArray<VaultEntry>;
  revision: number | null;
  autoLockTimeoutMs: number;
  storageLabel: string;
  isBusy: boolean;
  clipboardStatus: ClipboardStatus | null;
  onAddEntry: (
    input: VaultLoginEntryInput,
  ) => Promise<{ ok: true; id: string } | { ok: false; error: string }>;
  onUpdateEntry: (
    id: string,
    input: VaultLoginEntryInput,
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onDeleteEntry: (
    id: string,
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onExportBackup: (
    backupPassphrase: string,
    confirmPassphrase: string,
  ) => Promise<{ ok: true; backup: EncryptedBackup } | { ok: false; error: string }>;
  onRestoreBackup: (
    rawJson: string,
    backupPassphrase: string,
    mode: RestoreBackupMode,
  ) => Promise<{ ok: true; restoredCount: number } | { ok: false; error: string }>;
  onGetLocalRecord?: () => Promise<LocalVaultRecord | null>;
  onApplyRemoteVault?: (
    remote: {
      accountId: string;
      vaultId: string;
      revision: number;
      updatedAt: string;
      envelope: EncryptedVaultEnvelope;
    },
    masterPassword: string,
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onCopySecret: (value: string, label: string) => void;
  onClearClipboard: () => void;
  onLock: () => void;
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function formatTimeoutMinutes(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  return `${minutes} min`;
}

function formatTimestamp(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function VaultWorkspace({
  entries,
  revision,
  autoLockTimeoutMs,
  storageLabel,
  isBusy,
  clipboardStatus,
  onAddEntry,
  onUpdateEntry,
  onDeleteEntry,
  onExportBackup,
  onRestoreBackup,
  onGetLocalRecord,
  onApplyRemoteVault,
  onCopySecret,
  onClearClipboard,
  onLock,
}: VaultWorkspaceProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>(ALL_CATEGORIES);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [revealedEntryId, setRevealedEntryId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [backupDialog, setBackupDialog] = useState<"closed" | "export" | "restore" | "sync">(
    "closed",
  );
  const [dialogState, setDialogState] = useState<
    | { mode: "closed" }
    | { mode: "create" }
    | { mode: "edit"; entry: LoginVaultEntry }
  >({ mode: "closed" });

  const categories = useMemo(() => getAvailableCategories(entries), [entries]);
  const filteredEntries = useMemo(
    () => filterVaultEntries(entries, searchQuery, selectedCategory),
    [entries, searchQuery, selectedCategory],
  );

  const selectedEntry =
    filteredEntries.find((entry) => entry.id === selectedEntryId) ??
    filteredEntries[0] ??
    null;

  const isPasswordRevealed =
    selectedEntry !== null && revealedEntryId === selectedEntry.id;

  async function handleSaveNew(input: VaultLoginEntryInput) {
    const result = await onAddEntry(input);
    if (result.ok) {
      setSelectedEntryId(result.id);
      setDialogState({ mode: "closed" });
      return { ok: true as const };
    }
    return result;
  }

  async function handleSaveEdit(id: string, input: VaultLoginEntryInput) {
    const result = await onUpdateEntry(id, input);
    if (result.ok) {
      setDialogState({ mode: "closed" });
      return { ok: true as const };
    }
    return result;
  }

  async function handleConfirmDelete(id: string) {
    const result = await onDeleteEntry(id);
    if (result.ok) {
      setConfirmDeleteId(null);
      if (selectedEntryId === id) {
        setSelectedEntryId(null);
      }
      if (revealedEntryId === id) {
        setRevealedEntryId(null);
      }
    }
  }

  function handleSelectEntry(id: string) {
    setSelectedEntryId(id);
    setRevealedEntryId(null);
    setConfirmDeleteId(null);
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <Unlock className="size-4 text-muted-foreground" aria-hidden="true" />
                Your Vault
              </CardTitle>
              <CardDescription className="text-xs">
                Unlocked in memory · Auto-locks after{" "}
                {formatTimeoutMinutes(autoLockTimeoutMs)} · Revision{" "}
                {revision ?? "-"} · {storageLabel}
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onGetLocalRecord && onApplyRemoteVault ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setBackupDialog("sync")}
                  disabled={isBusy}
                >
                  <Cloud className="size-4" aria-hidden="true" />
                  Sync
                </Button>
              ) : null}
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setBackupDialog("export")}
                disabled={isBusy}
              >
                <Download className="size-4" aria-hidden="true" />
                Export
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setBackupDialog("restore")}
                disabled={isBusy}
              >
                <Upload className="size-4" aria-hidden="true" />
                Restore
              </Button>
              <Button
                size="sm"
                onClick={() => setDialogState({ mode: "create" })}
                disabled={isBusy}
              >
                <Plus className="size-4" aria-hidden="true" />
                New entry
              </Button>
              <Button variant="outline" size="sm" onClick={onLock}>
                <Lock className="size-4" aria-hidden="true" />
                Lock
              </Button>
            </div>
          </div>
        </CardHeader>

        {clipboardStatus ? (
          <CardContent className="pt-0 pb-4">
            <div
              role="status"
              aria-live="polite"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
            >
              <span>
                {clipboardStatus.label} copied · clipboard auto-clears in{" "}
                <strong className="font-mono text-foreground">
                  {clipboardStatus.secondsRemaining}s
                </strong>
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-xs"
                onClick={onClearClipboard}
              >
                Clear now
              </Button>
            </div>
          </CardContent>
        ) : null}
      </Card>

      <div className="grid gap-4 md:grid-cols-[minmax(0,320px)_1fr]">
        <Card className="flex flex-col">
          <CardContent className="flex flex-col gap-3 p-4">
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search title, username, URL…"
                aria-label="Search vault entries"
                className="pl-8"
              />
            </div>

            <div
              role="tablist"
              aria-label="Filter entries by category"
              className="flex flex-wrap gap-1.5"
            >
              {categories.map((category) => {
                const active =
                  selectedCategory.toLowerCase() === category.toLowerCase();
                return (
                  <button
                    key={category}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setSelectedCategory(category)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                      active
                        ? "bg-primary text-primary-foreground"
                        : "bg-muted/50 text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                    }`}
                  >
                    {category}
                  </button>
                );
              })}
            </div>

            {filteredEntries.length === 0 ? (
              <div className="mt-1 rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
                {entries.length === 0
                  ? "Your vault is empty. Add your first login to get started."
                  : "No entries match your search or category filter."}
              </div>
            ) : (
              <ul className="mt-1 flex flex-col gap-1" aria-label="Vault entries">
                {filteredEntries.map((entry) => {
                  const isSelected = selectedEntry?.id === entry.id;
                  const subtitle =
                    entry.kind === "login"
                      ? (entry.username ?? getDisplayHost(entry.uris[0]) ?? "Login")
                      : "Note";

                  return (
                    <li key={entry.id}>
                      <button
                        type="button"
                        onClick={() => handleSelectEntry(entry.id)}
                        aria-current={isSelected ? "true" : undefined}
                        className={`flex w-full flex-col gap-1 rounded-lg border px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                          isSelected
                            ? "border-primary/40 bg-accent text-accent-foreground"
                            : "border-transparent hover:bg-muted/50"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-medium">
                            {entry.title}
                          </span>
                          {entry.favorite ? (
                            <Star
                              className="size-3.5 shrink-0 fill-current text-muted-foreground"
                              aria-label="Favorite"
                            />
                          ) : null}
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs text-muted-foreground">
                            {subtitle}
                          </span>
                          <Badge variant="outline" className="shrink-0 text-[10px]">
                            {getEntryCategory(entry)}
                          </Badge>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          {selectedEntry ? (
            <>
              <CardHeader>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-col gap-1.5">
                    <div className="flex items-center gap-2">
                      <CardTitle className="text-lg">{selectedEntry.title}</CardTitle>
                      {selectedEntry.favorite ? (
                        <Star
                          className="size-4 fill-current text-muted-foreground"
                          aria-label="Favorite entry"
                        />
                      ) : null}
                    </div>
                    <Badge variant="secondary" className="w-fit">
                      {getEntryCategory(selectedEntry)}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    {selectedEntry.kind === "login" ? (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={isBusy}
                        onClick={() =>
                          setDialogState({ mode: "edit", entry: selectedEntry })
                        }
                      >
                        <Pencil className="size-3.5" aria-hidden="true" />
                        Edit
                      </Button>
                    ) : null}
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isBusy}
                      onClick={() => setConfirmDeleteId(selectedEntry.id)}
                      aria-label="Delete entry"
                      className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      Delete
                    </Button>
                  </div>
                </div>
              </CardHeader>

              <CardContent className="flex flex-col gap-4">
                {confirmDeleteId === selectedEntry.id ? (
                  <div
                    role="alertdialog"
                    aria-label="Confirm entry deletion"
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm"
                  >
                    <span>
                      Permanently delete <strong>{selectedEntry.title}</strong>?
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setConfirmDeleteId(null)}
                        disabled={isBusy}
                      >
                        Cancel
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={isBusy}
                        onClick={() => void handleConfirmDelete(selectedEntry.id)}
                      >
                        Confirm delete
                      </Button>
                    </div>
                  </div>
                ) : null}

                {selectedEntry.kind === "login" ? (
                  <>
                    <div className="flex flex-col gap-1 rounded-lg border bg-muted/20 p-3">
                      <span className="text-xs font-medium text-muted-foreground">
                        Username / Email
                      </span>
                      <div className="flex items-center justify-between gap-2">
                        <span className="break-all text-sm">
                          {selectedEntry.username || "—"}
                        </span>
                        {selectedEntry.username ? (
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label="Copy username"
                            onClick={() =>
                              onCopySecret(selectedEntry.username ?? "", "Username")
                            }
                          >
                            <Copy className="size-4" aria-hidden="true" />
                          </Button>
                        ) : null}
                      </div>
                    </div>

                    <div className="flex flex-col gap-1 rounded-lg border bg-muted/20 p-3">
                      <span className="text-xs font-medium text-muted-foreground">
                        Password
                      </span>
                      <div className="flex items-center justify-between gap-2">
                        <span
                          data-testid="detail-password"
                          className="break-all font-mono text-sm"
                        >
                          {selectedEntry.password
                            ? isPasswordRevealed
                              ? selectedEntry.password
                              : "••••••••••••"
                            : "—"}
                        </span>
                        {selectedEntry.password ? (
                          <div className="flex shrink-0 items-center gap-1">
                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={
                                isPasswordRevealed ? "Hide password" : "Reveal password"
                              }
                              aria-pressed={isPasswordRevealed}
                              onClick={() =>
                                setRevealedEntryId(
                                  isPasswordRevealed ? null : selectedEntry.id,
                                )
                              }
                            >
                              {isPasswordRevealed ? (
                                <EyeOff className="size-4" aria-hidden="true" />
                              ) : (
                                <Eye className="size-4" aria-hidden="true" />
                              )}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label="Copy password"
                              onClick={() =>
                                onCopySecret(selectedEntry.password ?? "", "Password")
                              }
                            >
                              <Copy className="size-4" aria-hidden="true" />
                            </Button>
                          </div>
                        ) : null}
                      </div>
                    </div>

                    {selectedEntry.uris[0] && isSafeHttpUrl(selectedEntry.uris[0]) ? (
                      <div className="flex flex-col gap-1 rounded-lg border bg-muted/20 p-3">
                        <span className="text-xs font-medium text-muted-foreground">
                          Website URL
                        </span>
                        <div className="flex items-center justify-between gap-2">
                          <a
                            href={selectedEntry.uris[0]}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1.5 break-all text-sm underline-offset-4 hover:underline"
                          >
                            {selectedEntry.uris[0]}
                            <ExternalLink
                              className="size-3.5 shrink-0 text-muted-foreground"
                              aria-hidden="true"
                            />
                          </a>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label="Copy URL"
                            onClick={() =>
                              onCopySecret(selectedEntry.uris[0] ?? "", "URL")
                            }
                          >
                            <Copy className="size-4" aria-hidden="true" />
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </>
                ) : null}

                {selectedEntry.notes ? (
                  <div className="flex flex-col gap-1 rounded-lg border bg-muted/20 p-3">
                    <span className="text-xs font-medium text-muted-foreground">
                      Notes
                    </span>
                    <p className="whitespace-pre-wrap break-words text-sm">
                      {selectedEntry.notes}
                    </p>
                  </div>
                ) : null}

                <div className="flex flex-wrap gap-x-6 gap-y-1 border-t pt-3 font-mono text-[11px] text-muted-foreground">
                  <span>Created: {formatTimestamp(selectedEntry.createdAt)}</span>
                  <span>Updated: {formatTimestamp(selectedEntry.updatedAt)}</span>
                </div>
              </CardContent>
            </>
          ) : (
            <CardContent className="flex min-h-[260px] flex-col items-center justify-center gap-3 p-8 text-center">
              <p className="text-sm text-muted-foreground">
                Select an entry to view details, or create a new encrypted entry.
              </p>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setDialogState({ mode: "create" })}
                disabled={isBusy}
              >
                <Plus className="size-4" aria-hidden="true" />
                Add entry
              </Button>
            </CardContent>
          )}
        </Card>
      </div>

      {dialogState.mode === "create" ? (
        <EntryFormDialog
          key="new"
          isBusy={isBusy}
          onSubmit={handleSaveNew}
          onCancel={() => setDialogState({ mode: "closed" })}
          onCopyGenerated={(pw) => onCopySecret(pw, "Generated password")}
        />
      ) : dialogState.mode === "edit" ? (
        <EntryFormDialog
          key={dialogState.entry.id}
          existingEntry={dialogState.entry}
          isBusy={isBusy}
          onSubmit={(input) => handleSaveEdit(dialogState.entry.id, input)}
          onCancel={() => setDialogState({ mode: "closed" })}
          onCopyGenerated={(pw) => onCopySecret(pw, "Generated password")}
        />
      ) : null}

      {backupDialog === "export" ? (
        <ExportBackupDialog
          isBusy={isBusy}
          onExport={onExportBackup}
          onClose={() => setBackupDialog("closed")}
        />
      ) : backupDialog === "restore" ? (
        <RestoreBackupDialog
          isBusy={isBusy}
          isVaultUnlocked
          onRestore={onRestoreBackup}
          onClose={() => setBackupDialog("closed")}
        />
      ) : backupDialog === "sync" && onGetLocalRecord && onApplyRemoteVault ? (
        <SyncDialog
          onGetLocalRecord={onGetLocalRecord}
          onApplyRemoteVault={onApplyRemoteVault}
          onClose={() => setBackupDialog("closed")}
        />
      ) : null}
    </div>
  );
}
