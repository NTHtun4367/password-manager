"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Briefcase,
  Cloud,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Landmark,
  Layers,
  Lock,
  Pencil,
  Plus,
  Search,
  Shield,
  ShieldCheck,
  Star,
  Tag,
  Trash2,
  Upload,
  User,
} from "lucide-react";
import type {
  EncryptedBackup,
  VaultEntry,
} from "@vaultzero/shared";
import { ThemeToggle } from "@/components/theme/ThemeToggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { ClipboardStatus } from "@/lib/clipboard";
import {
  ALL_CATEGORIES,
  filterVaultEntries,
  getAvailableCategories,
  getDisplayHost,
  getEntryCategory,
  type LoginVaultEntry,
  type VaultLoginEntryInput,
} from "@/lib/vault-entries";
import type { RestoreBackupMode } from "@/lib/vault-session";
import { ExportBackupDialog, RestoreBackupDialog } from "./BackupDialogs";
import { EntryFormDialog } from "./EntryFormDialog";
import { MasterPasswordPromptModal } from "./MasterPasswordPromptModal";
import {
  LOCAL_ONLY_SYNC_STATUS,
  SyncErrorBanner,
  SyncStatusBadge,
  type SyncStatus,
} from "./SyncPanel";

export const REVEAL_AUTO_MASK_SECONDS = 30;

export interface VaultWorkspaceProps {
  entries: ReadonlyArray<VaultEntry>;
  revision: number | null;
  autoLockTimeoutMs: number;
  storageLabel: string;
  isBusy: boolean;
  clipboardStatus: ClipboardStatus | null;
  syncStatus?: SyncStatus | undefined;
  onOpenSync?: (() => void) | undefined;
  onVerifyMasterPassword: (masterPassword: string) => Promise<boolean>;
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
  onCopySecret: (value: string, label: string) => void;
  onClearClipboard: () => void;
  onLock: () => void;
}

const AVATAR_TONES = [
  "bg-blue-500/12 text-blue-600 dark:bg-blue-400/15 dark:text-blue-300",
  "bg-indigo-500/12 text-indigo-600 dark:bg-indigo-400/15 dark:text-indigo-300",
  "bg-emerald-500/12 text-emerald-600 dark:bg-emerald-400/15 dark:text-emerald-300",
  "bg-amber-500/12 text-amber-700 dark:bg-amber-400/15 dark:text-amber-300",
  "bg-rose-500/12 text-rose-600 dark:bg-rose-400/15 dark:text-rose-300",
  "bg-cyan-500/12 text-cyan-700 dark:bg-cyan-400/15 dark:text-cyan-300",
] as const;

function getAvatarTone(title: string): string {
  let hash = 0;
  for (let i = 0; i < title.length; i += 1) {
    hash = (hash * 31 + title.charCodeAt(i)) >>> 0;
  }
  return AVATAR_TONES[hash % AVATAR_TONES.length] ?? AVATAR_TONES[0];
}

function getMonogram(title: string): string {
  const trimmed = title.trim();
  if (!trimmed) return "V";
  return trimmed.slice(0, 1).toUpperCase();
}

function renderCategoryIcon(category: string) {
  const key = category.toLowerCase();
  if (key === "all") return <Layers className="size-4 shrink-0" aria-hidden="true" />;
  if (key === "logins") return <KeyRound className="size-4 shrink-0" aria-hidden="true" />;
  if (key === "finance") return <Landmark className="size-4 shrink-0" aria-hidden="true" />;
  if (key === "work") return <Briefcase className="size-4 shrink-0" aria-hidden="true" />;
  if (key === "personal") return <User className="size-4 shrink-0" aria-hidden="true" />;
  return <Tag className="size-4 shrink-0" aria-hidden="true" />;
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
  syncStatus = LOCAL_ONLY_SYNC_STATUS,
  onOpenSync,
  onVerifyMasterPassword,
  onAddEntry,
  onUpdateEntry,
  onDeleteEntry,
  onExportBackup,
  onRestoreBackup,
  onCopySecret,
  onClearClipboard,
  onLock,
}: VaultWorkspaceProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>(ALL_CATEGORIES);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [revealedEntryId, setRevealedEntryId] = useState<string | null>(null);
  const [revealSecondsRemaining, setRevealSecondsRemaining] = useState<number | null>(
    null,
  );
  const [pendingAuthAction, setPendingAuthAction] = useState<
    | null
    | { kind: "reveal"; entryId: string; entryTitle: string }
    | { kind: "copy-password"; entryId: string; entryTitle: string }
  >(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [backupDialog, setBackupDialog] = useState<"closed" | "export" | "restore">(
    "closed",
  );
  const [dialogState, setDialogState] = useState<
    | { mode: "closed" }
    | { mode: "create" }
    | { mode: "edit"; entry: LoginVaultEntry }
  >({ mode: "closed" });
  const revealIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const clearRevealedPassword = useCallback(() => {
    if (revealIntervalRef.current !== null) {
      clearInterval(revealIntervalRef.current);
      revealIntervalRef.current = null;
    }
    setRevealedEntryId(null);
    setRevealSecondsRemaining(null);
  }, []);

  const startRevealAutoMask = useCallback((entryId: string) => {
    if (revealIntervalRef.current !== null) {
      clearInterval(revealIntervalRef.current);
      revealIntervalRef.current = null;
    }
    setRevealedEntryId(entryId);
    setRevealSecondsRemaining(REVEAL_AUTO_MASK_SECONDS);
    let remaining = REVEAL_AUTO_MASK_SECONDS;
    revealIntervalRef.current = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        if (revealIntervalRef.current !== null) {
          clearInterval(revealIntervalRef.current);
          revealIntervalRef.current = null;
        }
        setRevealedEntryId(null);
        setRevealSecondsRemaining(null);
        return;
      }
      setRevealSecondsRemaining(remaining);
    }, 1_000);
  }, []);

  useEffect(() => {
    return () => {
      if (revealIntervalRef.current !== null) {
        clearInterval(revealIntervalRef.current);
        revealIntervalRef.current = null;
      }
    };
  }, []);

  const categories = useMemo(() => getAvailableCategories(entries), [entries]);
  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    counts.set(ALL_CATEGORIES.toLowerCase(), entries.length);
    for (const entry of entries) {
      const key = getEntryCategory(entry).toLowerCase();
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return counts;
  }, [entries]);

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
        clearRevealedPassword();
      }
      if (pendingAuthAction?.entryId === id) {
        setPendingAuthAction(null);
      }
    }
  }

  function handleSelectCategory(category: string) {
    if (category.toLowerCase() !== selectedCategory.toLowerCase()) {
      clearRevealedPassword();
      setPendingAuthAction(null);
    }
    setSelectedCategory(category);
  }

  function handleSearchChange(query: string) {
    clearRevealedPassword();
    setSearchQuery(query);
  }

  function handleSelectEntry(id: string) {
    setSelectedEntryId(id);
    clearRevealedPassword();
    setPendingAuthAction(null);
    setConfirmDeleteId(null);
  }

  function handleAuthorizedAction() {
    const action = pendingAuthAction;
    setPendingAuthAction(null);
    if (!action) {
      return;
    }

    const target = entries.find((entry) => entry.id === action.entryId);
    if (!target || target.kind !== "login" || !target.password) {
      return;
    }

    if (action.kind === "reveal") {
      startRevealAutoMask(target.id);
    } else if (action.kind === "copy-password") {
      onCopySecret(target.password, "Password");
    }
  }

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* Left SaaS Navigation Sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r bg-sidebar text-sidebar-foreground lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b px-5">
          <div className="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-xs">
            <Shield className="size-4" aria-hidden="true" />
          </div>
          <div className="flex flex-col leading-none">
            <span className="text-sm font-semibold tracking-tight text-foreground">
              VaultZero
            </span>
            <span className="text-[11px] text-muted-foreground">
              Zero-Knowledge
            </span>
          </div>
        </div>

        <nav className="flex flex-1 flex-col gap-6 overflow-y-auto px-3 py-4">
          <div className="flex flex-col gap-1">
            <span className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
              Categories
            </span>
            <div
              role="tablist"
              aria-label="Filter entries by category"
              className="flex flex-col gap-0.5"
            >
              {categories.map((category) => {
                const active =
                  selectedCategory.toLowerCase() === category.toLowerCase();
                const count = categoryCounts.get(category.toLowerCase()) ?? 0;

                return (
                  <button
                    key={category}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    aria-label={category}
                    onClick={() => handleSelectCategory(category)}
                    className={`flex items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                      active
                        ? "bg-accent text-accent-foreground shadow-2xs"
                        : "text-sidebar-foreground/80 hover:bg-muted/70 hover:text-foreground"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <span className={active ? "text-primary" : "text-muted-foreground"}>
                        {renderCategoryIcon(category)}
                      </span>
                      <span className="truncate">{category}</span>
                    </span>
                    <span
                      aria-hidden="true"
                      className={`rounded-md px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                        active
                          ? "bg-background/80 text-foreground"
                          : "text-muted-foreground"
                      }`}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col gap-1">
            <span className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
              Tools &amp; Backup
            </span>
            {onOpenSync ? (
              <button
                type="button"
                onClick={onOpenSync}
                disabled={isBusy}
                className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-sidebar-foreground/80 transition-colors cursor-pointer hover:bg-muted/70 hover:text-foreground disabled:opacity-50"
              >
                <Cloud className="size-4 text-muted-foreground" aria-hidden="true" />
                Sync
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => setBackupDialog("export")}
              disabled={isBusy}
              className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-sidebar-foreground/80 transition-colors cursor-pointer hover:bg-muted/70 hover:text-foreground disabled:opacity-50"
            >
              <Download className="size-4 text-muted-foreground" aria-hidden="true" />
              Export
            </button>
            <button
              type="button"
              onClick={() => setBackupDialog("restore")}
              disabled={isBusy}
              className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-sidebar-foreground/80 transition-colors cursor-pointer hover:bg-muted/70 hover:text-foreground disabled:opacity-50"
            >
              <Upload className="size-4 text-muted-foreground" aria-hidden="true" />
              Restore
            </button>
          </div>
        </nav>

        {/* Security Status Footer */}
        <div className="border-t p-3">
          <div className="flex flex-col gap-2 rounded-xl border bg-card/70 p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-medium text-foreground">
                <span className="size-2 rounded-full bg-success" aria-hidden="true" />
                Unlocked
              </span>
              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground tabular-nums">
                rev {revision ?? "-"}
              </span>
            </div>
            <p className="text-[11px] leading-snug text-muted-foreground">
              In-memory key only
              <br />
              Auto-locks after {formatTimeoutMinutes(autoLockTimeoutMs)}
            </p>
            <p className="truncate font-mono text-[10px] text-muted-foreground/80">
              {storageLabel}
            </p>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top SaaS Command Header */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b bg-card/85 px-4 backdrop-blur-md sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground lg:hidden">
              <Shield className="size-4" aria-hidden="true" />
            </div>
            <div className="flex items-center gap-2">
              <h2 className="truncate text-base font-semibold tracking-tight sm:text-lg">
                Your Vault
              </h2>
              <Badge
                variant="secondary"
                className="hidden font-mono text-[11px] tabular-nums sm:inline-flex"
              >
                {entries.length}
              </Badge>
            </div>
          </div>

          <div className="relative hidden max-w-md flex-1 md:block">
            <Search
              className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              type="search"
              value={searchQuery}
              onChange={(e) => handleSearchChange(e.target.value)}
              placeholder="Search titles, usernames, or URLs…"
              aria-label="Search vault entries"
              className="h-9 rounded-lg bg-muted/50 pl-9 text-sm transition-colors focus-visible:bg-card"
            />
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <SyncStatusBadge status={syncStatus} onClick={onOpenSync} />
            <ThemeToggle />
            <Button
              size="sm"
              onClick={() => setDialogState({ mode: "create" })}
              disabled={isBusy}
              className="h-9 px-3.5"
            >
              <Plus className="size-4" aria-hidden="true" />
              New entry
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={onLock}
              className="h-9 px-3"
            >
              <Lock className="size-4" aria-hidden="true" />
              <span className="hidden sm:inline">Lock</span>
              <span className="sr-only sm:hidden">Lock</span>
            </Button>
          </div>
        </header>

        <SyncErrorBanner status={syncStatus} onOpenSync={onOpenSync} />

        {/* Mobile search + category pills */}
        <div className="flex flex-col gap-2.5 border-b bg-card/50 px-4 py-3 md:hidden">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              type="search"
              value={searchQuery}
              onChange={(e) => handleSearchChange(e.target.value)}
              placeholder="Search titles, usernames, or URLs…"
              aria-label="Search vault entries mobile"
              className="h-9 bg-background pl-9"
            />
          </div>
          <div className="flex gap-1.5 overflow-x-auto pb-0.5">
            {categories.map((category) => {
              const active =
                selectedCategory.toLowerCase() === category.toLowerCase();
              return (
                <button
                  key={category}
                  type="button"
                  onClick={() => handleSelectCategory(category)}
                  className={`shrink-0 rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                    active
                      ? "bg-primary text-primary-foreground"
                      : "bg-muted text-muted-foreground"
                  }`}
                >
                  {category}
                </button>
              );
            })}
          </div>
        </div>

        {/* Clipboard Auto-Clear Status Bar */}
        {clipboardStatus ? (
          <div
            role="status"
            aria-live="polite"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-success/25 bg-success-muted px-4 py-2 text-xs text-foreground sm:px-6"
          >
            <span className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-success" aria-hidden="true" />
              <span>
                <strong>{clipboardStatus.label}</strong> copied — clipboard clears
                automatically in{" "}
                <strong className="font-mono tabular-nums">
                  {clipboardStatus.secondsRemaining}s
                </strong>
              </span>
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
        ) : null}

        {/* Two-Pane SaaS Split Workspace */}
        <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[360px_minmax(0,1fr)]">
          {/* Entry List Pane */}
          <section className="flex flex-col border-b bg-card/35 lg:border-r lg:border-b-0">
            <div className="flex items-center justify-between border-b px-4 py-2.5 text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{selectedCategory}</span>
              <span className="font-mono tabular-nums">
                {filteredEntries.length}{" "}
                {filteredEntries.length === 1 ? "item" : "items"}
              </span>
            </div>

            <div className="flex-1 overflow-y-auto p-3">
              {filteredEntries.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-xl border border-dashed bg-card/50 px-6 py-12 text-center">
                  <div className="mb-3 flex size-10 items-center justify-center rounded-xl bg-muted text-muted-foreground">
                    <KeyRound className="size-5" aria-hidden="true" />
                  </div>
                  <p className="text-sm font-medium text-foreground">
                    {entries.length === 0 ? "No entries yet" : "No matching entries"}
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {entries.length === 0
                      ? "Your vault is empty. Add your first login to get started."
                      : "Try a different search query or category filter."}
                  </p>
                </div>
              ) : (
                <ul className="flex flex-col gap-1" aria-label="Vault entries">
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
                          className={`group flex w-full items-center gap-3 rounded-xl border px-3 py-2.5 text-left transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                            isSelected
                              ? "border-primary/30 bg-accent/80 shadow-2xs"
                              : "border-transparent hover:bg-muted/70"
                          }`}
                        >
                          <div
                            aria-hidden="true"
                            className={`flex size-9 shrink-0 items-center justify-center rounded-lg text-sm font-semibold ${getAvatarTone(entry.title)}`}
                          >
                            {getMonogram(entry.title)}
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate text-sm font-medium text-foreground">
                                {entry.title}
                              </span>
                              {entry.favorite ? (
                                <Star
                                  className="size-3.5 shrink-0 fill-amber-400 text-amber-400"
                                  aria-label="Favorite"
                                />
                              ) : null}
                            </div>
                            <div className="mt-0.5 flex items-center justify-between gap-2">
                              <span className="truncate text-xs text-muted-foreground">
                                {subtitle}
                              </span>
                              <span className="shrink-0 text-[10px] font-medium text-muted-foreground/80">
                                {getEntryCategory(entry)}
                              </span>
                            </div>
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </section>

          {/* Detail Inspector Pane */}
          <main className="flex flex-1 flex-col overflow-y-auto p-6 lg:p-8">
            {selectedEntry ? (
              <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
                {/* Detail Hero Header */}
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex items-center gap-4">
                    <div
                      aria-hidden="true"
                      className={`flex size-14 shrink-0 items-center justify-center rounded-2xl text-xl font-semibold shadow-xs ${getAvatarTone(selectedEntry.title)}`}
                    >
                      {getMonogram(selectedEntry.title)}
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <div className="flex items-center gap-2">
                        <h3 className="text-xl font-semibold tracking-tight">
                          {selectedEntry.title}
                        </h3>
                        {selectedEntry.favorite ? (
                          <Star
                            className="size-4 fill-amber-400 text-amber-400"
                            aria-label="Favorite entry"
                          />
                        ) : null}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="secondary" className="gap-1.5">
                          {renderCategoryIcon(getEntryCategory(selectedEntry))}
                          {getEntryCategory(selectedEntry)}
                        </Badge>
                        {selectedEntry.kind === "login" &&
                        getDisplayHost(selectedEntry.uris[0]) ? (
                          <span className="text-xs text-muted-foreground">
                            {getDisplayHost(selectedEntry.uris[0])}
                          </span>
                        ) : null}
                      </div>
                    </div>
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

                {/* Inline Delete Confirmation */}
                {confirmDeleteId === selectedEntry.id ? (
                  <div
                    role="alertdialog"
                    aria-label="Confirm entry deletion"
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-destructive/35 bg-destructive/10 p-4 text-sm"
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

                {/* Grouped Credentials Card */}
                {selectedEntry.kind === "login" ? (
                  <div className="overflow-hidden rounded-2xl border bg-card shadow-xs">
                    <div className="flex items-center justify-between gap-4 border-b px-5 py-4">
                      <div className="min-w-0 flex-1">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                          Username / Email
                        </span>
                        <p className="mt-1 break-all text-sm font-medium text-foreground">
                          {selectedEntry.username || "—"}
                        </p>
                      </div>
                      {selectedEntry.username ? (
                        <Button
                          variant="outline"
                          size="icon"
                          className="shrink-0"
                          aria-label="Copy username"
                          onClick={() =>
                            onCopySecret(selectedEntry.username ?? "", "Username")
                          }
                        >
                          <Copy className="size-4" aria-hidden="true" />
                        </Button>
                      ) : null}
                    </div>

                    <div className="flex items-center justify-between gap-4 border-b px-5 py-4">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                            Password
                          </span>
                          {isPasswordRevealed && revealSecondsRemaining !== null ? (
                            <span
                              data-testid="reveal-countdown"
                              className="rounded-full bg-warning-muted px-2 py-0.5 font-mono text-[10px] font-medium text-warning tabular-nums"
                            >
                              Hides in {revealSecondsRemaining}s
                            </span>
                          ) : null}
                        </div>
                        <p
                          data-testid="detail-password"
                          className="mt-1 break-all font-mono text-sm font-medium text-foreground"
                        >
                          {selectedEntry.password
                            ? isPasswordRevealed
                              ? selectedEntry.password
                              : "••••••••••••"
                            : "—"}
                        </p>
                      </div>
                      {selectedEntry.password ? (
                        <div className="flex shrink-0 items-center gap-1.5">
                          <Button
                            variant="outline"
                            size="icon"
                            aria-label={
                              isPasswordRevealed ? "Hide password" : "Reveal password"
                            }
                            aria-pressed={isPasswordRevealed}
                            onClick={() => {
                              if (isPasswordRevealed) {
                                clearRevealedPassword();
                              } else {
                                setPendingAuthAction({
                                  kind: "reveal",
                                  entryId: selectedEntry.id,
                                  entryTitle: selectedEntry.title,
                                });
                              }
                            }}
                          >
                            {isPasswordRevealed ? (
                              <EyeOff className="size-4" aria-hidden="true" />
                            ) : (
                              <Eye className="size-4" aria-hidden="true" />
                            )}
                          </Button>
                          <Button
                            variant="outline"
                            size="icon"
                            aria-label="Copy password"
                            onClick={() => {
                              setPendingAuthAction({
                                kind: "copy-password",
                                entryId: selectedEntry.id,
                                entryTitle: selectedEntry.title,
                              });
                            }}
                          >
                            <Copy className="size-4" aria-hidden="true" />
                          </Button>
                        </div>
                      ) : null}
                    </div>

                    {selectedEntry.uris[0] && isSafeHttpUrl(selectedEntry.uris[0]) ? (
                      <div className="flex items-center justify-between gap-4 px-5 py-4">
                        <div className="min-w-0 flex-1">
                          <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                            Website
                          </span>
                          <div className="mt-1">
                            <a
                              href={selectedEntry.uris[0]}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 break-all text-sm font-medium text-primary underline-offset-4 hover:underline"
                            >
                              {selectedEntry.uris[0]}
                              <ExternalLink
                                className="size-3.5 shrink-0"
                                aria-hidden="true"
                              />
                            </a>
                          </div>
                        </div>
                        <Button
                          variant="outline"
                          size="icon"
                          className="shrink-0"
                          aria-label="Copy URL"
                          onClick={() =>
                            onCopySecret(selectedEntry.uris[0] ?? "", "URL")
                          }
                        >
                          <Copy className="size-4" aria-hidden="true" />
                        </Button>
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {/* Notes Card */}
                {selectedEntry.notes ? (
                  <div className="rounded-2xl border bg-card p-5 shadow-xs">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                      Secure Notes
                    </span>
                    <p className="mt-2 whitespace-pre-wrap break-words text-sm leading-relaxed text-foreground">
                      {selectedEntry.notes}
                    </p>
                  </div>
                ) : null}

                {/* Metadata Footer */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4 text-xs text-muted-foreground">
                  <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-[11px]">
                    <span>Created {formatTimestamp(selectedEntry.createdAt)}</span>
                    <span>Updated {formatTimestamp(selectedEntry.updatedAt)}</span>
                  </div>
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-success-muted px-2.5 py-0.5 text-[11px] font-medium text-success">
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                    AES-256-GCM
                  </span>
                </div>
              </div>
            ) : (
              <div className="flex flex-1 flex-col items-center justify-center gap-4 text-center">
                <div className="flex size-16 items-center justify-center rounded-2xl bg-primary/10 text-primary">
                  <Shield className="size-8" aria-hidden="true" />
                </div>
                <div className="max-w-sm space-y-1">
                  <p className="text-base font-semibold text-foreground">
                    {entries.length === 0
                      ? "Your encrypted vault is ready"
                      : "Select an entry to inspect"}
                  </p>
                  <p className="text-sm text-muted-foreground">
                    Select an entry from the list or add a new credential encrypted
                    strictly on this device.
                  </p>
                </div>
                <Button
                  size="sm"
                  onClick={() => setDialogState({ mode: "create" })}
                  disabled={isBusy}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  Add entry
                </Button>
              </div>
            )}
          </main>
        </div>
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
      ) : null}

      <MasterPasswordPromptModal
        open={pendingAuthAction !== null}
        actionDescription={
          pendingAuthAction?.kind === "reveal"
            ? `Verify Master Password to reveal password for ${pendingAuthAction.entryTitle}`
            : pendingAuthAction?.kind === "copy-password"
              ? `Verify Master Password to copy password for ${pendingAuthAction.entryTitle}`
              : ""
        }
        confirmLabel={
          pendingAuthAction?.kind === "copy-password"
            ? "Verify & Copy"
            : "Verify & Reveal"
        }
        onVerify={onVerifyMasterPassword}
        onVerified={handleAuthorizedAction}
        onClose={() => setPendingAuthAction(null)}
      />
    </div>
  );
}
