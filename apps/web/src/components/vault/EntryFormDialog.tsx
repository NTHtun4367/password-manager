"use client";

import { useState } from "react";
import {
  Briefcase,
  Eye,
  EyeOff,
  KeyRound,
  Landmark,
  Sparkles,
  Tag,
  User,
  X,
} from "lucide-react";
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
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  DEFAULT_CATEGORY,
  PRESET_CATEGORIES,
  getEntryCategory,
  type LoginVaultEntry,
  type VaultLoginEntryInput,
} from "@/lib/vault-entries";
import { PasswordGeneratorPanel } from "./PasswordGeneratorPanel";

const CUSTOM_CATEGORY_OPTION = "__custom__";

const CATEGORY_META: Record<
  string,
  { dotClass: string; iconClass: string; Icon: typeof KeyRound }
> = {
  logins: {
    dotClass: "bg-sky-400",
    iconClass: "text-sky-600 dark:text-sky-400",
    Icon: KeyRound,
  },
  finance: {
    dotClass: "bg-emerald-400",
    iconClass: "text-emerald-600 dark:text-emerald-400",
    Icon: Landmark,
  },
  work: {
    dotClass: "bg-indigo-400",
    iconClass: "text-indigo-600 dark:text-indigo-400",
    Icon: Briefcase,
  },
  personal: {
    dotClass: "bg-amber-400",
    iconClass: "text-amber-600 dark:text-amber-400",
    Icon: User,
  },
};

function CategoryOptionLabel({ category }: { category: string }) {
  const meta = CATEGORY_META[category.toLowerCase()];
  const Icon = meta?.Icon ?? Tag;
  const dotClass = meta?.dotClass ?? "bg-slate-400";
  const iconClass = meta?.iconClass ?? "text-slate-500 dark:text-muted-foreground";

  return (
    <span className="flex items-center gap-2">
      <span className={`size-2 shrink-0 rounded-full ${dotClass}`} aria-hidden="true" />
      <Icon className={`size-3.5 shrink-0 ${iconClass}`} aria-hidden="true" />
      <span>{category}</span>
    </span>
  );
}

export interface EntryFormDialogProps {
  existingEntry?: LoginVaultEntry | undefined;
  isBusy: boolean;
  onSubmit: (
    input: VaultLoginEntryInput,
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onCancel: () => void;
  onCopyGenerated?: (password: string) => void;
}

export function EntryFormDialog({
  existingEntry,
  isBusy,
  onSubmit,
  onCancel,
  onCopyGenerated,
}: EntryFormDialogProps) {
  const initialCategory = existingEntry
    ? getEntryCategory(existingEntry)
    : DEFAULT_CATEGORY;
  const isPreset = (PRESET_CATEGORIES as readonly string[]).includes(
    initialCategory,
  );

  const [title, setTitle] = useState(existingEntry?.title ?? "");
  const [username, setUsername] = useState(existingEntry?.username ?? "");
  const [password, setPassword] = useState(existingEntry?.password ?? "");
  const [url, setUrl] = useState(existingEntry?.uris[0] ?? "");
  const [notes, setNotes] = useState(existingEntry?.notes ?? "");
  const [categorySelect, setCategorySelect] = useState(
    isPreset ? initialCategory : CUSTOM_CATEGORY_OPTION,
  );
  const [customCategory, setCustomCategory] = useState(
    isPreset ? "" : initialCategory,
  );
  const [favorite, setFavorite] = useState(existingEntry?.favorite ?? false);
  const [showPassword, setShowPassword] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  async function handleFormSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);

    const resolvedCategory =
      categorySelect === CUSTOM_CATEGORY_OPTION
        ? customCategory.trim()
        : categorySelect;

    if (categorySelect === CUSTOM_CATEGORY_OPTION && resolvedCategory.length === 0) {
      setFormError("Please enter a custom category name.");
      return;
    }

    const result = await onSubmit({
      title,
      username,
      password,
      url,
      notes,
      category: resolvedCategory,
      favorite,
    });

    if (!result.ok) {
      setFormError(result.error);
      return;
    }

    setPassword("");
  }

  const dialogTitle = existingEntry ? "Edit Vault Entry" : "New Vault Entry";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm dark:bg-black/65"
      onKeyDown={(e) => {
        if (e.key === "Escape" && !e.defaultPrevented) {
          onCancel();
        }
      }}
    >
      <Card
        role="dialog"
        aria-modal="true"
        aria-labelledby="entry-dialog-title"
        className="max-h-[90vh] w-full max-w-lg overflow-y-auto shadow-lg"
      >
        <CardHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle id="entry-dialog-title">{dialogTitle}</CardTitle>
              <CardDescription>
                Changes are re-encrypted locally with a fresh nonce before saving.
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={onCancel}
              aria-label="Close dialog"
            >
              <X className="size-4" aria-hidden="true" />
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleFormSubmit(e)} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="entry-title">Title</Label>
              <Input
                id="entry-title"
                required
                maxLength={256}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., GitHub, Primary Bank"
                disabled={isBusy}
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="entry-category">Category</Label>
                <Select
                  value={categorySelect}
                  onValueChange={setCategorySelect}
                  disabled={isBusy}
                >
                  <SelectTrigger id="entry-category" aria-label="Category">
                    <SelectValue placeholder="Select a category" />
                  </SelectTrigger>
                  <SelectContent>
                    {PRESET_CATEGORIES.map((category) => (
                      <SelectItem key={category} value={category}>
                        <CategoryOptionLabel category={category} />
                      </SelectItem>
                    ))}
                    <SelectSeparator />
                    <SelectItem value={CUSTOM_CATEGORY_OPTION}>
                      <CategoryOptionLabel category="Custom…" />
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {categorySelect === CUSTOM_CATEGORY_OPTION ? (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="entry-custom-category">Custom Category</Label>
                  <Input
                    id="entry-custom-category"
                    maxLength={256}
                    value={customCategory}
                    onChange={(e) => setCustomCategory(e.target.value)}
                    placeholder="e.g., Travel"
                    disabled={isBusy}
                  />
                </div>
              ) : (
                <label className="flex items-center gap-2 self-end pb-2 text-sm text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={favorite}
                    onChange={(e) => setFavorite(e.target.checked)}
                    disabled={isBusy}
                    className="size-4 accent-primary"
                  />
                  Mark as favorite
                </label>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="entry-username">Username / Email</Label>
              <Input
                id="entry-username"
                autoComplete="off"
                spellCheck={false}
                maxLength={512}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice@example.com"
                disabled={isBusy}
              />
            </div>

            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="entry-password">Password</Label>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setShowGenerator((prev) => !prev)}
                  aria-expanded={showGenerator}
                >
                  <Sparkles className="size-3.5" aria-hidden="true" />
                  {showGenerator ? "Hide generator" : "Generate"}
                </Button>
              </div>
              <div className="flex items-center gap-2">
                <Input
                  id="entry-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  spellCheck={false}
                  maxLength={10_000}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter or generate a strong password"
                  disabled={isBusy}
                  className="font-mono"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                >
                  {showPassword ? (
                    <EyeOff className="size-4" aria-hidden="true" />
                  ) : (
                    <Eye className="size-4" aria-hidden="true" />
                  )}
                </Button>
              </div>
              {showGenerator ? (
                <PasswordGeneratorPanel
                  onApply={(nextPassword) => {
                    setPassword(nextPassword);
                    setShowGenerator(false);
                  }}
                  {...(onCopyGenerated ? { onCopy: onCopyGenerated } : {})}
                  onClose={() => setShowGenerator(false)}
                />
              ) : null}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="entry-url">Website URL</Label>
              <Input
                id="entry-url"
                type="url"
                autoComplete="off"
                spellCheck={false}
                maxLength={2_048}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                disabled={isBusy}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="entry-notes">Notes</Label>
              <Textarea
                id="entry-notes"
                maxLength={100_000}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Recovery notes, PINs, or account details (encrypted at rest)."
                disabled={isBusy}
              />
            </div>

            {categorySelect === CUSTOM_CATEGORY_OPTION ? (
              <label className="flex items-center gap-2 text-sm text-muted-foreground">
                <input
                  type="checkbox"
                  checked={favorite}
                  onChange={(e) => setFavorite(e.target.checked)}
                  disabled={isBusy}
                  className="size-4 accent-primary"
                />
                Mark as favorite
              </label>
            ) : null}

            {formError ? (
              <p role="alert" className="text-sm text-destructive">
                {formError}
              </p>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                onClick={onCancel}
                disabled={isBusy}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={isBusy}>
                {isBusy
                  ? "Encrypting & saving…"
                  : existingEntry
                    ? "Save changes"
                    : "Save entry"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
