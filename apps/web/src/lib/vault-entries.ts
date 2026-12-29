import {
  loginVaultEntrySchema,
  type VaultEntry,
} from "@vaultzero/shared";

export const PRESET_CATEGORIES = [
  "Logins",
  "Finance",
  "Work",
  "Personal",
] as const;

export const ALL_CATEGORIES = "All" as const;
export const DEFAULT_CATEGORY = "Logins" as const;

export interface VaultLoginEntryInput {
  title: string;
  username?: string;
  password?: string;
  url?: string;
  notes?: string;
  category: string;
  favorite?: boolean;
}

export type LoginVaultEntry = Extract<VaultEntry, { kind: "login" }>;

export function getEntryCategory(entry: VaultEntry): string {
  const folder = entry.folder?.trim();
  return folder && folder.length > 0 ? folder : DEFAULT_CATEGORY;
}

export function normalizeCategory(rawCategory: string): string {
  const trimmed = rawCategory.trim();
  return trimmed.length > 0 ? trimmed : DEFAULT_CATEGORY;
}

export function getAvailableCategories(entries: ReadonlyArray<VaultEntry>): string[] {
  const seen = new Set<string>();
  const categories: string[] = [];

  for (const preset of PRESET_CATEGORIES) {
    seen.add(preset.toLowerCase());
    categories.push(preset);
  }

  const custom: string[] = [];
  for (const entry of entries) {
    const category = getEntryCategory(entry);
    const key = category.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      custom.push(category);
    }
  }

  custom.sort((a, b) => a.localeCompare(b));
  return [ALL_CATEGORIES, ...categories, ...custom];
}

export function filterVaultEntries(
  entries: ReadonlyArray<VaultEntry>,
  query: string,
  selectedCategory: string,
): VaultEntry[] {
  const normalizedQuery = query.trim().toLowerCase();
  const filterByCategory =
    selectedCategory.length > 0 && selectedCategory !== ALL_CATEGORIES;
  const normalizedCategory = selectedCategory.toLowerCase();

  const matches = entries.filter((entry) => {
    if (filterByCategory) {
      if (getEntryCategory(entry).toLowerCase() !== normalizedCategory) {
        return false;
      }
    }

    if (normalizedQuery.length === 0) {
      return true;
    }

    if (entry.title.toLowerCase().includes(normalizedQuery)) {
      return true;
    }

    if (entry.kind === "login") {
      if (entry.username?.toLowerCase().includes(normalizedQuery)) {
        return true;
      }
      if (entry.uris.some((uri) => uri.toLowerCase().includes(normalizedQuery))) {
        return true;
      }
    }

    return false;
  });

  matches.sort((a, b) => {
    if (a.favorite !== b.favorite) {
      return a.favorite ? -1 : 1;
    }
    return b.updatedAt.localeCompare(a.updatedAt);
  });

  return matches;
}

export function buildLoginVaultEntry(
  input: VaultLoginEntryInput,
  existing?: LoginVaultEntry,
): { ok: true; entry: LoginVaultEntry } | { ok: false; error: string } {
  const title = input.title.trim();
  const username = input.username?.trim();
  const password = input.password;
  const url = input.url?.trim();
  const notes = input.notes?.trim();
  const category = normalizeCategory(input.category);
  const now = new Date().toISOString();

  const candidate = {
    id: existing?.id ?? globalThis.crypto.randomUUID(),
    kind: "login" as const,
    title,
    folder: category,
    tags: existing?.tags ?? [],
    favorite: input.favorite ?? existing?.favorite ?? false,
    ...(notes && notes.length > 0 ? { notes } : {}),
    ...(username && username.length > 0 ? { username } : {}),
    ...(password && password.length > 0 ? { password } : {}),
    uris: url && url.length > 0 ? [url] : [],
    ...(existing?.totp ? { totp: existing.totp } : {}),
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  const parsed = loginVaultEntrySchema.safeParse(candidate);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    return {
      ok: false,
      error: firstIssue?.message ?? "Please check the entry fields and try again.",
    };
  }

  return { ok: true, entry: parsed.data };
}

export function getDisplayHost(url: string | undefined): string | null {
  if (!url) {
    return null;
  }
  try {
    const parsed = new URL(url);
    return parsed.hostname;
  } catch {
    return null;
  }
}

export function estimatePasswordEntropyBits(password: string): number {
  if (password.length === 0) {
    return 0;
  }
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 23;
  if (pool === 0) {
    return 0;
  }
  return Math.round(password.length * Math.log2(pool));
}
