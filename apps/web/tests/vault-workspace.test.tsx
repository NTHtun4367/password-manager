// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { VaultEntry } from "@vaultzero/shared";
import { ThemeProvider } from "@/components/theme/ThemeProvider";
import { ThemeToggle } from "@/components/theme/ThemeToggle";
import { PasswordGeneratorPanel } from "@/components/vault/PasswordGeneratorPanel";
import { VaultWorkspace } from "@/components/vault/VaultWorkspace";
import type { VaultLoginEntryInput } from "@/lib/vault-entries";

afterEach(() => {
  cleanup();
});

const seedEntries: VaultEntry[] = [
  {
    id: "550e8400-e29b-41d4-a716-446655440000",
    kind: "login",
    title: "GitHub",
    folder: "Work",
    tags: [],
    favorite: true,
    username: "alice@example.com",
    password: "SuperSecretPassword!1",
    uris: ["https://github.com"],
    notes: "Primary developer account",
    createdAt: "2026-12-29T16:30:00.000Z",
    updatedAt: "2026-12-29T16:30:00.000Z",
  },
  {
    id: "660e8400-e29b-41d4-a716-446655440001",
    kind: "login",
    title: "Savings Bank",
    folder: "Finance",
    tags: [],
    favorite: false,
    username: "alice.bank",
    password: "BankPassword!2",
    uris: ["https://bank.example.com"],
    createdAt: "2026-12-29T16:20:00.000Z",
    updatedAt: "2026-12-29T16:20:00.000Z",
  },
];

describe("PasswordGeneratorPanel component", () => {
  it("generates CSPRNG passwords, adjusts length/charsets, and applies selection", () => {
    const onApply = vi.fn();
    render(<PasswordGeneratorPanel onApply={onApply} />);

    const initialPassword = screen.getByTestId("generated-password").textContent ?? "";
    expect(initialPassword.length).toBe(20);

    // Adjust length to 32.
    fireEvent.change(screen.getByLabelText("Length"), { target: { value: "32" } });
    const resized = screen.getByTestId("generated-password").textContent ?? "";
    expect(resized.length).toBe(32);

    // Exclude ambiguous characters.
    fireEvent.click(screen.getByLabelText(/Exclude ambiguous/i));
    const unambiguous = screen.getByTestId("generated-password").textContent ?? "";
    expect(unambiguous.length).toBe(32);
    expect(unambiguous).not.toMatch(/[O0Il1]/);

    // Regenerate produces a new value and applying calls onApply with it.
    fireEvent.click(screen.getByRole("button", { name: "Regenerate password" }));
    const nextPassword = screen.getByTestId("generated-password").textContent ?? "";
    fireEvent.click(screen.getByRole("button", { name: "Use password" }));
    expect(onApply).toHaveBeenCalledWith(nextPassword);
  });
});

describe("VaultWorkspace component", () => {
  it("masks password by default, toggles reveal, filters by category and search, and triggers copy", () => {
    const onCopySecret = vi.fn();
    render(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Electron encrypted userData file"
        isBusy={false}
        clipboardStatus={{ label: "Password", secondsRemaining: 28 }}
        onAddEntry={async () => ({ ok: true, id: "new-id" })}
        onUpdateEntry={async () => ({ ok: true })}
        onDeleteEntry={async () => ({ ok: true })}
        onExportBackup={async () => ({ ok: false, error: "unused" })}
        onRestoreBackup={async () => ({ ok: true, restoredCount: 0 })}
        onCopySecret={onCopySecret}
        onClearClipboard={vi.fn()}
        onLock={vi.fn()}
      />,
    );

    // Password is masked by default.
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");
    expect(screen.getByRole("status").textContent).toContain("28s");

    // Reveal toggle shows actual password and hides it again.
    fireEvent.click(screen.getByRole("button", { name: "Reveal password" }));
    expect(screen.getByTestId("detail-password").textContent).toBe("SuperSecretPassword!1");
    fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");

    // Copy password calls handler with secret value.
    fireEvent.click(screen.getByRole("button", { name: "Copy password" }));
    expect(onCopySecret).toHaveBeenCalledWith("SuperSecretPassword!1", "Password");

    // Category filter narrows entries.
    fireEvent.click(screen.getByRole("tab", { name: "Finance" }));
    const financeList = screen.getByRole("list", { name: "Vault entries" });
    expect(within(financeList).getByRole("button", { name: /Savings Bank/i })).toBeTruthy();
    expect(within(financeList).queryByRole("button", { name: /GitHub/i })).toBeNull();

    // Reset to All and filter by search URL.
    fireEvent.click(screen.getByRole("tab", { name: "All" }));
    fireEvent.change(screen.getByRole("searchbox", { name: "Search vault entries" }), {
      target: { value: "bank.example.com" },
    });
    const searchList = screen.getByRole("list", { name: "Vault entries" });
    expect(within(searchList).getByRole("button", { name: /Savings Bank/i })).toBeTruthy();
    expect(within(searchList).queryByRole("button", { name: /GitHub/i })).toBeNull();
  });

  it("supports creating an entry with the integrated password generator and confirming deletion", async () => {
    const onAddEntry = vi.fn<
      (input: VaultLoginEntryInput) => Promise<{ ok: true; id: string }>
    >(async () => ({
      ok: true,
      id: "770e8400-e29b-41d4-a716-446655440002",
    }));
    const onDeleteEntry = vi.fn(async () => ({ ok: true as const }));

    render(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Electron encrypted userData file"
        isBusy={false}
        clipboardStatus={null}
        onAddEntry={onAddEntry}
        onUpdateEntry={async () => ({ ok: true })}
        onDeleteEntry={onDeleteEntry}
        onExportBackup={async () => ({ ok: false, error: "unused" })}
        onRestoreBackup={async () => ({ ok: true, restoredCount: 0 })}
        onCopySecret={vi.fn()}
        onClearClipboard={vi.fn()}
        onLock={vi.fn()}
      />,
    );

    // Open New Entry dialog and apply a generated password.
    fireEvent.click(screen.getByRole("button", { name: "New entry" }));
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Email" } });
    fireEvent.change(screen.getByLabelText("Username / Email"), {
      target: { value: "alice@mail.example.com" },
    });
    fireEvent.change(screen.getByLabelText("Website URL"), {
      target: { value: "https://mail.example.com" },
    });
    fireEvent.change(screen.getByLabelText("Category"), {
      target: { value: "Personal" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    const generated = screen.getByTestId("generated-password").textContent ?? "";
    expect(generated.length).toBeGreaterThanOrEqual(20);
    fireEvent.click(screen.getByRole("button", { name: "Use password" }));

    fireEvent.click(screen.getByRole("button", { name: "Save entry" }));

    await waitFor(() => {
      expect(onAddEntry).toHaveBeenCalledTimes(1);
    });
    expect(onAddEntry).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Email",
        username: "alice@mail.example.com",
        password: generated,
        url: "https://mail.example.com",
        category: "Personal",
      }),
    );

    // Delete requires inline confirmation.
    fireEvent.click(screen.getByRole("button", { name: "Delete entry" }));
    expect(onDeleteEntry).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => {
      expect(onDeleteEntry).toHaveBeenCalledWith(seedEntries[0]!.id);
    });
  });

  it("displays visible sync status badges and error banner in the header", () => {
    const onOpenSync = vi.fn();
    const { rerender } = render(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Browser Encrypted Storage"
        isBusy={false}
        clipboardStatus={null}
        onOpenSync={onOpenSync}
        onAddEntry={async () => ({ ok: true, id: "new-id" })}
        onUpdateEntry={async () => ({ ok: true })}
        onDeleteEntry={async () => ({ ok: true })}
        onExportBackup={async () => ({ ok: false, error: "unused" })}
        onRestoreBackup={async () => ({ ok: true, restoredCount: 0 })}
        onCopySecret={vi.fn()}
        onClearClipboard={vi.fn()}
        onLock={vi.fn()}
      />,
    );

    const indicator = screen.getByTestId("sync-status-indicator");
    expect(indicator.textContent).toContain("Local Only");
    fireEvent.click(indicator);
    expect(onOpenSync).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("sync-error-banner")).toBeNull();

    rerender(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Browser Encrypted Storage"
        isBusy={false}
        clipboardStatus={null}
        syncStatus={{
          state: "synced",
          label: "Synced with MongoDB",
          message: null,
          email: "alice@example.com",
          remoteRevision: 3,
          lastSyncedAt: "2026-12-30T03:00:00.000Z",
        }}
        onOpenSync={onOpenSync}
        onAddEntry={async () => ({ ok: true, id: "new-id" })}
        onUpdateEntry={async () => ({ ok: true })}
        onDeleteEntry={async () => ({ ok: true })}
        onExportBackup={async () => ({ ok: false, error: "unused" })}
        onRestoreBackup={async () => ({ ok: true, restoredCount: 0 })}
        onCopySecret={vi.fn()}
        onClearClipboard={vi.fn()}
        onLock={vi.fn()}
      />,
    );
    expect(screen.getByTestId("sync-status-indicator").textContent).toContain(
      "Synced with MongoDB",
    );

    rerender(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Browser Encrypted Storage"
        isBusy={false}
        clipboardStatus={null}
        syncStatus={{
          state: "error",
          label: "Sync Error",
          message: "Database is temporarily unavailable.",
          email: "alice@example.com",
          remoteRevision: 3,
          lastSyncedAt: null,
        }}
        onOpenSync={onOpenSync}
        onAddEntry={async () => ({ ok: true, id: "new-id" })}
        onUpdateEntry={async () => ({ ok: true })}
        onDeleteEntry={async () => ({ ok: true })}
        onExportBackup={async () => ({ ok: false, error: "unused" })}
        onRestoreBackup={async () => ({ ok: true, restoredCount: 0 })}
        onCopySecret={vi.fn()}
        onClearClipboard={vi.fn()}
        onLock={vi.fn()}
      />,
    );
    expect(screen.getByTestId("sync-status-indicator").textContent).toContain(
      "Sync Error",
    );
    expect(screen.getByTestId("sync-error-banner").textContent).toContain(
      "Database is temporarily unavailable.",
    );
  });
});

describe("ThemeToggle component", () => {
  it("toggles between light and dark theme on documentElement", () => {
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    const toggle = screen.getByRole("button", { name: /Switch to (light|dark) theme/i });
    const wasDark = document.documentElement.classList.contains("dark");
    fireEvent.click(toggle);
    expect(document.documentElement.classList.contains("dark")).toBe(!wasDark);
    fireEvent.click(
      screen.getByRole("button", { name: /Switch to (light|dark) theme/i }),
    );
    expect(document.documentElement.classList.contains("dark")).toBe(wasDark);
  });
});
