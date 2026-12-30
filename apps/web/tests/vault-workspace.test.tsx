// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { VaultEntry } from "@vaultzero/shared";
import { ThemeProvider } from "@/components/theme/ThemeProvider";
import { ThemeToggle } from "@/components/theme/ThemeToggle";
import { MasterPasswordPromptModal } from "@/components/vault/MasterPasswordPromptModal";
import { PasswordGeneratorPanel } from "@/components/vault/PasswordGeneratorPanel";
import { VaultWorkspace } from "@/components/vault/VaultWorkspace";
import type { VaultLoginEntryInput } from "@/lib/vault-entries";

afterEach(() => {
  vi.useRealTimers();
  cleanup();
});

// Radix Select relies on DOM pointer-capture and scrollIntoView APIs absent in jsdom.
if (typeof Element !== "undefined") {
  if (!Element.prototype.hasPointerCapture) {
    Element.prototype.hasPointerCapture = () => false;
  }
  if (!Element.prototype.setPointerCapture) {
    Element.prototype.setPointerCapture = () => undefined;
  }
  if (!Element.prototype.releasePointerCapture) {
    Element.prototype.releasePointerCapture = () => undefined;
  }
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = () => undefined;
  }
}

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
  it("requires Master Password verification before reveal/copy, blocks wrong password, clears input, and auto-re-masks after 30s", async () => {
    const onCopySecret = vi.fn();
    const onVerifyMasterPassword = vi.fn(
      async (pw: string) => pw === "CorrectMaster!1",
    );

    render(
      <VaultWorkspace
        entries={seedEntries}
        revision={2}
        autoLockTimeoutMs={300_000}
        storageLabel="Electron encrypted userData file"
        isBusy={false}
        clipboardStatus={{ label: "Password", secondsRemaining: 28 }}
        onVerifyMasterPassword={onVerifyMasterPassword}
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

    // Clicking Reveal opens re-prompt modal instead of unmasking immediately.
    fireEvent.click(screen.getByRole("button", { name: "Reveal password" }));
    const revealDialog = screen.getByRole("dialog");
    expect(within(revealDialog).getByText(/reveal password for GitHub/i)).toBeTruthy();
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");

    // Wrong password blocks reveal, shows inline error, and clears input.
    const revealInput = within(revealDialog).getByLabelText("Master Password") as HTMLInputElement;
    fireEvent.change(revealInput, { target: { value: "WrongPass!" } });
    fireEvent.click(within(revealDialog).getByRole("button", { name: "Verify & Reveal" }));
    await waitFor(() => {
      expect(within(revealDialog).getByRole("alert").textContent).toMatch(/Incorrect master password/i);
    });
    expect(revealInput.value).toBe("");
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");

    // Correct password unmasks password and starts 30s countdown.
    vi.useFakeTimers();
    fireEvent.change(revealInput, { target: { value: "CorrectMaster!1" } });
    await act(async () => {
      fireEvent.click(within(revealDialog).getByRole("button", { name: "Verify & Reveal" }));
    });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByTestId("detail-password").textContent).toBe("SuperSecretPassword!1");
    expect(screen.getByTestId("reveal-countdown").textContent).toContain("30s");

    // Auto-re-masks after 30 seconds.
    await act(async () => {
      vi.advanceTimersByTime(30_000);
    });
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");
    expect(screen.queryByTestId("reveal-countdown")).toBeNull();
    vi.useRealTimers();

    // Switching entries re-masks an already revealed password immediately.
    fireEvent.click(screen.getByRole("button", { name: "Reveal password" }));
    const secondRevealDialog = screen.getByRole("dialog");
    fireEvent.change(within(secondRevealDialog).getByLabelText("Master Password"), {
      target: { value: "CorrectMaster!1" },
    });
    fireEvent.click(within(secondRevealDialog).getByRole("button", { name: "Verify & Reveal" }));
    await waitFor(() => {
      expect(screen.getByTestId("detail-password").textContent).toBe("SuperSecretPassword!1");
    });
    fireEvent.click(screen.getByRole("button", { name: /Savings Bank/i }));
    expect(screen.getByTestId("detail-password").textContent).toBe("••••••••••••");

    // Copy password requires verification: wrong password blocks copy; correct allows copy.
    fireEvent.click(screen.getByRole("button", { name: "Copy password" }));
    const copyDialog = screen.getByRole("dialog");
    expect(within(copyDialog).getByText(/copy password for Savings Bank/i)).toBeTruthy();
    const copyInput = within(copyDialog).getByLabelText("Master Password") as HTMLInputElement;
    fireEvent.change(copyInput, { target: { value: "WrongPass!" } });
    fireEvent.click(within(copyDialog).getByRole("button", { name: "Verify & Copy" }));
    await waitFor(() => {
      expect(within(copyDialog).getByRole("alert").textContent).toMatch(/Incorrect master password/i);
    });
    expect(onCopySecret).not.toHaveBeenCalled();
    expect(copyInput.value).toBe("");

    fireEvent.change(copyInput, { target: { value: "CorrectMaster!1" } });
    fireEvent.click(within(copyDialog).getByRole("button", { name: "Verify & Copy" }));
    await waitFor(() => {
      expect(onCopySecret).toHaveBeenCalledWith("BankPassword!2", "Password");
    });
    expect(screen.queryByRole("dialog")).toBeNull();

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
        onVerifyMasterPassword={async () => true}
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
    const categoryTrigger = screen.getByRole("combobox", { name: "Category" });
    fireEvent.keyDown(categoryTrigger, { key: "Enter" });
    const personalOption = await screen.findByRole("option", { name: "Personal" });
    fireEvent.click(personalOption);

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
        onVerifyMasterPassword={async () => true}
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
        onVerifyMasterPassword={async () => true}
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
        onVerifyMasterPassword={async () => true}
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

describe("MasterPasswordPromptModal component", () => {
  it("supports show/hide toggle, loading state, and clears password input after submit or cancel/reopen", async () => {
    let resolveVerify: ((ok: boolean) => void) | undefined;
    const onVerify = vi.fn(
      () =>
        new Promise<boolean>((resolve) => {
          resolveVerify = resolve;
        }),
    );
    const onVerified = vi.fn();
    const onClose = vi.fn();

    const { rerender } = render(
      <MasterPasswordPromptModal
        open
        actionDescription="Verify Master Password to reveal password for GitHub"
        confirmLabel="Verify & Reveal"
        onVerify={onVerify}
        onVerified={onVerified}
        onClose={onClose}
      />,
    );

    const input = screen.getByLabelText("Master Password") as HTMLInputElement;
    expect(input.type).toBe("password");
    fireEvent.click(screen.getByRole("button", { name: "Show master password" }));
    expect(input.type).toBe("text");
    fireEvent.click(screen.getByRole("button", { name: "Hide master password" }));
    expect(input.type).toBe("password");

    fireEvent.change(input, { target: { value: "MySecretMaster!" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify & Reveal" }));

    // Immediately cleared and shows loading spinner while Argon2id runs.
    expect(input.value).toBe("");
    expect(screen.getByRole("button", { name: /Verifying/i }).hasAttribute("disabled")).toBe(
      true,
    );

    await act(async () => {
      resolveVerify?.(true);
    });
    expect(onVerified).toHaveBeenCalledTimes(1);

    // Cancel clears input cleanly when closed and reopened.
    rerender(
      <MasterPasswordPromptModal
        open={false}
        actionDescription="Verify Master Password to copy password for GitHub"
        confirmLabel="Verify & Copy"
        onVerify={onVerify}
        onVerified={onVerified}
        onClose={onClose}
      />,
    );
    rerender(
      <MasterPasswordPromptModal
        open
        actionDescription="Verify Master Password to copy password for GitHub"
        confirmLabel="Verify & Copy"
        onVerify={onVerify}
        onVerified={onVerified}
        onClose={onClose}
      />,
    );
    const reopenedInput = screen.getByLabelText("Master Password") as HTMLInputElement;
    expect(reopenedInput.value).toBe("");
    fireEvent.change(reopenedInput, { target: { value: "PartialSecret" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("surfaces real verification errors instead of misreporting them as wrong password", async () => {
    const onVerify = vi.fn(async () => {
      throw new Error("Unable to read encrypted vault from local storage.");
    });
    render(
      <MasterPasswordPromptModal
        open
        actionDescription="Verify Master Password to copy password for GitHub"
        confirmLabel="Verify & Copy"
        onVerify={onVerify}
        onVerified={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    const input = screen.getByLabelText("Master Password") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "CorrectPass!123" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify & Copy" }));

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toBe(
        "Unable to read encrypted vault from local storage.",
      );
    });
    expect(input.value).toBe("");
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
