import { afterEach, describe, expect, it, vi } from "vitest";
import { ARGON2ID_FAST_TEST_PROFILE } from "@vaultzero/crypto";
import {
  DEFAULT_CLIPBOARD_CLEAR_MS,
  SecretClipboardController,
} from "../src/lib/clipboard.js";
import {
  filterVaultEntries,
  getAvailableCategories,
} from "../src/lib/vault-entries.js";
import { VaultSessionManager } from "../src/lib/vault-session.js";
import { createMemoryVaultStorage } from "../src/lib/vault-storage.js";

afterEach(() => {
  vi.useRealTimers();
});

describe("Vault CRUD persistence, nonce rotation, search, and clipboard auto-clear", () => {
  it("persists add/update/delete mutations with fresh nonces and incremented revision AAD", async () => {
    const storage = createMemoryVaultStorage();
    const manager = new VaultSessionManager({
      storage,
      kdfParams: ARGON2ID_FAST_TEST_PROFILE,
    });

    await manager.initialize();
    await manager.createVault("crud-master-password", "crud-master-password", true);

    const rev1 = await storage.readEncrypted();
    expect(rev1?.revision).toBe(1);

    // Add entry 1 -> revision 2 with fresh nonce.
    const added1 = await manager.addEntry({
      title: "GitHub",
      username: "alice@example.com",
      password: "first-secret-password",
      url: "https://github.com/login",
      notes: "2FA enabled",
      category: "Work",
      favorite: true,
    });
    expect(added1.ok).toBe(true);
    if (!added1.ok) return;

    const rev2 = await storage.readEncrypted();
    expect(rev2?.revision).toBe(2);
    expect(rev2?.envelope.nonce).not.toBe(rev1?.envelope.nonce);
    expect(manager.getSnapshot().entryCount).toBe(1);

    // Reject javascript: URI XSS payload cleanly without bumping revision.
    const badUrl = await manager.addEntry({
      title: "Bad",
      url: "javascript:alert(1)",
      category: "Logins",
    });
    expect(badUrl.ok).toBe(false);
    expect((await storage.readEncrypted())?.revision).toBe(2);

    // Add entry 2 with custom category -> revision 3.
    const added2 = await manager.addEntry({
      title: "Airline Miles",
      username: "alice-flyer",
      password: "miles-password-123",
      url: "https://airline.example.com",
      category: "Travel",
    });
    expect(added2.ok).toBe(true);
    if (!added2.ok) return;

    const rev3 = await storage.readEncrypted();
    expect(rev3?.revision).toBe(3);
    expect(rev3?.envelope.nonce).not.toBe(rev2?.envelope.nonce);

    // Update entry 1 -> revision 4 with fresh nonce.
    const updated = await manager.updateEntry(added1.id, {
      title: "GitHub Enterprise",
      username: "alice@corp.example.com",
      password: "rotated-secret-password",
      url: "https://github.corp.example.com",
      notes: "Updated note",
      category: "Work",
      favorite: true,
    });
    expect(updated.ok).toBe(true);
    const rev4 = await storage.readEncrypted();
    expect(rev4?.revision).toBe(4);
    expect(rev4?.envelope.nonce).not.toBe(rev3?.envelope.nonce);

    // Lock clears decrypted entries from snapshot immediately.
    manager.lock("manual");
    expect(manager.getSnapshot().status).toBe("locked");
    expect(manager.getSnapshot().entries).toEqual([]);
    expect(manager.getSnapshot().entryCount).toBe(0);

    // Unlock restores updated state from encrypted envelope.
    expect(await manager.unlockVault("crud-master-password")).toBe(true);
    const restored = manager.getSnapshot().entries;
    expect(restored.length).toBe(2);

    // Categories include presets plus custom "Travel".
    expect(getAvailableCategories(restored)).toEqual([
      "All",
      "Logins",
      "Finance",
      "Work",
      "Personal",
      "Travel",
    ]);

    // Search filters by title, username, URL, and category.
    expect(filterVaultEntries(restored, "github", "All").map((e) => e.title)).toEqual([
      "GitHub Enterprise",
    ]);
    expect(filterVaultEntries(restored, "alice-flyer", "All").map((e) => e.title)).toEqual([
      "Airline Miles",
    ]);
    expect(
      filterVaultEntries(restored, "airline.example.com", "Travel").map((e) => e.title),
    ).toEqual(["Airline Miles"]);
    expect(filterVaultEntries(restored, "github", "Finance")).toEqual([]);

    // Delete entry 2 -> revision 5 with fresh nonce.
    const deleted = await manager.deleteEntry(added2.id);
    expect(deleted.ok).toBe(true);
    const rev5 = await storage.readEncrypted();
    expect(rev5?.revision).toBe(5);
    expect(rev5?.envelope.nonce).not.toBe(rev4?.envelope.nonce);
    expect(manager.getSnapshot().entryCount).toBe(1);

    manager.dispose();
  });

  it("clears copied secrets after 30 seconds via Electron IPC or Web Clipboard", async () => {
    vi.useFakeTimers();

    // Electron desktop clipboard branch.
    const desktopClipboard = {
      copySecret: vi.fn(async () => undefined),
      clearIfMatches: vi.fn(async () => undefined),
    };
    const statuses: Array<{ label: string; secondsRemaining: number } | null> = [];
    const desktopController = new SecretClipboardController({
      desktopClipboard,
      onStatusChange: (status) => statuses.push(status),
    });

    expect(await desktopController.copySecret("s3cr3t", "Password")).toBe(true);
    expect(desktopClipboard.copySecret).toHaveBeenCalledWith("s3cr3t");
    expect(statuses[0]?.secondsRemaining).toBe(30);

    await vi.advanceTimersByTimeAsync(DEFAULT_CLIPBOARD_CLEAR_MS - 1_000);
    expect(desktopClipboard.clearIfMatches).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1_000);
    expect(desktopClipboard.clearIfMatches).toHaveBeenCalledTimes(1);
    expect(statuses.at(-1)).toBeNull();
    desktopController.dispose();

    // Web Clipboard API fallback branch (only clears if clipboard content matches).
    let webValue = "";
    const webClipboard = {
      writeText: vi.fn(async (text: string) => {
        webValue = text;
      }),
      readText: vi.fn(async () => webValue),
    };
    const webController = new SecretClipboardController({ webClipboard });

    await webController.copySecret("my-web-secret", "Password");
    expect(webValue).toBe("my-web-secret");
    await vi.advanceTimersByTimeAsync(DEFAULT_CLIPBOARD_CLEAR_MS);
    expect(webValue).toBe("");

    // Does not clobber unrelated text copied by the user before timeout.
    await webController.copySecret("another-secret", "Password");
    webValue = "user-copied-something-else";
    await vi.advanceTimersByTimeAsync(DEFAULT_CLIPBOARD_CLEAR_MS);
    expect(webValue).toBe("user-copied-something-else");
    webController.dispose();
  });
});
