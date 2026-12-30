import fs from "node:fs/promises";
import { expect, test } from "@playwright/test";

test("full zero-knowledge vault E2E lifecycle", async ({ page, browser }) => {
  const masterPassword = "E2E-Correct-Horse-Battery-Staple!";
  const backupPassword = "E2E-Encrypted-Backup-Passphrase!";

  await page.goto("/");

  // 1. Create vault (verifies unrecoverability warning + acknowledgment).
  await expect(
    page.getByRole("heading", { name: "Create Local Encrypted Vault" }),
  ).toBeVisible();
  await page.getByLabel("Master Password", { exact: true }).fill(masterPassword);
  await page.getByLabel("Confirm Master Password").fill(masterPassword);
  await page
    .getByLabel(/cannot reset or recover a forgotten master password/i)
    .check();
  await page.getByRole("button", { name: "Create Vault" }).click();

  await expect(page.getByRole("heading", { name: "Your Vault" })).toBeVisible();

  // 2. Add credential using the CSPRNG password generator.
  await page.getByRole("button", { name: "New entry" }).click();
  await page.getByLabel("Title").fill("GitHub Work");
  await page.getByRole("combobox", { name: "Category" }).click();
  await page.getByRole("option", { name: "Work" }).click();
  await page.getByLabel("Username / Email").fill("alice@corp.example.com");
  await page.getByLabel("Website URL").fill("https://github.com/login");
  await page.getByLabel("Notes").fill("Primary engineering login");

  await page.getByRole("button", { name: "Generate" }).click();
  const generatedPassword = (
    await page.getByTestId("generated-password").textContent()
  )?.trim();
  expect(generatedPassword?.length).toBe(20);
  await page.getByRole("button", { name: "Use password" }).click();
  await page.getByRole("button", { name: "Save entry" }).click();

  const entriesList = page.getByRole("list", { name: "Vault entries" });
  await expect(entriesList.getByRole("button", { name: /GitHub Work/i })).toBeVisible();

  // Password is masked by default; Reveal requires Master Password verification.
  await expect(page.getByTestId("detail-password")).toHaveText("••••••••••••");
  await page.getByRole("button", { name: "Reveal password" }).click();
  const revealDialog = page.getByRole("dialog");
  await expect(revealDialog).toBeVisible();
  await revealDialog.getByLabel("Master Password", { exact: true }).fill("Wrong-Reprompt-Password!");
  await revealDialog.getByRole("button", { name: "Verify & Reveal" }).click();
  await expect(revealDialog.getByText(/Incorrect master password/i)).toBeVisible();
  await expect(page.getByTestId("detail-password")).toHaveText("••••••••••••");

  await revealDialog.getByLabel("Master Password", { exact: true }).fill(masterPassword);
  await revealDialog.getByRole("button", { name: "Verify & Reveal" }).click();
  await expect(page.getByTestId("detail-password")).toHaveText(generatedPassword ?? "");
  await expect(page.getByTestId("reveal-countdown")).toBeVisible();

  // 3. Edit credential.
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Title").fill("GitHub Enterprise");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(
    entriesList.getByRole("button", { name: /GitHub Enterprise/i }),
  ).toBeVisible();

  // 4. Add a second credential, search, and delete the second credential.
  await page.getByRole("button", { name: "New entry" }).click();
  await page.getByLabel("Title").fill("Temp Service");
  await page.getByRole("combobox", { name: "Category" }).click();
  await page.getByRole("option", { name: "Personal" }).click();
  await page.getByLabel("Username / Email").fill("temp@example.com");
  await page.getByLabel("Password", { exact: true }).fill("TempPassword!234");
  await page.getByRole("button", { name: "Save entry" }).click();

  await page.getByRole("searchbox", { name: "Search vault entries" }).fill("temp@example");
  await expect(entriesList.getByRole("button", { name: /Temp Service/i })).toBeVisible();
  await expect(
    entriesList.getByRole("button", { name: /GitHub Enterprise/i }),
  ).toHaveCount(0);

  await entriesList.getByRole("button", { name: /Temp Service/i }).click();
  await page.getByRole("button", { name: "Delete entry" }).click();
  await page.getByRole("button", { name: "Confirm delete" }).click();
  await page.getByRole("searchbox", { name: "Search vault entries" }).fill("");
  await expect(
    entriesList.getByRole("button", { name: /Temp Service/i }),
  ).toHaveCount(0);
  await expect(
    entriesList.getByRole("button", { name: /GitHub Enterprise/i }),
  ).toBeVisible();

  // 5. Lock vault, fail unlock with wrong password, then unlock with correct password.
  await page.getByRole("button", { name: "Lock" }).click();
  await expect(page.getByRole("heading", { name: "Unlock Vault" })).toBeVisible();

  await page.getByLabel("Master Password").fill("Totally-Wrong-Password!");
  await page.getByRole("button", { name: "Unlock Vault" }).click();
  await expect(
    page.getByText("Unable to unlock vault. Please check your master password."),
  ).toBeVisible();

  await page.getByLabel("Master Password").fill(masterPassword);
  await page.getByRole("button", { name: "Unlock Vault" }).click();
  await expect(page.getByRole("heading", { name: "Your Vault" })).toBeVisible();
  await expect(
    page
      .getByRole("list", { name: "Vault entries" })
      .getByRole("button", { name: /GitHub Enterprise/i }),
  ).toBeVisible();

  // 6. Export encrypted `.pmvault.json` backup and verify zero plaintext leaks.
  await page.getByRole("button", { name: "Export" }).click();
  await page.getByLabel("Backup Password", { exact: true }).fill(backupPassword);
  await page.getByLabel("Confirm Backup Password").fill(backupPassword);

  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export .pmvault.json" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/\.pmvault\.json$/);

  const downloadPath = await download.path();
  expect(downloadPath).toBeTruthy();
  const exportedRaw = await fs.readFile(downloadPath!, "utf8");
  expect(exportedRaw).not.toContain("GitHub Enterprise");
  expect(exportedRaw).not.toContain("alice@corp.example.com");
  expect(exportedRaw).not.toContain(generatedPassword ?? "NONEMPTY");
  expect(exportedRaw).not.toContain(backupPassword);
  expect(JSON.parse(exportedRaw).envelopeSha256).toMatch(/^[0-9a-f]{64}$/);
  await page.getByRole("button", { name: "Close", exact: true }).click();

  // 7. Refresh browser: vault MUST lock (wiping in-memory decrypted state)
  // while retaining the encrypted vault in IndexedDB — never losing data.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Unlock Vault" })).toBeVisible();
  await expect(page.getByTestId("sync-status-indicator")).toHaveText(/Local Only/);
  await expect(page.getByText("GitHub Enterprise")).toHaveCount(0);

  // Confirm IndexedDB stores ONLY the encrypted envelope (zero plaintext leaks).
  const rawStoredRecord = await page.evaluate(
    () =>
      new Promise<string>((resolve, reject) => {
        const req = indexedDB.open("vaultzero-encrypted-vault", 1);
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction("vault", "readonly");
          const getReq = tx.objectStore("vault").get("primary");
          getReq.onerror = () => reject(getReq.error);
          getReq.onsuccess = () => {
            db.close();
            resolve(JSON.stringify(getReq.result ?? null));
          };
        };
      }),
  );
  expect(rawStoredRecord).not.toBe("null");
  expect(rawStoredRecord).not.toContain("GitHub Enterprise");
  expect(rawStoredRecord).not.toContain("alice@corp.example.com");
  expect(rawStoredRecord).not.toContain(generatedPassword ?? "NONEMPTY");
  expect(rawStoredRecord).not.toContain(masterPassword);

  // Unlocking after refresh restores all saved entries intact.
  await page.getByLabel("Master Password").fill(masterPassword);
  await page.getByRole("button", { name: "Unlock Vault" }).click();
  await expect(page.getByRole("heading", { name: "Your Vault" })).toBeVisible();
  await expect(
    page
      .getByRole("list", { name: "Vault entries" })
      .getByRole("button", { name: /GitHub Enterprise/i }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Reveal password" }).click();
  await page.getByRole("dialog").getByLabel("Master Password", { exact: true }).fill(masterPassword);
  await page.getByRole("dialog").getByRole("button", { name: "Verify & Reveal" }).click();
  await expect(page.getByTestId("detail-password")).toHaveText(generatedPassword ?? "");

  // 8. Restore backup into a clean fresh browser context and verify recovered entry.
  const freshContext = await browser.newContext({
    baseURL: "http://127.0.0.1:3100",
    acceptDownloads: true,
  });
  try {
    const freshPage = await freshContext.newPage();
    await freshPage.goto("/");
    await expect(
      freshPage.getByRole("heading", { name: "Create Local Encrypted Vault" }),
    ).toBeVisible();
    await freshPage.getByRole("button", { name: "Restore backup" }).click();
    await freshPage
      .getByLabel("Backup file (.pmvault.json)")
      .setInputFiles(downloadPath!);
    await expect(freshPage.getByText(/Checksum verified/i)).toBeVisible();

    await freshPage.getByLabel("Backup Password", { exact: true }).fill(backupPassword);
    await freshPage.getByRole("button", { name: "Verify & Restore" }).click();
    await expect(freshPage.getByRole("heading", { name: "Your Vault" })).toBeVisible();
    await expect(
      freshPage
        .getByRole("list", { name: "Vault entries" })
        .getByRole("button", { name: /GitHub Enterprise/i }),
    ).toBeVisible();
    await freshPage.getByRole("button", { name: "Reveal password" }).click();
    await freshPage.getByRole("dialog").getByLabel("Master Password", { exact: true }).fill(backupPassword);
    await freshPage.getByRole("dialog").getByRole("button", { name: "Verify & Reveal" }).click();
    await expect(freshPage.getByTestId("detail-password")).toHaveText(
      generatedPassword ?? "",
    );
  } finally {
    await freshContext.close();
  }
});
