import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  expect: {
    timeout: 20_000,
  },
  fullyParallel: false,
  retries: 0,
  workers: 1,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:3100",
    headless: true,
    acceptDownloads: true,
    channel: process.env["PLAYWRIGHT_CHANNEL"] ?? "chrome",
  },
  webServer: {
    command: "node node_modules/next/dist/bin/next start apps/web -H 127.0.0.1 -p 3100",
    url: "http://127.0.0.1:3100",
    reuseExistingServer: !process.env["CI"],
    timeout: 60_000,
  },
});
