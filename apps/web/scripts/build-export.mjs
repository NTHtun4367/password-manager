import { spawnSync } from "node:child_process";

const result = spawnSync(
  process.platform === "win32" ? "next.cmd" : "next",
  ["build"],
  {
    stdio: "inherit",
    shell: process.platform === "win32",
    env: {
      ...process.env,
      NEXT_EXPORT: "true",
    },
  },
);

process.exit(result.status ?? 1);
