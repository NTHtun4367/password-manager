import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NPM_EXECPATH = process.env["npm_execpath"];

/**
 * Discovers an installed local `mongod` binary when neither TEST_MONGODB_URI nor
 * MONGOMS_SYSTEM_BINARY is set, avoiding large runtime binary downloads.
 */
function detectLocalMongod() {
  if (process.env["TEST_MONGODB_URI"] || process.env["MONGOMS_SYSTEM_BINARY"]) {
    return undefined;
  }
  const candidateDirs = [];
  if (process.platform === "win32") {
    const programFiles = process.env["ProgramFiles"] ?? "C:\\Program Files";
    const mongoRoot = path.join(programFiles, "MongoDB", "Server");
    if (fs.existsSync(mongoRoot)) {
      const versions = fs.readdirSync(mongoRoot).sort().reverse();
      for (const version of versions) {
        candidateDirs.push(path.join(mongoRoot, version, "bin", "mongod.exe"));
      }
    }
  } else {
    candidateDirs.push("/usr/bin/mongod", "/usr/local/bin/mongod", "/opt/homebrew/bin/mongod");
  }
  return candidateDirs.find((candidate) => fs.existsSync(candidate));
}

const DETECTED_MONGOD = detectLocalMongod();
const CHILD_ENV = DETECTED_MONGOD
  ? { ...process.env, MONGOMS_SYSTEM_BINARY: DETECTED_MONGOD }
  : process.env;

if (DETECTED_MONGOD) {
  console.log(`Detected local mongod binary: ${DETECTED_MONGOD}`);
}

function runNpm(args) {
  if (NPM_EXECPATH) {
    return spawnSync(process.execPath, [NPM_EXECPATH, ...args], {
      cwd: ROOT_DIR,
      stdio: "inherit",
      env: CHILD_ENV,
      shell: false,
    });
  }
  const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
  return spawnSync(npmBin, args, {
    cwd: ROOT_DIR,
    stdio: "inherit",
    env: CHILD_ENV,
    shell: false,
  });
}

const CHECKS = [
  {
    name: "Build workspace packages",
    args: ["run", "build:packages"],
  },
  {
    name: "Crypto attack simulation",
    args: ["exec", "-w", "@vaultzero/crypto", "--", "vitest", "run", "tests/security-attacks.test.ts"],
  },
  {
    name: "Desktop IPC & protocol fuzzing",
    args: ["exec", "-w", "@vaultzero/desktop", "--", "vitest", "run", "tests/security.test.ts"],
  },
  {
    name: "API auth & header hardening",
    args: ["exec", "-w", "@vaultzero/api", "--", "vitest", "run", "tests/auth-hardening.test.ts"],
  },
  {
    name: "API & DB attack simulation",
    args: ["exec", "-w", "@vaultzero/api", "--", "vitest", "run", "tests/security-attacks.integration.test.ts"],
  },
  {
    name: "Web rollback & KDF guard",
    args: ["exec", "-w", "@vaultzero/web", "--", "vitest", "run", "tests/sync-client.test.ts"],
  },
  {
    name: "Dependency audit (prod)",
    args: ["audit", "--omit=dev"],
  },
];

const results = [];

for (const check of CHECKS) {
  console.log(`\n=== ${check.name} ===`);
  const startedAt = Date.now();
  const proc = runNpm(check.args);
  const durationMs = Date.now() - startedAt;
  results.push({
    name: check.name,
    passed: proc.status === 0,
    exitCode: proc.status ?? 1,
    durationMs,
  });
}

console.log("\n=== Security Suite Summary ===");
let allPassed = true;
for (const entry of results) {
  const status = entry.passed ? "PASS" : `FAIL (exit ${entry.exitCode})`;
  if (!entry.passed) {
    allPassed = false;
  }
  const seconds = (entry.durationMs / 1000).toFixed(2);
  console.log(`  [${status.padEnd(13)}] ${entry.name.padEnd(32)} (${seconds}s)`);
}

if (!allPassed) {
  process.exitCode = 1;
}
