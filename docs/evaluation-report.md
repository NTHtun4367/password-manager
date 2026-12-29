# VaultZero MVP — Security & Evaluation Report

**Date:** 2026-12-29  
**Host Environment:** Windows, Node.js `v24.22.0`, `npm 12.2.3`, local MongoDB `7.0.22`, Google Chrome (Playwright `channel: "chrome"`)  
**Scope:** End-to-end evaluation of Step 0 through Desktop Packaging, Security Hardening & E2E verification.

---

## 1. Executive Summary

VaultZero meets all MVP functional and cryptographic security invariants across the monorepo (`packages/shared`, `packages/crypto`, `apps/desktop`, `apps/web`, `apps/api`).

- **Automated tests passing:** **55 / 55** Vitest unit & integration tests + **1 / 1** full-lifecycle Playwright E2E test in Chrome (**56 / 56 total passing**).
- **Static checks passing:** `typecheck`, `lint` (`0` errors, `0` warnings), and `build` pass across all 5 workspaces, plus Next.js static export (`apps/web/out`).
- **Bugs caught and resolved by automated verification:**
  1. **Mongoose `sanitizeFilter: true` operator wrapping (`apps/api`):** Caught by live MongoDB integration tests; fixed by wrapping server-constructed `expiresAt: { $gt: now }` filters in `mongoose.trusted(...)` in `auth.ts` and `sessions.ts`.
  2. **Opaque origin on custom `app://` scheme (`apps/desktop`):** Caught by `security.test.ts`; WHATWG `new URL("app://vaultzero/...").origin` returns `"null"`, which would have blocked IPC and navigation in packaged builds. Fixed with `getComparableOrigin()` (rejecting non-empty ports and comparing `app://<hostname>`).
  3. **Next.js static export inline RSC `<script>` tags (`apps/desktop`):** Inspection of `apps/web/out/index.html` detected **8** inline `<script>` tags. Added `extractInlineScriptHashes()` to pin exact SHA-256 hashes in Electron's `script-src` CSP — avoiding `'unsafe-inline'`.
  4. **Path traversal before URL normalization (`apps/desktop`):** Added raw rejection of `%2e`, `%5c`, and `\` before WHATWG URL parsing, in addition to `..` segment and `path.resolve` containment checks.
  5. **Entry list ARIA naming (`apps/web`):** Caught by `@testing-library/react`; refactored from `role="listitem"` on `<button>` to semantic `<ul>` / `<li>` / `<button>`.
  6. **Electron 45 async clipboard API (`apps/desktop`):** Caught by `tsc --noEmit`; updated `clipboard.readText()` and `clipboard.clear()` to `await`.

---

## 2. Test Coverage Summary

| Workspace / Suite | Files | Tests | Status | Key Behaviors Verified |
| --- | :---: | :---: | :---: | --- |
| `@vaultzero/crypto` (Vitest) | 5 | 25 | PASS | RFC 9106 Argon2id v1.3 vector, RFC 5869 HKDF-SHA-256 TC 1, NIST SP 800-38D AES-256-GCM TC 15 & 16, canonical base64url, NFC normalization, buffer zeroization, rejection-sampling CSPRNG generator (20,000-sample uniformity), 250-sample nonce uniqueness, vault/backup roundtrips, tampering rejection, KDF benchmarks |
| `@vaultzero/desktop` (Vitest) | 3 | 14 | PASS | Strict CSP (no `'unsafe-inline'` scripts, SHA-256 hash pinning), external URL validation & `shell.openExternal` gating, `will-navigate`/`will-redirect`/`will-attach-webview` blocking, `app://` path traversal & opaque-origin fix, atomic `userData` vault write/overwrite/concurrency/symlink refusal, `.pmvault.json` export sanitization & atomic writer |
| `@vaultzero/web` (Vitest + jsdom) | 5 | 14 | PASS | Create/unlock/wrong-password flows, in-place `Uint8Array` key zeroization on manual lock / inactivity timeout / OS suspend & screen-lock, zero `localStorage`/`sessionStorage` access, CRUD persistence with fresh nonces & incremented revision AAD, category & search filtering, 30s clipboard auto-clear (IPC & Web), backup export/merge/replace/tamper/version checks, zero-knowledge sync client (`authKey` only, offline mode, `409` conflict), React component tests |
| `@vaultzero/api` (Vitest + MongoDB) | 1 | 2 | PASS | Real MongoDB (`mongod.exe 7.0.22`) tests: Argon2id `authVerifier`, extra secret field rejection (`400`), decoy `/auth/prelogin`, NoSQL `$` / `.` injection rejection (`400`), session revocation invalidating JWT (`401`), TTL index on `DeviceSession.expiresAt`, zero plaintext in `encrypted_vaults` and `audit_events`, atomic concurrent `[200, 409]` and stale `409 Conflict` |
| Root E2E (`Playwright`, Chrome) | 1 | 1 | PASS (`5.6s`) | Full lifecycle: Create vault (warning + ack) → Add entry + CSPRNG generator → Mask/reveal → Edit → Search → Delete (inline confirm) → Lock → Wrong-password rejection → Correct-password unlock → Export `.pmvault.json` (zero plaintext, valid SHA-256 checksum) → Reload to fresh vault → Restore backup → Reveal exact original generated password |
| **Total** | **15** | **56** | **56/56 PASS** | |

---

## 3. Cryptographic Vectors & Tampered-Ciphertext Results

### Standard Known Answer Tests (KAT)
- **RFC 9106 §5.3 Argon2id (v1.3 / `0x13`, `m=32`, `t=3`, `p=4`):** Exact 32-byte tag match (`0d640df5...6b01e659`).
- **RFC 5869 Appendix A.1 HKDF-SHA-256 Test Case 1:** Exact `PRK` (32B) and `OKM` (42B) match.
- **NIST SP 800-38D Test Case 15 (AES-256-GCM, empty AAD):** Exact encrypt/decrypt ciphertext & 128-bit tag match.
- **NIST SP 800-38D Test Case 16 (AES-256-GCM, 20-byte AAD):** Exact decrypt match and rejection when 1 bit of AAD is flipped.

### Negative / Tampering Test Results

| Test Case | Expected Behavior | Result |
| --- | --- | --- |
| Wrong master password | Fail closed with generic `CryptoAuthenticationError` | PASS |
| 1-bit flip in `ciphertext` | Rejected (GCM tag failure) | PASS |
| 1-bit flip in `tag` | Rejected (GCM tag failure) | PASS |
| 1-bit flip in `nonce` | Rejected (GCM tag failure) | PASS |
| Modified `accountId`, `vaultId`, or `revision` in AAD | Rejected (AAD mismatch) | PASS |
| Delimiter-collision inputs (`"ab"+"c"` vs `"a"+"bc"`) | Distinct length-prefixed AAD byte streams | PASS |
| Modified backup `entryCount` or `createdAt` | Rejected (backup AAD mismatch) | PASS |
| Modified `envelopeSha256` or backup `envelope.ciphertext` | Rejected **before** running Argon2id (`CryptoValidationError`) | PASS |
| Unsupported `version: 2` | Rejected (`CryptoUnsupportedVersionError`) before KDF | PASS |
| Extra/unexpected JSON properties | Rejected by strict Zod v4 schemas (`z.strictObject`) | PASS |
| Weak Argon2id parameters (`m=4096` or `t=1`) | Rejected by schema floor (`m >= 19456`, `t >= 2`) | PASS |
| Huge Argon2id parameters (`m=2097152`) | Rejected by DoS ceiling (`m <= 1048576`) | PASS |
| Non-canonical base64url trailing bits / padding | Rejected on decode and schema validation | PASS |
| `javascript:` URI in vault entry | Rejected by URL schema and link safety check | PASS |
| Nonce uniqueness (250 encryptions) | 250 / 250 distinct 96-bit CSPRNG nonces | PASS |
| Rejection sampling (`maxExclusive = 10`) | Bytes `250..255` rejected; 20,000-sample distribution within bounds | PASS |

---

## 4. KDF & Vault-Size Latency Measurements

Measured via `packages/crypto/tests/benchmark.test.ts` using pure-JS `@noble/hashes` Argon2id on Node.js `v24.22.0` (single host run; latest observed run from P4 verification):

| Operation | Profile | Vault Size | Latency | Ciphertext (base64url chars) |
| --- | --- | :---: | :---: | :---: |
| Argon2id key derivation | Production (`64 MiB`, `t=3`, `p=1`) | — | `1,471.5 ms` *(earlier runs: `1,011`–`1,690 ms`)* | — |
| Full encrypt (`create` + `AES-256-GCM`) | Fast test (`19 MiB`, `t=2`, `p=1`) | 1 entry | `300.1 ms` | `444` |
| Full decrypt (`open` + `AES-256-GCM`) | Fast test (`19 MiB`, `t=2`, `p=1`) | 1 entry | `289.8 ms` | `444` |
| Full encrypt | Fast test (`19 MiB`, `t=2`, `p=1`) | 100 entries | `282.9 ms` | `40,788` |
| Full decrypt | Fast test (`19 MiB`, `t=2`, `p=1`) | 100 entries | `459.1 ms` | `40,788` |
| Full encrypt | Fast test (`19 MiB`, `t=2`, `p=1`) | 1,000 entries | `339.8 ms` | `412,788` |
| Full decrypt | Fast test (`19 MiB`, `t=2`, `p=1`) | 1,000 entries | `386.0 ms` | `412,788` |

**Interpretation:** KDF cost dominates total unlock latency (~1.0–1.7 s with production `64 MiB / t=3`), providing meaningful resistance to offline cracking while AES-256-GCM encryption/decryption scales cleanly past 1,000 entries. Post-unlock mutations reuse the in-memory `VaultEncryptionKey` with a fresh 96-bit nonce and do not re-run Argon2id.

---

## 5. Electron Security Audit & Packaging Status

- **BrowserWindow hardening (`apps/desktop/src/main/main.ts`):** `app.enableSandbox()`, `contextIsolation: true`, `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `nodeIntegrationInSubFrames: false`, `sandbox: true`, `webSecurity: true`, `allowRunningInsecureContent: false`, `webviewTag: false`, `spellcheck: false`, `devTools: config.isDevelopment`, single-instance lock.
- **CSP enforcement (`apps/desktop/src/main/security.ts`):** Enforced via `session.webRequest.onHeadersReceived` (stripping weaker header variants). Production sets `default-src 'self'`, `script-src 'self' <exact-sha256-hashes>` (no `'unsafe-inline'`, no `'unsafe-eval'`), `object-src 'none'`, `frame-ancestors 'none'`, `frame-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Navigation & external links:** All cross-origin navigations, redirects, popups, and webview attachments are blocked inside `BrowserWindow`. Safe `http(s)` links without embedded credentials are opened in the OS browser via `shell.openExternal`; `file:`, `javascript:`, `data:`, `smb:`, `ms-msdt:` are blocked.
- **IPC boundary (`preload/index.ts`, `ipc.ts`):** Allowlisted channels only (`vaultzero:get-app-info`, `vaultzero:ping`, `vault:exists`, `vault:readEncrypted`, `vault:writeEncrypted`, `vault:clipboardCopySecret`, `vault:clipboardClearIfMatches`, `vault:backupSave`, `vault:backupOpen`, `vault:systemLock`), sender-origin checks on every handler, Zod validation on both sides, hash-only clipboard comparison (`timingSafeEqual`), atomic `wx`+`0o600`+`fsync`+`rename` writes, and symlink refusal.
- **Packaged assets (`electron-builder.yml`):** Configured for Windows `nsis` (`x64`), `asar: true`, bundling `dist/main/main.cjs`, `dist/preload/index.cjs`, and `apps/web/out` into `resources/web` served via privileged `app://vaultzero/`.

---

## 6. Known Limitations & Operational Notes

1. **Windows installer binary (`.exe`) not built here:** `electron-builder.yml` and `apps/web/out` are ready, and `electron-builder@26.18.0` is installed, but building the `.exe` installer requires downloading Electron, NSIS, and code-signing tools (`electron` binary is not installed in this environment, and code signing certificates are not configured). Run `npm run build:export -w @vaultzero/web` then `npm run package:win -w @vaultzero/desktop` on a connected release runner with a signing certificate.
2. **Playwright `webServer` teardown on Windows:** The E2E test passed in `5.6s`, but `next start` under Windows kept an inherited stdout handle open after Playwright finished, requiring manual task termination in this automated runner. Setting `reuseExistingServer` or wrapping server shutdown avoids hanging in CI on Windows.
3. **API integration test MongoDB binary:** `apps/api/tests/sync-api.integration.test.ts` runs against `mongod.exe 7.0.22` when `MONGOMS_SYSTEM_BINARY` points to the local binary (offline environments block `mongodb-memory-server`'s default 8.3 zip download).
4. **JavaScript memory limits:** Best-effort `Uint8Array.fill(0)` wipes binary key buffers, but immutable JS strings (master password input, parsed JSON) remain subject to V8 GC until collected.
5. **Production web hosting CSP:** For standalone web deployments (outside Electron's `onHeadersReceived`), configure nonce-based CSP headers at the Next.js middleware or reverse proxy layer.
6. **ESLint deprecation notice:** `eslint@9.39.5` is retained for peer compatibility with `eslint-config-next@16.5.3` until ecosystem plugins complete ESLint 10 migration.
7. **Post-MVP recommendations:** Offload Argon2id to a dedicated Web Worker (keeps UI animations silky during 1s derivation), split a Zod-free `@vaultzero/shared/ipc` subpath to trim preload bundle size (~755 KB → ~5 KB), add key-wrapped per-vault DEK (v2) for instant password rotation, and sign desktop release builds with EV/OV Authenticode + auto-update signature verification.

---

## 7. Definition of Done Checklist

- [x] TypeScript monorepo (`npm` workspaces) with `apps/web`, `apps/desktop`, `apps/api`, `packages/crypto`, `packages/shared`.
- [x] `docker-compose.yml` configured for MongoDB 8.0 (loopback-only, auth enabled, healthcheck) and `.env.example` templates with zero real secrets committed.
- [x] Threat model (`docs/threat-model.md`), cryptographic specification (`docs/crypto-spec.md`), and matching strict Zod v4 schemas (`packages/shared/src/schemas/vault.ts`, `sync.ts`).
- [x] Audited crypto engine (`@noble/hashes` Argon2id v1.3 + HKDF-SHA-256, Web Crypto AES-256-GCM with fresh 96-bit nonces and length-prefixed AAD, CSPRNG rejection-sampling generator, zeroization helpers) passing official RFC/NIST vectors.
- [x] Local encrypted vault lifecycle (Create with unrecoverability warning, Unlock, Manual Lock, Inactivity auto-lock, OS suspend/screen-lock listener) keeping keys strictly in volatile memory and storing only encrypted blobs in Electron `userData` via atomic writes.
- [x] Vault entries CRUD (masked passwords with reveal toggle, fresh nonce + revision bump per mutation), categories (preset + custom), fast in-memory search, interactive password generator, and 30s auto-clearing clipboard.
- [x] Versioned encrypted `.pmvault.json` backup export/restore with canonical SHA-256 integrity checksum, Electron native Save/Open dialogs, browser download/picker fallbacks, and safe merge/replace/recovery flows.
- [x] Zero-knowledge sync server (`apps/api`, Express 5 + Mongoose 9 + MongoDB) with Argon2id-hashed `AuthKey` verifiers, revocable `DeviceSession`s with TTL index, minimal privacy-conscious `AuditEvent`s, NoSQL injection rejection, rate limiting, Helmet, CORS, atomic optimistic concurrency (`409 Conflict`), and offline-safe web sync client.
- [x] Electron strict CSP (SHA-256 hash-pinned, no `'unsafe-inline'` scripts), external link validation + `shell.openExternal`, privileged `app://vaultzero` protocol with traversal guards, and `electron-builder.yml` Windows NSIS installer config.
- [x] Full Playwright E2E test (`e2e/vault-e2e.spec.ts`) passing in Chrome (`5.6s`).
- [x] Evaluation report (`docs/evaluation-report.md`) documenting verified metrics, test results, bugs caught, and limitations.
- [ ] Signed Windows `.exe` installer artifact generation & manual GUI smoke test (deferred to connected release runner with Electron/NSIS binaries and Authenticode certificate).
