# VaultZero Threat Model

**Status:** P0 Baseline Specification (pre-implementation)  
**Scope:** Web client (`apps/web`), Electron desktop shell (`apps/desktop`), sync API (`apps/api`), MongoDB datastore, shared contracts (`packages/shared`), and client-side cryptography package (`packages/crypto`).  
**Companion document:** [crypto-spec.md](./crypto-spec.md)

---

## 1. Security Goals & Zero-Knowledge Model

VaultZero is a privacy-first, zero-knowledge password manager. Plaintext secrets (vault entries, credentials, notes, card details, TOTP seeds) and vault decryption keys **must never leave a trusted client device** and **must never be recoverable by the sync server or database operator**.

```mermaid
flowchart LR
  subgraph Client["Client Trust Boundary (Web / Electron Renderer)"]
    MP["Master Password\n(ephemeral memory)"]
    CRYPTO["@vaultzero/crypto\n(Argon2id + HKDF + AES-256-GCM)"]
    VEK["Vault Encryption Key\n(never transmitted)"]
    AK["Auth Key\n(separate HKDF branch)"]
  end

  subgraph Shell["Electron Main Process (Hardened Host Bridge)"]
    IPC["Allowlisted IPC\n(origin-checked, sandboxed)"]
  end

  subgraph Untrusted["Untrusted Sync Infrastructure"]
    TLS["TLS 1.3 Transport"]
    API["apps/api\n(Express 5, zero plaintext)"]
    DB["MongoDB\n(ciphertext + auth verifier + metadata)"]
  end

  MP --> CRYPTO
  CRYPTO --> VEK
  CRYPTO --> AK
  VEK -->|"Encrypt / Decrypt locally"| CT["Encrypted Vault Envelope"]
  CT --> TLS
  AK -->|"Auth proof only"| TLS
  TLS --> API
  API --> DB
  Client <-->|"Minimal metadata RPC"| IPC
```

### Core Security Invariants

1. **No plaintext secrets on the server:** The API and MongoDB store only authenticated ciphertext envelopes, salted server-side verifiers of the derived `Auth Key`, and minimal operational metadata.
2. **Strict key separation:** The `Vault Encryption Key` and the `Auth Key` are cryptographically independent HKDF outputs derived from the `Master Key`. Possessing the `Auth Key` yields no information about the `Vault Encryption Key` or `Master Key`.
3. **Fail-closed cryptography:** Any version mismatch, unsupported algorithm, invalid KDF parameter bound, or GCM authentication tag failure must abort decryption and emit zero plaintext.
4. **Least-privilege desktop shell:** The Electron renderer operates with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, disabled webviews, disabled spellcheck, default-deny permissions, and strictly allowlisted IPC channels.

---

## 2. Assets

| Asset | Sensitivity | Where It Exists | Exposure Impact |
| --- | --- | --- | --- |
| **Master Password** | Critical | User memory; transient client RAM during unlock/change only | Complete vault compromise (and backup compromise if reused). |
| **Master Key** | Critical | Transient client RAM during key derivation only; zeroized after HKDF | Allows deriving both `Vault Encryption Key` and `Auth Key`. |
| **Vault Encryption Key (VEK)** | Critical | Client RAM while vault is unlocked only; never persisted or transmitted | Full decryption and forgery of all vault contents encrypted under that key. |
| **Auth Key (AK)** | High | Client RAM during auth; sent over TLS to API; stored **only** as an Argon2id verifier hash in MongoDB | Enables authenticating to the sync API as the user (still **cannot** decrypt ciphertext). |
| **Server Auth Verifier** | High | MongoDB | Offline guessing target against `Auth Key` (mitigated because `Auth Key` has 256 bits of HKDF output entropy). |
| **Decrypted Vault Payload** | Critical | Client RAM only while unlocked | Exposes all stored credentials, notes, cards, identities, and TOTP seeds. |
| **Encrypted Vault Payload (Envelope)** | Medium–High | Client storage/cache, TLS transit, API memory, MongoDB, backup files | Reveals ciphertext size and KDF parameters; vulnerable to offline password cracking if weak master password is used. |
| **Encrypted Backup File** | High | User-controlled disk / offline storage | Enables offline cracking if stolen; protects contents only to the strength of its backup passphrase and Argon2id cost. |
| **Sync & Operational Metadata** | Medium | API logs, MongoDB, backup headers | Account identifier, vault ID, revision counter, timestamps, ciphertext byte length, `kdfParams`, salt, IP/request timing, and backup outer `entryCount`/`createdAt`. Reveals usage patterns and rough vault size, not entry contents. |
| **Session Tokens / Cookies** | High | Client memory (or hardened cookie/header); hashed token record on server | Unauthorized API reads/writes of encrypted blobs (ciphertext remains confidential without `VEK`). |
| **Electron IPC Boundary** | High | Between sandboxed renderer and Electron main process | Privilege escalation to host OS APIs if overly broad IPC handlers or missing sender validation exist. |

---

## 3. Threat Actors

| Actor | Capabilities | Primary Objectives |
| --- | --- | --- |
| **T1. Compromised Sync Server / Malicious Operator** | Full read/write access to API code, TLS termination, runtime memory, and live requests. | Steal decrypted vaults, trick clients into sending `VEK`, roll back or swap ciphertext, downgrade KDF parameters, inject malicious web assets. |
| **T2. Database Leak / Backup Theft Adversary** | Offline read access to MongoDB dumps or stolen encrypted backup files (no live server control). | Crack master passwords offline, harvest metadata, correlate accounts. |
| **T3. Network Attacker (MITM)** | Intercept, inspect, replay, or modify traffic between client and API/web host. | Steal `Auth Key`, session tokens, or inject tampered JS bundles/ciphertexts. |
| **T4. XSS / Script Injection / Malicious Dependency** | Execute arbitrary JavaScript inside the web app or Electron renderer origin. | Exfiltrate unlocked plaintext vault, capture master password input, read `VEK` from memory, abuse `window.vaultDesktop` IPC. |
| **T5. Offline Brute-Force / GPU Cracking Adversary** | Significant GPU/ASIC compute budget against stolen encrypted envelopes or backups. | Recover weak/reused master passwords via high-throughput guessing. |
| **T6. Active Tampering / Ciphertext Manipulator** | Modify stored/transited JSON envelopes, salts, nonces, tags, or metadata (`revision`, `vaultId`, `accountId`). | Corrupt vaults silently, cause partial/faulty decryption, replay stale vault revisions, or perform cross-account blob swaps. |
| **T7. Compromised Renderer / Electron IPC Abuser** | Invoke exposed preload APIs from an unexpected frame, navigated origin, or XSS payload. | Escape the Chromium sandbox, access local filesystem, open external phishing URLs, or invoke unauthorized host actions. |
| **T8. Local / Host Adversary** | Access to unlocked device, OS malware, keylogger, screen recorder, or cold disk forensics. | Capture master password on entry, read unlocked plaintext from screen/clipboard/RAM, or swap the desktop binary. |

---

## 4. Attack Vectors & Mitigations

| Attack Vector | Threat Actors | Mitigations (Design & Controls) | Residual Risk |
| --- | --- | --- | --- |
| **Compromised sync server reads stored vault** | T1 | All vault encryption/decryption happens client-side in `@vaultzero/crypto`. Server receives only `{ version, kdf, kdfParams, salt, cipher, nonce, ciphertext, tag }`. HKDF ensures `Auth Key` cannot derive `VEK`. | A malicious server serving live web JS **can** deliver trojanized client code (see Section 5). Mitigated on desktop by signed/verified local application updates and reproducible builds. |
| **Database leak (MongoDB dump)** | T2, T5 | Vault contents are AES-256-GCM encrypted under an Argon2id-derived key (default 64 MiB, 3 iterations, 32-byte unique salt). `Auth Key` is stored only as a server-salted Argon2id verifier. MongoDB binds strictly to `127.0.0.1` in dev with auth enabled; production must use TLS, encryption at rest, and least-privilege DB credentials. | Weak user-chosen master passwords remain crackable offline given sufficient attacker budget. Metadata (account IDs, timestamps, ciphertext sizes) is exposed. |
| **Man-in-the-Middle (MITM)** | T3 | Enforce HTTPS (TLS 1.2+, prefer TLS 1.3) and HSTS in production. Electron rejects non-`https://` `DESKTOP_WEB_URL` in production. Reject CORS wildcards and enable secure response headers (`nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `COOP`). | Compromised system root CAs or corporate TLS interception proxies can break transport confidentiality (ciphertext remains encrypted, though live JS delivery and `Auth Key` are exposed unless pinned/verified). |
| **XSS / script injection** | T4 | Strict Content Security Policy (to be hardened with nonces/hashes before production), React output escaping, no `dangerouslySetInnerHTML`, strict Zod validation rejecting `javascript:`/`data:` URLs in vault entry URIs, minimal zero-runtime-dependency crypto package, lockfile/supply-chain review, and Subresource Integrity where applicable. | A successful XSS payload executed while the vault is unlocked **can** read decrypted entries in memory and intercept keystrokes. |
| **Brute-force & offline cracking** | T2, T5 | Argon2id (RFC 9106 v1.3) with default `memoryKiB: 65536` (64 MiB), `iterations: 3`, `parallelism: 1`, 32-byte CSPRNG salt. Strict Zod minimums (`memoryKiB >= 19456`, `iterations >= 2`, `parallelism >= 1`) prevent parameter downgrade. Server-side rate limiting and progressive backoff on auth endpoints (P2) limit online guessing. | Determined GPU/ASIC attackers can still crack low-entropy passwords offline. Enforce strong passphrase guidance and minimum length checks client-side. |
| **KDF parameter DoS (zip-bomb parameters)** | T1, T6 | Strict Zod upper bounds (`memoryKiB <= 1048576`, `iterations <= 16`, `parallelism <= 16`, `memoryKiB >= 8 * parallelism`) reject crafted envelopes before invoking Argon2id. | High-but-valid parameters (e.g., 512 MiB) could still slow constrained devices; clients should confirm before evaluating parameters above local policy thresholds. |
| **Tampered ciphertext, nonce, tag, or metadata** | T1, T3, T6 | AES-256-GCM with 128-bit authentication tag and canonical length-prefixed AAD binding `purpose`, `version`, `kdf`, `kdfParams`, `salt`, `cipher`, and contextual sync/backup metadata (`accountId`, `vaultId`, `revision`, or backup `format`/`createdAt`/`entryCount`). Decryption fails closed on any single-bit change. | Denial of service (availability loss) if an attacker deletes or corrupts server copies — mitigated by user-held encrypted backups and server-side immutable backup snapshots. |
| **Rollback / replay / cross-account blob swap** | T1, T6 | Binding `accountId`, `vaultId`, and monotonic `revision` into AAD prevents swapping blobs across users or silently altering version labels. Clients track the highest verified local `revision` to detect server rollback. | An attacker wiping local client state could trick a fresh device into accepting an older valid server revision unless verified out-of-band or anchored. |
| **Nonce reuse under AES-256-GCM** | Implementation defect | Every encryption generates a fresh 96-bit (12-byte) nonce from a CSPRNG (`crypto.getRandomValues` / `node:crypto.randomBytes`). Nonces are never reused or derived from counters/plaintext. Re-keying guidance caps random-nonce writes far below the `2^32` birthday bound. | None when CSPRNG operates properly; broken OS entropy would compromise nonce uniqueness. |
| **Electron IPC abuse / renderer escape** | T7 | `app.enableSandbox()`, `contextIsolation: true`, `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `nodeIntegrationInSubFrames: false`, `sandbox: true`, `webSecurity: true`, `webviewTag: false`, `spellcheck: false`, `setWindowOpenHandler` deny, `will-navigate` origin check, default-deny session permissions, and `assertTrustedIpcSender` checking `event.senderFrame.url` origin. Preload exposes only frozen allowlisted RPC methods — never raw `ipcRenderer`. | Any newly added IPC channel (e.g., clipboard copy, biometric unlock, local encrypted file I/O) expands attack surface and requires explicit security review and Zod input/output validation. |
| **Memory & clipboard residue** | T8 | Best-effort zeroization (`Uint8Array.fill(0)`) of `MasterKey`, `VEK`, and intermediate plaintext buffers on lock/timeout; auto-lock timer; OS `spellcheck: false`; clipboard auto-clear on desktop when clipboard copy is added. | JavaScript/V8 strings are immutable and garbage-collected; the master password and parsed JSON strings cannot be guaranteed wiped from RAM immediately. |

---

## 5. Limits of Zero-Knowledge Protection

Zero-knowledge cryptography protects confidentiality and integrity **only against parties outside the trusted client execution environment**. VaultZero **cannot** protect secrets against:

1. **Compromised host OS or hypervisor:** Rootkits, kernel exploits, malicious administrators, debuggers attaching to the browser/Electron process, or memory dumping tools can extract unlocked keys and plaintext directly from RAM.
2. **Keyloggers, screen capture, and input monitors:** Hardware or software keyloggers capture the master password as it is typed; screen recorders capture displayed credentials regardless of encryption strength.
3. **Malicious browser extensions or tampered client code:** Privileged browser extensions with page access, XSS vulnerabilities, or a compromised web/desktop build can steal plaintext upon unlock or exfiltrate the master password before encryption.
4. **Supply-chain compromise:** A compromised npm dependency, build pipeline, or release signing key delivering modified client code to users breaks the zero-knowledge guarantee at the delivery layer. (Mitigated operationally via pinned dependencies, lockfile audits, minimal crypto dependencies, and signed desktop releases.)
5. **Metadata and traffic analysis:** Even with encrypted payloads, observers (sync server, ISP, DB dump) can see account existence, login frequency, IP addresses, request timing, approximate encrypted vault size, KDF parameters, and backup header fields (`createdAt`, `entryCount`).
6. **Weak or reused master passwords:** Zero-knowledge means the server cannot help slow down *offline* attacks beyond Argon2id's computational cost. A short or common password can still be cracked offline.
7. **Post-compromise physical access while unlocked:** If an adversary gains physical control of an unlocked device before auto-lock engages, they can view/export all entries.

---

## 6. Forgotten Master Password Policy

**Policy: Forgotten master passwords are unrecoverable by design.**

1. **No server-side recovery or escrow:** VaultZero stores no master password, no `Master Key`, no `Vault Encryption Key`, no recovery key escrow, and no plaintext hints or security questions capable of unlocking vault ciphertext. Support staff and database operators mathematically cannot decrypt a user's vault.
2. **Only valid recovery path — encrypted backup:** Users who forget their master password can recover data **only** if they previously exported an encrypted backup file (see `docs/crypto-spec.md` Section 6) **and** still possess the passphrase used to encrypt that backup.
   - Encrypted backups use an independent 32-byte salt and HKDF context (`vaultzero/v1/backup-encryption-key`) so a backup can optionally use a distinct recovery passphrase stored safely offline (e.g., paper sheet in a safe).
3. **Account reset (destructive, future P2 flow):** If a user has neither their master password nor a usable encrypted backup, the only option is an authenticated/verified destructive vault reset that permanently deletes the unrecoverable encrypted vault and starts a new empty vault with a newly generated salt and master password.
4. **Product safeguards (future P3 UX):**
   - Require explicit user acknowledgment of the no-recovery policy during onboarding.
   - Prompt users periodically to create and verify (test-decrypt) an offline encrypted backup.
   - Do not store password hints that disclose password structure or partial characters.

---

## 7. Next-Phase Security Checklist

- **P1 (`@vaultzero/crypto`):** Implement RFC 9106 Argon2id v1.3, HKDF-SHA-256 key separation, AES-256-GCM split/join tag handling, canonical length-prefixed AAD serialization, CSPRNG helpers, strict envelope schema validation before decryption, and buffer zeroization utilities with KAT (Known Answer Test) vectors.
- **P2 (`apps/api`):** Store server-side Argon2id verifier of `Auth Key` only, enforce strict rate limiting/lockout on auth routes, add session/token rotation, enforce monotonic `revision` optimistic concurrency checks, validate all payloads with `@vaultzero/shared` Zod schemas, and prohibit logging request bodies/auth headers.
- **P3 (`apps/web` & `apps/desktop`):** Add nonce-based CSP, auto-lock inactivity timer, clipboard clear (desktop), signed desktop builds, and onboarding disclosures for the forgotten-password policy and encrypted backups.
