# VaultZero Cryptographic Specification (v1)

**Status:** P0 Normative Specification (pre-implementation)  
**Target package:** `packages/crypto` (`@vaultzero/crypto`)  
**Shared schemas:** [packages/shared/src/schemas/vault.ts](../packages/shared/src/schemas/vault.ts)  
**Companion document:** [threat-model.md](./threat-model.md)

All cryptographic primitives in this specification are standard, widely audited algorithms. No custom ciphers, modes, or ad-hoc key derivation constructions are permitted.

---

## 1. End-to-End Key Hierarchy

```mermaid
flowchart TD
  MP["Master Password\n(UTF-8, NFC-normalized)"] --> ARGON["Argon2id (RFC 9106, v=0x13)\n+ 32-byte CSPRNG salt\nm=65536 KiB, t=3, p=1"]
  ARGON --> MK["Master Key (32 bytes / 256 bits)\n(ephemeral, zeroized after HKDF)"]
  MK --> PRK["HKDF-Extract (SHA-256)\nsalt = 0x00^32, IKM = Master Key"]
  PRK --> VEK["HKDF-Expand\ninfo = 'vaultzero/v1/vault-encryption-key'\nL = 32 bytes -> Vault Encryption Key (VEK)"]
  PRK --> AK["HKDF-Expand\ninfo = 'vaultzero/v1/auth-key'\nL = 32 bytes -> Auth Key (AK)"]
  VEK -->|"AES-256-GCM + 96-bit nonce + AAD"| ENV["Encrypted Vault Envelope\n(synced to server)"]
  AK -->|"Over TLS only (never VEK or MK)"| SRV["API Server\n(hashes AK again with server salt + Argon2id)"]
```

### Independent Backup Key Derivation

Encrypted backups **must not** reuse the vault's salt or `VEK`, even if the user encrypts the backup with their master password:

```text
BackupMasterKey = Argon2id(
  password = NFC(backupPassphraseUTF8),
  salt     = CSPRNG(32 bytes),   // fresh per backup export
  m = memoryKiB, t = iterations, p = parallelism,
  L = 32 bytes
)
BackupPRK = HKDF-Extract(SHA-256, salt = 0x00^32, IKM = BackupMasterKey)
BackupKey = HKDF-Expand(SHA-256, PRK = BackupPRK, info = "vaultzero/v1/backup-encryption-key", L = 32)
```

---

## 2. Canonical Encoding Rules

To prevent encoding malleability and cross-runtime mismatches:

- **Password normalization:** Before UTF-8 encoding, master passwords and backup passphrases must be normalized with Unicode **NFC** (`password.normalize("NFC")`) and encoded as UTF-8 without a BOM. Do **not** trim leading or trailing whitespace.
- **Binary fields in JSON:** All binary fields (`salt`, `nonce`, `ciphertext`, `tag`) use **unpadded RFC 4648 Section 5 Base64url** (`A-Z`, `a-z`, `0-9`, `-`, `_`, no `=`, no whitespace).
  - Exact lengths are enforced:
    - `salt`: 32 bytes -> **43** characters; the unused 2 least-significant bits of the final character must be `0` (`[AEIMQUYcgkosw048]`).
    - `nonce`: 12 bytes -> **16** characters (0 unused bits).
    - `tag`: 16 bytes -> **22** characters; the unused 4 least-significant bits of the final character must be `0` (`[AQgw]`).
    - `ciphertext`: non-empty, max **16 MiB** (`16,777,216` bytes) decoded for vault envelopes; canonical trailing-bit check applies on decode.
- **Integer fields:** Unsigned safe integers serialized as JSON numbers (no strings, no floats).
- **Timestamps:** ISO 8601 UTC strings ending in `Z` (e.g., `2026-12-29T16:30:00.000Z`).
- **CSPRNG requirement:** All random bytes (salts, nonces, IDs) must come from the platform CSPRNG:
  - Browser / Electron renderer / Workers: `globalThis.crypto.getRandomValues(Uint8Array)`
  - Node.js (tests / non-browser tooling): `node:crypto.randomBytes` or `globalThis.crypto.getRandomValues`
  - `Math.random()` and deterministic PRNGs are strictly prohibited.

---

## 3. Master Key Derivation — Argon2id

| Parameter | Value / Rule | Notes |
| --- | --- | --- |
| Algorithm identifier | `"argon2id"` | RFC 9106 Argon2id, version `19` (`0x13`) |
| Default `memoryKiB` | `65536` (64 MiB) | Default for all newly created vaults and backups |
| Default `iterations` (`t`) | `3` | Time cost passes |
| Default `parallelism` (`p`) | `1` | Works consistently in single-threaded browser WASM without requiring `SharedArrayBuffer` |
| Minimum allowed floor | `memoryKiB >= 19456` (19 MiB), `iterations >= 2`, `parallelism >= 1` | Matches OWASP minimum guidance and blocks parameter-downgrade attacks |
| Maximum allowed ceiling | `memoryKiB <= 1048576` (1 GiB), `iterations <= 16`, `parallelism <= 16` | Blocks memory/CPU exhaustion DoS from untrusted envelopes |
| Structural invariant | `memoryKiB >= 8 * parallelism` | Required by RFC 9106 |
| Salt length | `32` bytes (256 bits) | Unique CSPRNG salt per account and per backup export |
| Output length (`MasterKey`) | `32` bytes (256 bits) | Fed directly into HKDF-SHA-256 |
| Secret / Associated data | Empty (`""`) | Domain separation is handled cleanly in HKDF and AES-GCM AAD |

### Operational Notes

- Clients may raise `memoryKiB` or `iterations` above defaults on higher-memory devices and persist the chosen parameters in `kdfParams`.
- When evaluating an untrusted envelope whose `memoryKiB` exceeds a local UX threshold (e.g., 256 MiB), clients should warn or require confirmation before allocating memory.
- Future KDF upgrades (e.g., raising defaults over time) must be carried out by re-encrypting under a newly derived key with a fresh 32-byte salt and incrementing the sync `revision`.

---

## 4. HKDF Key Separation (RFC 5869)

VaultZero uses **HKDF-SHA-256** (HMAC-SHA-256, `HashLen = 32`) to derive cryptographically independent subkeys from the 32-byte `MasterKey`:

1. **Extract step:**
   - `PRK = HKDF-Extract(salt = 0x00^32, IKM = MasterKey)`
   - Using a 32-byte all-zero salt matches RFC 5869 §2.2 when `IKM` is already freshly derived from a uniquely salted Argon2id call.
2. **Expand step (strict UTF-8 domain-separation `info` strings, no trailing NUL):**

| Subkey | Length | Exact `info` String (UTF-8) | Transmission Rule |
| --- | --- | --- | --- |
| **Vault Encryption Key (`VEK`)** | 32 bytes | `vaultzero/v1/vault-encryption-key` | **Never leaves the client.** Used solely for AES-256-GCM vault encryption/decryption. |
| **Auth Key (`AK`)** | 32 bytes | `vaultzero/v1/auth-key` | Sent over TLS during registration/login only. Server stores **only** a server-salted Argon2id verifier hash of `AK`. |
| **Backup Encryption Key (`BK`)** | 32 bytes | `vaultzero/v1/backup-encryption-key` | Derived from an independent backup salt and `BackupMasterKey`. **Never transmitted.** |

### Security Properties

- **One-way isolation:** Compromise of `AK` (or its server-side verifier) reveals zero bits about `PRK`, `MasterKey`, or `VEK`.
- **No key reuse across purposes:** Distinct `info` strings guarantee independent keystreams and prevent cross-protocol attacks between sync auth, vault encryption, and backup encryption.
- **Zeroization:** `MasterKey` and `PRK` must be overwritten with zeros (`fill(0)`) immediately after the required subkeys are expanded.
- **Future extension note (v2 key wrapping):** A future protocol version may introduce a randomly generated 256-bit Data Encryption Key (DEK) wrapped by `VEK`, allowing instant master-password changes and shared vaults without re-encrypting every entry. Any such change must bump `version` rather than overloading `version: 1`.

---

## 5. Authenticated Encryption — AES-256-GCM

| Parameter | Value / Rule |
| --- | --- |
| Cipher identifier | `"aes-256-gcm"` |
| Key length | `32` bytes (256 bits) — `VEK` or `BK` |
| Nonce (IV) length | `12` bytes (96 bits), **fresh CSPRNG value on every encryption** |
| Authentication tag length | `16` bytes (128 bits), stored explicitly in `envelope.tag` |
| Plaintext encoding | UTF-8 serialized JSON matching `vaultPayloadSchema` |
| Compression | **None** before encryption (prevents length-leakage side channels such as CRIME/BREACH-style attacks) |

### Nonce Uniqueness & Rotation Limit

- Never derive a nonce deterministically from plaintext or store a mutable counter in browser storage (vulnerable to multi-tab races and state rollback).
- Always generate a fresh 96-bit random nonce per encryption call.
- Per NIST SP 800-38D §8.3, random 96-bit GCM nonces approach collision risk around `2^32` encryptions under a single key. Clients should enforce a conservative key-rotation policy well below that bound (recommended ceiling: `2^24` encryptions per key, triggering a fresh salt/re-key).

### Web Crypto API Tag Handling

`SubtleCrypto.encrypt({ name: "AES-GCM", iv, additionalData, tagLength: 128 }, key, plaintext)` returns a single buffer containing `ciphertext || tag` where the final **16 bytes** are the authentication tag.

- **On encrypt:** Split the output buffer:
  - `ciphertext = output.subarray(0, output.byteLength - 16)`
  - `tag = output.subarray(output.byteLength - 16)`
- **On decrypt:** Concatenate `combined = ciphertext || tag` and pass `combined` to `SubtleCrypto.decrypt`. Reject immediately before calling decrypt if `tag.byteLength !== 16` or `nonce.byteLength !== 12`.

### Canonical Associated Authenticated Data (AAD)

AAD prevents tampering with envelope headers, KDF parameters, version numbers, or surrounding metadata without triggering an authentication error. To prevent delimiter-injection and key-ordering ambiguities, AAD uses **length-prefixed binary encoding**:

- `LP(bytes) = uint32be(bytes.byteLength) || bytes`
- `UTF8(str) = TextEncoder().encode(str)`
- `uint32be(n)` = unsigned 32-bit big-endian integer

```text
AAD =
  UTF8("VZ-AAD-v1")            // fixed 9-byte domain prefix (no length prefix)
  || LP(UTF8(purpose))         // "vault" or "backup"
  || uint32be(envelope.version)// 1
  || LP(UTF8(envelope.kdf))    // "argon2id"
  || uint32be(kdfParams.memoryKiB)
  || uint32be(kdfParams.iterations)
  || uint32be(kdfParams.parallelism)
  || LP(rawSaltBytes)          // 32 raw bytes
  || LP(UTF8(envelope.cipher)) // "aes-256-gcm"
  || LP(contextBytes)          // purpose-specific canonical metadata (below)
```

#### Purpose-Specific `contextBytes`

- **`purpose = "vault"`** (synced vault envelope):
  ```text
  contextBytes =
    LP(UTF8(accountId))        // owner account identifier from sync record
    || LP(UTF8(vaultId))       // vault identifier from sync record
    || uint32be(revision)      // monotonic positive integer revision (>= 1)
  ```
  Binding `accountId`, `vaultId`, and `revision` binds the ciphertext to its rightful owner and revision, preventing cross-account blob swaps and silent revision label tampering.
- **`purpose = "backup"`** (offline encrypted backup export):
  ```text
  contextBytes =
    LP(UTF8(backup.format))    // "vaultzero-backup"
    || uint32be(backup.version)// 1
    || LP(UTF8(backup.createdAt)) // exact ISO 8601 UTC string in header
    || uint32be(backup.entryCount)
  ```
  Any modification to the backup header's `format`, `version`, `createdAt`, or `entryCount` invalidates the GCM tag and fails decryption closed.

> **Note:** For standalone local envelope tests without a sync record, `contextBytes` must still be explicitly constructed with caller-supplied test context values — never silently omitted or replaced with an empty buffer in production paths.

---

## 6. Versioned JSON Formats

### 6.1 Encrypted Vault Envelope (`encryptedVaultEnvelopeSchema`)

```json
{
  "version": 1,
  "kdf": "argon2id",
  "kdfParams": {
    "memoryKiB": 65536,
    "iterations": 3,
    "parallelism": 1
  },
  "salt": "<43-char unpadded base64url (32 bytes)>",
  "cipher": "aes-256-gcm",
  "nonce": "<16-char unpadded base64url (12 bytes)>",
  "ciphertext": "<unpadded base64url (1..16 MiB decoded)>",
  "tag": "<22-char unpadded base64url (16 bytes)>"
}
```

| Field | Type | Constraints |
| --- | --- | --- |
| `version` | integer | Literal `1` in v1 (reject unknown versions; never downgrade) |
| `kdf` | string | Literal `"argon2id"` |
| `kdfParams` | object | Strict object: `{ memoryKiB, iterations, parallelism }` within Section 3 bounds |
| `salt` | string | Unpadded base64url, exactly 32 decoded bytes (43 chars) |
| `cipher` | string | Literal `"aes-256-gcm"` |
| `nonce` | string | Unpadded base64url, exactly 12 decoded bytes (16 chars) |
| `ciphertext` | string | Unpadded base64url, non-empty, max 16 MiB decoded |
| `tag` | string | Unpadded base64url, exactly 16 decoded bytes (22 chars) |

Extra/unknown properties are strictly rejected by Zod (`z.strictObject`).

### 6.2 Decrypted Vault Payload (`vaultPayloadSchema`)

Encrypted inside `envelope.ciphertext` as UTF-8 JSON. **Never** persisted or transmitted in plaintext:

```json
{
  "schemaVersion": 1,
  "exportedAt": "2026-12-29T16:30:00.000Z",
  "entries": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "kind": "login",
      "title": "Example Service",
      "favorite": false,
      "tags": ["work"],
      "createdAt": "2026-12-29T16:30:00.000Z",
      "updatedAt": "2026-12-29T16:30:00.000Z",
      "username": "alice@example.com",
      "password": "correct-horse-battery-staple",
      "uris": ["https://example.com"]
    }
  ]
}
```

Supported entry `kind` variants in v1: `"login"`, `"secure_note"`, `"card"`, and `"identity"`. Entry URIs only permit `http:` or `https:` schemes to mitigate `javascript:`/`data:` injection.

### 6.3 Encrypted Backup Format (`encryptedBackupSchema`, `.pmvault.json`)

```json
{
  "format": "vaultzero-backup",
  "version": 1,
  "createdAt": "2026-12-29T16:30:00.000Z",
  "entryCount": 1,
  "envelopeSha256": "<64-char lowercase hex SHA-256 of canonical envelope JSON>",
  "envelope": {
    "version": 1,
    "kdf": "argon2id",
    "kdfParams": {
      "memoryKiB": 65536,
      "iterations": 3,
      "parallelism": 1
    },
    "salt": "<43-char unpadded base64url (32 bytes)>",
    "cipher": "aes-256-gcm",
    "nonce": "<16-char unpadded base64url (12 bytes)>",
    "ciphertext": "<unpadded base64url>",
    "tag": "<22-char unpadded base64url (16 bytes)>"
  }
}
```

- `envelopeSha256` is computed over the canonical fixed-key-order JSON serialization of `envelope` (`version`, `kdf`, `kdfParams.{memoryKiB,iterations,parallelism}`, `salt`, `cipher`, `nonce`, `ciphertext`, `tag`) and verified in constant time **before** running Argon2id during restore.
- `entryCount` and `createdAt` live outside the ciphertext solely to support pre-decryption backup inspection and integrity binding via backup AAD. See [threat-model.md](./threat-model.md) Section 5 for the metadata visibility tradeoff.
- After decrypting `backup.envelope` and validating `vaultPayloadSchema`, clients **must** assert `payload.entries.length === backup.entryCount` and reject the backup on mismatch.

---

## 7. Fail-Closed Decryption Procedure

Every decrypt operation in `@vaultzero/crypto` (P1) must execute in this exact order:

1. Parse and strictly validate the envelope (and backup wrapper, if applicable) against `@vaultzero/shared` Zod schemas. Reject unknown versions, unknown algorithms, extra fields, non-canonical base64url, wrong byte lengths, or out-of-range `kdfParams`.
2. Decode `salt`, `nonce`, `ciphertext`, and `tag` strictly as unpadded base64url bytes.
3. Reconstruct canonical length-prefixed `AAD` using the envelope header fields and caller-supplied trusted context (`accountId`/`vaultId`/`revision` or backup metadata).
4. Derive `MasterKey` with Argon2id using the validated `kdfParams` and decoded `salt`, then expand the purpose-specific key (`VEK` or `BK`) via HKDF-SHA-256 and zeroize `MasterKey` and `PRK`.
5. Call AES-256-GCM decrypt with `ciphertext || tag`, `nonce`, and `AAD`. If authentication fails, zeroize temporary buffers and throw a generic authentication error (do not differentiate between wrong password vs. tampered ciphertext vs. AAD mismatch).
6. Parse the decrypted UTF-8 bytes as JSON and validate against `vaultPayloadSchema` (plus `entries.length === backup.entryCount` for backups).
7. Return the validated payload only after step 6 succeeds.

---

## 8. Versioning & Deprecation Policy

- Any breaking change to KDF algorithm, HKDF `info` strings, nonce/tag length, AAD layout, or envelope structure requires incrementing `version` (e.g., `2`).
- Unknown `version` values must fail closed with an explicit unsupported-version error — never attempt to guess or silently fall back to `version: 1`.
- Deprecated algorithms or weak parameter floors must never be accepted for new encryptions; migration paths must always re-encrypt into the current version with a fresh salt and nonce.
