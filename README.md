<p align="center">
  <img src="assets/vaultzero-logo.png" alt="VaultZero Logo" width="120" height="120" />
</p>

<h1 align="center">VaultZero</h1>

<p align="center">
  Privacy-first zero-knowledge password manager monorepo (<strong>Step 0 — Foundation &amp; Scaffolding</strong>).
</p>

No vault features, authentication flows, or cryptographic implementations are included in this step.

## Workspace Layout

| Package | Path | Stack |
| --- | --- | --- |
| `@vaultzero/web` | `apps/web` | Next.js (App Router), TypeScript (strict), Tailwind CSS v4, shadcn/ui |
| `@vaultzero/desktop` | `apps/desktop` | Electron (strict sandbox defaults), TypeScript, typed preload IPC bridge |
| `@vaultzero/api` | `apps/api` | Node.js, Express 5, TypeScript, Mongoose 9, MongoDB |
| `@vaultzero/crypto` | `packages/crypto` | Pure TypeScript boundary for client-side cryptography (Vitest configured) |
| `@vaultzero/shared` | `packages/shared` | Shared Zod v4 schemas and TypeScript domain contracts |

## Prerequisites

- Node.js `>= 22.18.0`
- `npm >= 10.0.0`
- Docker (optional, for local MongoDB via `docker-compose.yml`)

## Local Setup

1. Install dependencies:
   ```bash
   npm install
   ```
   *(If npm blocks lifecycle scripts for `esbuild` or `electron`, review and run with `--allow-scripts` as printed by npm.)*
2. Copy example environment files (never commit real secrets):
   - `.env.example` -> `.env`
   - `apps/api/.env.example` -> `apps/api/.env`
   - `apps/web/.env.example` -> `apps/web/.env.local`
   - `apps/desktop/.env.example` -> export those variables in your shell/launcher environment when running `@vaultzero/desktop` (desktop intentionally avoids loading arbitrary `.env` files at runtime)
3. Start local MongoDB (bound strictly to `127.0.0.1`):
   ```bash
   npm run db:up
   ```

## Root Scripts

| Script | Purpose |
| --- | --- |
| `npm run dev` | Build shared/crypto packages, then run API and web dev servers in parallel |
| `npm run dev:api` | Build `@vaultzero/shared`, then run `@vaultzero/api` |
| `npm run dev:web` | Build shared/crypto packages, then run `@vaultzero/web` |
| `npm run dev:desktop` | Build `@vaultzero/shared` and `@vaultzero/desktop`, then launch Electron (loads `DESKTOP_WEB_URL`) |
| `npm run build` | Build all packages and apps in dependency order |
| `npm run lint` | Lint all workspace packages |
| `npm run typecheck` | Build shared/crypto packages and typecheck all workspaces |
| `npm test` | Run workspace test suites (`@vaultzero/crypto` via Vitest) |
| `npm run db:up` / `npm run db:down` | Start/stop local MongoDB container |
| `npm run clean` | Remove build artifacts across workspaces |

## Security Baseline (Step 0)

- **Desktop (`apps/desktop`)**: `contextIsolation: true`, `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `nodeIntegrationInSubFrames: false`, `sandbox: true`, `webSecurity: true`, `webviewTag: false`, `spellcheck: false`, strict origin checks on navigation and IPC senders, popups and browser permissions denied by default, and HTTPS required in production.
- **API (`apps/api`)**: Helmet security headers, `x-powered-by` disabled, explicit CORS origin allowlist (wildcards disallowed), 1 MB JSON body limit, request ID tracing, Zod-validated environment config, Mongoose `strictQuery: "throw"` / `sanitizeFilter: true` / `bufferCommands: false`, and error responses that do not leak stack traces or credentials.
- **Web (`apps/web`)**: Strict security response headers (`nosniff`, `DENY` framing, `strict-origin-when-cross-origin`, `same-origin` COOP, restrictive `Permissions-Policy`), `poweredByHeader: false`, and system font stack (no third-party font CDN requests).
- **Database (`docker-compose.yml`)**: MongoDB 8.0 with auth enabled, bound exclusively to `127.0.0.1`, healthcheck via `mongosh`, and `no-new-privileges`.
