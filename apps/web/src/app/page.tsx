import { Lock, Monitor, Server, ShieldCheck } from "lucide-react";
import { CRYPTO_MODULE_STATUS } from "@vaultzero/crypto";
import { API_PREFIX } from "@vaultzero/shared";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const modules = [
  {
    name: "apps/web",
    summary: "Next.js App Router, Tailwind CSS v4, shadcn/ui, strict TypeScript.",
    icon: ShieldCheck,
  },
  {
    name: "apps/desktop",
    summary:
      "Electron shell with sandbox, contextIsolation, disabled nodeIntegration, and typed preload bridge.",
    icon: Monitor,
  },
  {
    name: "apps/api",
    summary: `Express 5 + Mongoose 9 + MongoDB scaffold mounted at ${API_PREFIX}.`,
    icon: Server,
  },
  {
    name: "packages/crypto",
    summary: `Pure TypeScript boundary (${CRYPTO_MODULE_STATUS}) with Vitest configured. No crypto logic yet.`,
    icon: Lock,
  },
] as const;

export default function HomePage() {
  const apiBaseUrl =
    process.env.NEXT_PUBLIC_API_BASE_URL ?? `http://127.0.0.1:4000${API_PREFIX}`;

  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col justify-center gap-8 px-6 py-16">
      <header className="flex flex-col gap-3">
        <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
          Step 0 — Foundation &amp; Scaffolding
        </p>
        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
          VaultZero Monorepo
        </h1>
        <p className="max-w-2xl text-sm text-muted-foreground sm:text-base">
          Privacy-first zero-knowledge password manager architecture scaffold.
          Vault features, authentication flows, and cryptographic primitives are
          intentionally deferred to subsequent implementation steps.
        </p>
      </header>

      <section className="grid gap-4 sm:grid-cols-2">
        {modules.map(({ name, summary, icon: Icon }) => (
          <Card key={name}>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Icon className="size-4 text-muted-foreground" aria-hidden="true" />
                <CardTitle className="font-mono text-sm">{name}</CardTitle>
              </div>
              <CardDescription>{summary}</CardDescription>
            </CardHeader>
          </Card>
        ))}
      </section>

      <Card>
        <CardHeader>
          <CardTitle>Verification Endpoints</CardTitle>
          <CardDescription>
            Start MongoDB and the API server to verify runtime liveness and readiness.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-3">
          <Button variant="secondary" size="sm" asChild>
            <a href={`${apiBaseUrl}/health`} rel="noreferrer">
              API Liveness ({API_PREFIX}/health)
            </a>
          </Button>
          <Button variant="outline" size="sm" asChild>
            <a href={`${apiBaseUrl}/health/ready`} rel="noreferrer">
              DB Readiness ({API_PREFIX}/health/ready)
            </a>
          </Button>
        </CardContent>
      </Card>
    </main>
  );
}
