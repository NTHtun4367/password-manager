import { Lock, Monitor, Server, ShieldCheck } from "lucide-react";
import { CRYPTO_MODULE_STATUS } from "@vaultzero/crypto";
import { API_PREFIX } from "@vaultzero/shared";
import {
  Card,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { VaultLifecycleShell } from "@/components/vault/VaultLifecycleShell";

const modules = [
  {
    name: "apps/web",
    summary: "Next.js App Router, Tailwind CSS v4, shadcn/ui, in-memory vault session.",
    icon: ShieldCheck,
  },
  {
    name: "apps/desktop",
    summary:
      "Hardened Electron shell with atomic userData vault IPC and OS suspend/lock-screen listeners.",
    icon: Monitor,
  },
  {
    name: "apps/api",
    summary: `Express 5 + Mongoose 9 + MongoDB scaffold mounted at ${API_PREFIX}.`,
    icon: Server,
  },
  {
    name: "packages/crypto",
    summary: `Audited Argon2id + HKDF-SHA-256 + AES-256-GCM engine (${CRYPTO_MODULE_STATUS}).`,
    icon: Lock,
  },
] as const;

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col justify-center gap-8 px-6 py-16">
      <header className="flex flex-col gap-3">
        <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
          VaultZero — Local Encrypted Vault Lifecycle
        </p>
        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
          VaultZero
        </h1>
        <p className="max-w-2xl text-sm text-muted-foreground sm:text-base">
          Privacy-first zero-knowledge password manager. Create or unlock your local
          encrypted vault strictly in client memory.
        </p>
      </header>

      <VaultLifecycleShell />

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
    </main>
  );
}
