"use client";

import { useState } from "react";
import { Check, Copy, RefreshCw, Sparkles } from "lucide-react";
import { generatePassword } from "@vaultzero/crypto";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { estimatePasswordEntropyBits } from "@/lib/vault-entries";

export interface PasswordGeneratorPanelProps {
  onApply: (password: string) => void;
  onCopy?: (password: string) => void;
  onClose?: () => void;
}

interface GeneratorConfig {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

const DEFAULT_CONFIG: GeneratorConfig = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};

function generateSafe(config: GeneratorConfig): { value: string; error: string | null } {
  try {
    return {
      value: generatePassword({
        ...config,
        requireEachSet: true,
      }),
      error: null,
    };
  } catch (error) {
    return {
      value: "",
      error:
        error instanceof Error
          ? error.message
          : "Select at least one character set.",
    };
  }
}

function strengthLabel(bits: number): string {
  if (bits >= 100) return "Very strong";
  if (bits >= 72) return "Strong";
  if (bits >= 52) return "Good";
  return "Fair";
}

export function PasswordGeneratorPanel({
  onApply,
  onCopy,
  onClose,
}: PasswordGeneratorPanelProps) {
  const [config, setConfig] = useState<GeneratorConfig>(DEFAULT_CONFIG);
  const [generated, setGenerated] = useState(() => generateSafe(DEFAULT_CONFIG));
  const [copiedRecently, setCopiedRecently] = useState(false);

  function updateConfig(patch: Partial<GeneratorConfig>) {
    const next = { ...config, ...patch };
    const result = generateSafe(next);
    setConfig(next);
    setGenerated(result);
    setCopiedRecently(false);
  }

  function handleRegenerate() {
    setGenerated(generateSafe(config));
    setCopiedRecently(false);
  }

  function handleCopy() {
    if (!generated.value || !onCopy) {
      return;
    }
    onCopy(generated.value);
    setCopiedRecently(true);
  }

  const entropyBits = estimatePasswordEntropyBits(generated.value);

  return (
    <div
      role="region"
      aria-label="Password generator"
      className="flex flex-col gap-3 rounded-xl border border-primary/20 bg-muted/40 p-4"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-sm font-medium">
          <Sparkles className="size-3.5 text-muted-foreground" aria-hidden="true" />
          Password Generator
        </span>
        {generated.value ? (
          <span className="font-mono text-xs text-muted-foreground">
            ~{entropyBits} bits · {strengthLabel(entropyBits)}
          </span>
        ) : null}
      </div>

      <div className="flex items-center gap-2 rounded-md border bg-background px-3 py-2">
        <code
          data-testid="generated-password"
          className="flex-1 break-all font-mono text-sm select-all"
        >
          {generated.value || "—"}
        </code>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          onClick={handleRegenerate}
          aria-label="Regenerate password"
        >
          <RefreshCw className="size-4" aria-hidden="true" />
        </Button>
        {onCopy ? (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={handleCopy}
            disabled={!generated.value}
            aria-label="Copy generated password"
          >
            {copiedRecently ? (
              <Check className="size-4" aria-hidden="true" />
            ) : (
              <Copy className="size-4" aria-hidden="true" />
            )}
          </Button>
        ) : null}
      </div>

      {generated.error ? (
        <p role="alert" className="text-xs text-destructive">
          {generated.error}
        </p>
      ) : null}

      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between">
          <Label htmlFor="generator-length" className="text-xs text-muted-foreground">
            Length
          </Label>
          <span className="font-mono text-xs">{config.length}</span>
        </div>
        <input
          id="generator-length"
          type="range"
          min={8}
          max={64}
          step={1}
          value={config.length}
          onChange={(e) => updateConfig({ length: Number(e.target.value) })}
          className="w-full accent-primary"
        />
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs">
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={config.uppercase}
            onChange={(e) => updateConfig({ uppercase: e.target.checked })}
            className="size-3.5 accent-primary"
          />
          Uppercase (A–Z)
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={config.lowercase}
            onChange={(e) => updateConfig({ lowercase: e.target.checked })}
            className="size-3.5 accent-primary"
          />
          Lowercase (a–z)
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={config.digits}
            onChange={(e) => updateConfig({ digits: e.target.checked })}
            className="size-3.5 accent-primary"
          />
          Digits (0–9)
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={config.symbols}
            onChange={(e) => updateConfig({ symbols: e.target.checked })}
            className="size-3.5 accent-primary"
          />
          Symbols (!@#…)
        </label>
        <label className="col-span-2 flex items-center gap-2 text-muted-foreground">
          <input
            type="checkbox"
            checked={config.excludeAmbiguous}
            onChange={(e) => updateConfig({ excludeAmbiguous: e.target.checked })}
            className="size-3.5 accent-primary"
          />
          Exclude ambiguous characters (O, 0, I, l, 1)
        </label>
      </div>

      <div className="flex items-center justify-end gap-2 pt-1">
        {onClose ? (
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Close
          </Button>
        ) : null}
        <Button
          type="button"
          size="sm"
          disabled={!generated.value}
          onClick={() => {
            if (generated.value) {
              onApply(generated.value);
            }
          }}
        >
          Use password
        </Button>
      </div>
    </div>
  );
}
