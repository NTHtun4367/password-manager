"use client";

import { useEffect, useRef, useState } from "react";
import { Eye, EyeOff, Loader2, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export interface MasterPasswordPromptModalProps {
  open: boolean;
  title?: string;
  actionDescription: string;
  confirmLabel?: string;
  onVerify: (masterPassword: string) => Promise<boolean>;
  onVerified: () => void | Promise<void>;
  onClose: () => void;
}

const WRONG_PASSWORD_ERROR = "Incorrect master password. Please try again.";

function MasterPasswordPromptForm({
  title,
  actionDescription,
  confirmLabel,
  onVerify,
  onVerified,
  onClose,
}: Omit<Required<Pick<MasterPasswordPromptModalProps, "title" | "actionDescription" | "confirmLabel" | "onVerify" | "onVerified" | "onClose">>, never>) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const requestSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const frame = requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => {
      mountedRef.current = false;
      requestSeqRef.current += 1;
      cancelAnimationFrame(frame);
    };
  }, []);

  function handleOpenChange(nextOpen: boolean) {
    if (nextOpen || verifying) {
      return;
    }
    requestSeqRef.current += 1;
    setPassword("");
    setShowPassword(false);
    setError(null);
    onClose();
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (verifying) {
      return;
    }

    const candidate = password;
    // Clear React input state immediately before invoking Argon2id.
    setPassword("");
    setShowPassword(false);

    if (candidate.length === 0) {
      setError("Enter your master password to continue.");
      inputRef.current?.focus();
      return;
    }

    setError(null);
    setVerifying(true);
    const seq = ++requestSeqRef.current;

    let verified = false;
    let verificationError: string | null = null;
    try {
      verified = await onVerify(candidate);
    } catch (err) {
      verificationError =
        err instanceof Error && err.message.trim().length > 0
          ? err.message
          : "Unable to verify master password. Please try again.";
    }

    if (!mountedRef.current || seq !== requestSeqRef.current) {
      return;
    }

    // Ensure password input stays wiped after verification completes.
    setPassword("");
    setShowPassword(false);
    setVerifying(false);

    if (verificationError !== null) {
      setError(verificationError);
      requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
      return;
    }

    if (!verified) {
      setError(WRONG_PASSWORD_ERROR);
      requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
      return;
    }

    setError(null);
    await onVerified();
  }

  return (
    <Dialog open onOpenChange={handleOpenChange}>
      <DialogContent className="max-w-md" preventClose={verifying}>
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <ShieldAlert className="size-4" aria-hidden="true" />
            </div>
            <DialogTitle>{title}</DialogTitle>
          </div>
          <DialogDescription>{actionDescription}</DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="reprompt-master-password">Master Password</Label>
            <div className="relative flex items-center">
              <Input
                ref={inputRef}
                id="reprompt-master-password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                spellCheck={false}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your master password"
                disabled={verifying}
                className="pr-10"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                disabled={verifying}
                className="absolute right-0.5 size-8 text-muted-foreground hover:bg-transparent"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide master password" : "Show master password"}
                aria-pressed={showPassword}
              >
                {showPassword ? (
                  <EyeOff className="size-4" aria-hidden="true" />
                ) : (
                  <Eye className="size-4" aria-hidden="true" />
                )}
              </Button>
            </div>
          </div>

          {error ? (
            <p
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              {error}
            </p>
          ) : null}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => handleOpenChange(false)}
              disabled={verifying}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={verifying}>
              {verifying ? (
                <>
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  Verifying…
                </>
              ) : (
                confirmLabel
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Reusable zero-knowledge master password re-prompt modal.
 * Unmounts form contents whenever closed so no sensitive input state lingers.
 */
export function MasterPasswordPromptModal({
  open,
  title = "Verify Master Password",
  actionDescription,
  confirmLabel = "Verify & Continue",
  onVerify,
  onVerified,
  onClose,
}: MasterPasswordPromptModalProps) {
  if (!open) {
    return null;
  }

  return (
    <MasterPasswordPromptForm
      title={title}
      actionDescription={actionDescription}
      confirmLabel={confirmLabel}
      onVerify={onVerify}
      onVerified={onVerified}
      onClose={onClose}
    />
  );
}
