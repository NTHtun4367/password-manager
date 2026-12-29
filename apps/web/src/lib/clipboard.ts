import type { DesktopClipboardBridge } from "@vaultzero/shared";

export const DEFAULT_CLIPBOARD_CLEAR_MS = 30_000;

export interface ClipboardStatus {
  label: string;
  secondsRemaining: number;
}

export interface ClipboardControllerOptions {
  clearAfterMs?: number;
  desktopClipboard?: DesktopClipboardBridge | undefined;
  webClipboard?: {
    writeText: (text: string) => Promise<void>;
    readText?: () => Promise<string>;
  } | undefined;
  onStatusChange?: (status: ClipboardStatus | null) => void;
}

/**
 * Copies secrets to the OS/browser clipboard and automatically clears them
 * after clearAfterMs (default 30 seconds). Prefers the hardened Electron IPC
 * bridge when running on desktop, falling back to the Web Clipboard API.
 */
export class SecretClipboardController {
  readonly #clearAfterMs: number;
  readonly #desktopClipboard: DesktopClipboardBridge | undefined;
  readonly #webClipboard: ClipboardControllerOptions["webClipboard"];
  readonly #onStatusChange: ((status: ClipboardStatus | null) => void) | undefined;
  #clearTimer: ReturnType<typeof setTimeout> | null = null;
  #countdownTimer: ReturnType<typeof setInterval> | null = null;
  #deadlineAt = 0;
  #lastCopiedLabel: string | null = null;
  #lastCopiedText: string | null = null;

  constructor(options: ClipboardControllerOptions = {}) {
    this.#clearAfterMs = options.clearAfterMs ?? DEFAULT_CLIPBOARD_CLEAR_MS;
    this.#desktopClipboard = options.desktopClipboard;
    this.#webClipboard =
      options.webClipboard ??
      (typeof navigator !== "undefined" && navigator.clipboard
        ? navigator.clipboard
        : undefined);
    this.#onStatusChange = options.onStatusChange;
  }

  #stopTimers(): void {
    if (this.#clearTimer !== null) {
      clearTimeout(this.#clearTimer);
      this.#clearTimer = null;
    }
    if (this.#countdownTimer !== null) {
      clearInterval(this.#countdownTimer);
      this.#countdownTimer = null;
    }
    this.#deadlineAt = 0;
  }

  #emitStatus(): void {
    if (!this.#onStatusChange) {
      return;
    }
    if (!this.#lastCopiedLabel || this.#deadlineAt <= 0) {
      this.#onStatusChange(null);
      return;
    }
    const secondsRemaining = Math.max(
      0,
      Math.ceil((this.#deadlineAt - Date.now()) / 1_000),
    );
    this.#onStatusChange({ label: this.#lastCopiedLabel, secondsRemaining });
  }

  async copySecret(text: string, label: string): Promise<boolean> {
    if (text.length === 0) {
      return false;
    }

    try {
      if (this.#desktopClipboard) {
        await this.#desktopClipboard.copySecret(text);
        this.#lastCopiedText = null;
      } else if (this.#webClipboard) {
        await this.#webClipboard.writeText(text);
        this.#lastCopiedText = text;
      } else {
        return false;
      }
    } catch {
      return false;
    }

    this.#stopTimers();
    this.#lastCopiedLabel = label;
    this.#deadlineAt = Date.now() + this.#clearAfterMs;
    this.#emitStatus();

    this.#countdownTimer = setInterval(() => {
      this.#emitStatus();
    }, 1_000);

    this.#clearTimer = setTimeout(() => {
      void this.clearNow();
    }, this.#clearAfterMs);

    return true;
  }

  async clearNow(): Promise<void> {
    const previousText = this.#lastCopiedText;
    this.#stopTimers();
    this.#lastCopiedLabel = null;
    this.#lastCopiedText = null;
    this.#emitStatus();

    try {
      if (this.#desktopClipboard) {
        await this.#desktopClipboard.clearIfMatches();
        return;
      }
      if (!this.#webClipboard) {
        return;
      }
      if (this.#webClipboard.readText && previousText !== null) {
        try {
          const current = await this.#webClipboard.readText();
          if (current !== previousText) {
            return;
          }
        } catch {
          // Browsers often deny readText without focus; fall through to clear.
        }
      }
      await this.#webClipboard.writeText("");
    } catch {
      // Clipboard may be unavailable when window loses focus; fail quietly.
    }
  }

  dispose(): void {
    this.#stopTimers();
    this.#lastCopiedLabel = null;
    this.#lastCopiedText = null;
  }
}
