import { cn } from "@/lib/utils";

export interface VaultZeroLogoProps {
  /** Pixel width and height for the logo mark. */
  size?: number;
  /** Whether to render the "VaultZero" wordmark beside the logo mark. */
  showWordmark?: boolean;
  /** Optional subtitle displayed below the wordmark when showWordmark is true. */
  subtitle?: string;
  /** Additional CSS classes for the root element. */
  className?: string;
}

/**
 * Local-only VaultZero brand mark backed by `/logo.png` (compatible with strict CSP
 * and Next.js static export with `images.unoptimized: true`).
 */
export function VaultZeroLogo({
  size = 32,
  showWordmark = false,
  subtitle,
  className,
}: VaultZeroLogoProps) {
  const mark = (
    // eslint-disable-next-line @next/next/no-img-element
    <img
      src="/logo.png"
      alt={showWordmark ? "" : "VaultZero"}
      aria-hidden={showWordmark ? true : undefined}
      width={size}
      height={size}
      draggable={false}
      className={cn(
        "shrink-0 object-contain select-none",
        !showWordmark && className,
      )}
    />
  );

  if (!showWordmark) {
    return mark;
  }

  return (
    <div className={cn("inline-flex items-center gap-2.5", className)}>
      {mark}
      <div className="flex flex-col leading-none">
        <span className="text-sm font-semibold tracking-tight text-foreground">
          VaultZero
        </span>
        {subtitle ? (
          <span className="text-[11px] text-muted-foreground">{subtitle}</span>
        ) : null}
      </div>
    </div>
  );
}
