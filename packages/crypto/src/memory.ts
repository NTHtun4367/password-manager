/**
 * Best-effort memory hygiene helpers for ephemeral key and plaintext buffers.
 *
 * Note: JavaScript engines may copy or retain immutable strings during GC,
 * so sensitive binary material should be kept in Uint8Array buffers whenever
 * possible and overwritten immediately after use.
 */
export function zeroize(
  target: Uint8Array | ArrayBuffer | ArrayBufferView,
): void {
  if (target instanceof ArrayBuffer) {
    new Uint8Array(target).fill(0);
    return;
  }

  if (target instanceof Uint8Array) {
    target.fill(0);
    return;
  }

  new Uint8Array(target.buffer, target.byteOffset, target.byteLength).fill(0);
}

export function zeroizeAll(
  ...buffers: ReadonlyArray<Uint8Array | ArrayBuffer | ArrayBufferView | null | undefined>
): void {
  for (const buffer of buffers) {
    if (buffer) {
      zeroize(buffer);
    }
  }
}

export function withZeroized<T>(
  buffer: Uint8Array,
  fn: (buf: Uint8Array) => Promise<T>,
): Promise<T>;
export function withZeroized<T>(
  buffer: Uint8Array,
  fn: (buf: Uint8Array) => T,
): T;
export function withZeroized<T>(
  buffer: Uint8Array,
  fn: (buf: Uint8Array) => T | Promise<T>,
): T | Promise<T> {
  try {
    const result = fn(buffer);
    if (result instanceof Promise) {
      return result.finally(() => {
        zeroize(buffer);
      });
    }
    zeroize(buffer);
    return result;
  } catch (error) {
    zeroize(buffer);
    throw error;
  }
}

/**
 * Constant-time byte array comparison without early exit on differing contents.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }

  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
