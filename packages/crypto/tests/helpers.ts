export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const normalized = hex.replaceAll(/\s+/g, "").toLowerCase();
  if (normalized.length % 2 !== 0) {
    throw new Error("Hex string must have even length.");
  }
  const out = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < out.byteLength; i += 1) {
    const byte = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error(`Invalid hex characters at index ${i * 2}.`);
    }
    out[i] = byte;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}
