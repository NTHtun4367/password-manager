import { describe, expect, it } from "vitest";
import { CRYPTO_MODULE_STATUS, CryptoNotImplementedError } from "./index.js";

describe("@vaultzero/crypto scaffold", () => {
  it("reports scaffold status before crypto implementation steps", () => {
    expect(CRYPTO_MODULE_STATUS).toBe("scaffold");
  });

  it("exports a typed not-implemented error", () => {
    const error = new CryptoNotImplementedError("kdf");
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("CryptoNotImplementedError");
    expect(error.operation).toBe("kdf");
  });
});
