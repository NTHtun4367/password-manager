/**
 * Raised when a cryptographic operation is invoked before it has been implemented.
 * Step 0 strictly scaffolds the package boundary without implementing crypto logic.
 */
export class CryptoNotImplementedError extends Error {
  public readonly operation: string;

  constructor(operation: string) {
    super(`Cryptographic operation "${operation}" is not implemented yet.`);
    this.name = "CryptoNotImplementedError";
    this.operation = operation;
  }
}
