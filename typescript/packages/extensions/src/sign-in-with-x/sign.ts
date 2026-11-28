/**
 * Message signing for SIWX extension
 *
 * Client-side helpers for signing SIWX messages.
 * Supports EVM (viem) signers.
 */

/**
 * Signer interface for EVM SIWX message signing.
 * Compatible with viem WalletClient and PrivateKeyAccount.
 */
export interface EVMSigner {
  /** Sign a message and return hex-encoded signature */
  signMessage: (args: { message: string; account?: unknown }) => Promise<string>;
  /** Account object (for WalletClient) */
  account?: { address: string };
  /** Direct address (for PrivateKeyAccount) */
  address?: string;
}

/**
 * SIWX signer: EVM only in this fork.
 */
export type SIWxSigner = EVMSigner;

/**
 * Get address from an EVM signer.
 *
 * @param signer - EVM wallet signer instance
 * @returns The wallet address as a hex string
 */
export function getEVMAddress(signer: EVMSigner): string {
  if (signer.account?.address) {
    return signer.account.address;
  }
  if (signer.address) {
    return signer.address;
  }
  throw new Error("EVM signer missing address");
}

/**
 * Sign a message with an EVM wallet.
 * Returns hex-encoded signature.
 *
 * @param message - The message to sign
 * @param signer - EVM wallet signer instance
 * @returns Hex-encoded signature
 */
export async function signEVMMessage(message: string, signer: EVMSigner): Promise<string> {
  if (signer.account) {
    return signer.signMessage({ message, account: signer.account });
  }
  return signer.signMessage({ message });
}
