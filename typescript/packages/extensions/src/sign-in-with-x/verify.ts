/**
 * Signature verification for SIWX extension
 *
 * Routes to chain-specific verification based on chainId namespace:
 * - EVM (eip155:*): EOA by default, smart wallet (EIP-1271/EIP-6492) with verifier
 */

import { extractEVMChainId, formatSIWEMessage, verifyEVMSignature } from "./evm";
import type {
  SIWxPayload,
  SIWxVerifyResult,
  SIWxVerifyOptions,
  SIWxVerifyCode,
  EVMMessageVerifier,
} from "./types";

/**
 * Verify SIWX signature cryptographically.
 *
 * Routes to the appropriate chain-specific verification based on the
 * chainId namespace prefix:
 * - `eip155:*` → EVM verification (EOA by default, smart wallet with verifier)
 *
 * @param payload - The SIWX payload containing signature
 * @param options - Optional verification options
 * @returns Verification result with recovered address if valid
 *
 * @example
 * ```typescript
 * // EOA-only verification (default)
 * const result = await verifySIWxSignature(payload);
 *
 * // Smart wallet verification
 * import { createPublicClient, http } from 'viem';
 * import { base } from 'viem/chains';
 *
 * const publicClient = createPublicClient({ chain: base, transport: http() });
 * const result = await verifySIWxSignature(payload, {
 *   evmVerifier: publicClient.verifyMessage,
 * });
 *
 * if (result.isValid) {
 *   console.log('Verified wallet:', result.payer);
 * } else {
 *   console.error('Verification failed:', result.invalidMessage);
 * }
 * ```
 */
export async function verifySIWxSignature(
  payload: SIWxPayload,
  options?: SIWxVerifyOptions,
): Promise<SIWxVerifyResult> {
  // Route by chain namespace
  if (payload.chainId.startsWith("eip155:")) {
    return await verifyEVMPayload(payload, options?.evmVerifier);
  }

  return verifyFailure(
    "invalid_siwx_unsupported_chain",
    `Unsupported chain namespace: ${payload.chainId}. Supported: eip155:* (EVM)`,
  );
}

/**
 * Build a failed verification result.
 *
 * @param invalidReason - Structured verification failure code
 * @param invalidMessage - Human-readable failure message
 * @returns Verification result with isValid set to false
 */
function verifyFailure(invalidReason: SIWxVerifyCode, invalidMessage: string): SIWxVerifyResult {
  return { isValid: false, invalidReason, invalidMessage };
}

/**
 * Verify EVM signature with optional smart wallet support.
 *
 * @param payload - The SIWX payload containing signature and message data
 * @param verifier - Optional message verifier for EIP-1271/EIP-6492 support
 * @returns Verification result with recovered address if valid
 */
async function verifyEVMPayload(
  payload: SIWxPayload,
  verifier?: EVMMessageVerifier,
): Promise<SIWxVerifyResult> {
  try {
    extractEVMChainId(payload.chainId);
  } catch (error) {
    return verifyFailure(
      "invalid_siwx_chain_id",
      error instanceof Error ? error.message : "Invalid EVM chainId format",
    );
  }

  const message = formatSIWEMessage(
    {
      domain: payload.domain,
      uri: payload.uri,
      statement: payload.statement,
      version: payload.version,
      chainId: payload.chainId,
      type: payload.type,
      nonce: payload.nonce,
      issuedAt: payload.issuedAt,
      expirationTime: payload.expirationTime,
      notBefore: payload.notBefore,
      requestId: payload.requestId,
      resources: payload.resources,
    },
    payload.address,
  );

  try {
    const valid = await verifyEVMSignature(message, payload.address, payload.signature, verifier);

    if (!valid) {
      return verifyFailure("invalid_siwx_signature", "Signature verification failed");
    }

    return {
      isValid: true,
      payer: payload.address,
    };
  } catch (error) {
    return verifyFailure(
      "invalid_siwx_verifier_error",
      error instanceof Error ? error.message : "Signature verification failed",
    );
  }
}
