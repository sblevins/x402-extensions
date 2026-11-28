import { z } from 'zod';

/**
 * Type definitions for the Sign-In-With-X (SIWX) extension
 *
 * Implements CAIP-122 standard for chain-agnostic wallet-based identity assertions.
 * Per x402 v2 spec: typescript/site/CHANGELOG-v2.md lines 237-341
 */

/**
 * Extension identifier constant
 */
declare const SIGN_IN_WITH_X = "sign-in-with-x";
/**
 * Supported signature schemes per CHANGELOG-v2.md line 271.
 *
 * NOTE: This is primarily informational. Actual signature verification
 * is determined by the chainId prefix, not this field:
 * - `eip155:*` chains use EVM verification (handles eip191, eip712, eip1271, eip6492 automatically)
 * - `solana:*` chains use Ed25519 verification (siws)
 *
 * The signatureScheme field serves as a hint for clients to select
 * the appropriate signing UX.
 */
type SignatureScheme = "eip191" | "eip1271" | "eip6492" | "siws";
/** Signature algorithm type per CAIP-122 */
type SignatureType = "eip191" | "ed25519";
/**
 * Supported chain configuration in supportedChains array.
 * Specifies which chains the server accepts for authentication.
 */
interface SupportedChain {
    /** CAIP-2 chain identifier (e.g., "eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp") */
    chainId: string;
    /** Signature algorithm type per CAIP-122 */
    type: SignatureType;
    /** Optional signature scheme hint (informational) */
    signatureScheme?: SignatureScheme;
}
/**
 * Server-declared extension info included in PaymentRequired.extensions.
 * Contains message metadata shared across all supported chains.
 * Per CHANGELOG-v2.md lines 263-272
 */
interface SIWxExtensionInfo {
    /** Server's domain */
    domain: string;
    /** Full resource URI */
    uri: string;
    /** Human-readable purpose for signing */
    statement?: string;
    /** CAIP-122 version, always "1" */
    version: string;
    /** Cryptographic nonce (SDK auto-generates) */
    nonce: string;
    /** ISO 8601 timestamp (SDK auto-generates) */
    issuedAt: string;
    /** Optional expiry (default: +5 min) */
    expirationTime?: string;
    /** Optional validity start */
    notBefore?: string;
    /** Optional correlation ID */
    requestId?: string;
    /** Associated resources */
    resources?: string[];
}
/**
 * JSON Schema for SIWX extension validation
 * Per CHANGELOG-v2.md lines 276-292
 */
interface SIWxExtensionSchema {
    $schema: string;
    type: "object";
    properties: {
        domain: {
            type: "string";
        };
        address: {
            type: "string";
        };
        statement?: {
            type: "string";
        };
        uri: {
            type: "string";
            format: "uri";
        };
        version: {
            type: "string";
        };
        chainId: {
            type: "string";
        };
        type: {
            type: "string";
        };
        nonce: {
            type: "string";
        };
        issuedAt: {
            type: "string";
            format: "date-time";
        };
        expirationTime?: {
            type: "string";
            format: "date-time";
        };
        notBefore?: {
            type: "string";
            format: "date-time";
        };
        requestId?: {
            type: "string";
        };
        resources?: {
            type: "array";
            items: {
                type: "string";
                format: "uri";
            };
        };
        signature: {
            type: "string";
        };
    };
    required: string[];
}
/**
 * Complete SIWX extension structure (info + supportedChains + schema).
 * Follows standard x402 v2 extension pattern with multi-chain support.
 */
interface SIWxExtension {
    info: SIWxExtensionInfo;
    supportedChains: SupportedChain[];
    schema: SIWxExtensionSchema;
}
/**
 * Zod schema for SIWX payload validation
 * Client proof payload sent in SIGN-IN-WITH-X header
 * Per CHANGELOG-v2.md lines 301-315
 */
declare const SIWxPayloadSchema: z.ZodObject<{
    domain: z.ZodString;
    address: z.ZodString;
    statement: z.ZodOptional<z.ZodString>;
    uri: z.ZodString;
    version: z.ZodString;
    chainId: z.ZodString;
    type: z.ZodEnum<{
        eip191: "eip191";
        ed25519: "ed25519";
    }>;
    nonce: z.ZodString;
    issuedAt: z.ZodString;
    expirationTime: z.ZodOptional<z.ZodString>;
    notBefore: z.ZodOptional<z.ZodString>;
    requestId: z.ZodOptional<z.ZodString>;
    resources: z.ZodOptional<z.ZodArray<z.ZodString>>;
    signatureScheme: z.ZodOptional<z.ZodEnum<{
        eip191: "eip191";
        eip1271: "eip1271";
        eip6492: "eip6492";
        siws: "siws";
    }>>;
    signature: z.ZodString;
}, z.core.$strip>;
/**
 * Client proof payload type (inferred from zod schema)
 */
type SIWxPayload = z.infer<typeof SIWxPayloadSchema>;
/**
 * Machine-readable code identifying which validation check failed
 */
type SIWxValidationCode = "invalid_siwx_domain_mismatch" | "invalid_siwx_uri_mismatch" | "invalid_siwx_issued_at" | "invalid_siwx_issued_at_too_old" | "invalid_siwx_issued_at_in_future" | "invalid_siwx_expiration_time" | "invalid_siwx_expired" | "invalid_siwx_not_before" | "invalid_siwx_not_yet_valid" | "invalid_siwx_nonce";
/**
 * Validation result from validateSIWxMessage.
 *
 * Failure fields follow the facilitator VerifyResponse naming
 * (isValid/invalidReason/invalidMessage).
 */
type SIWxValidationResult = {
    isValid: true;
} | {
    isValid: false;
    invalidReason: SIWxValidationCode;
    invalidMessage: string;
};
/**
 * Options for message validation
 */
interface SIWxValidationOptions {
    /** Maximum age for issuedAt in milliseconds (default: 5 minutes) */
    maxAge?: number;
    /**
     * Custom nonce validation function.
     *
     * Errors thrown here are not caught: they propagate to the
     * validateSIWxMessage caller, so a failing nonce backend fails closed.
     */
    checkNonce?: (nonce: string) => boolean | Promise<boolean>;
}
/**
 * Machine-readable code identifying which signature verification check failed
 */
type SIWxVerifyCode = "invalid_siwx_signature" | "invalid_siwx_chain_id" | "invalid_siwx_unsupported_chain" | "invalid_siwx_malformed_signature" | "invalid_siwx_verifier_error";
/** All spec-documented SIWx failure codes (validation and verify). */
type SIWxErrorCode = SIWxValidationCode | SIWxVerifyCode;
/**
 * Result from signature verification.
 *
 * Failure fields follow the facilitator VerifyResponse naming
 * (isValid/invalidReason/invalidMessage).
 */
type SIWxVerifyResult = {
    isValid: true;
    payer: string;
} | {
    isValid: false;
    invalidReason: SIWxVerifyCode;
    invalidMessage: string;
};
/**
 * EVM message verifier function type.
 * Compatible with viem's publicClient.verifyMessage().
 *
 * When provided to verifySIWxSignature, enables:
 * - EIP-1271 (deployed smart contract wallets)
 * - EIP-6492 (counterfactual/pre-deploy smart wallets)
 *
 * Without a verifier, only EOA signatures (EIP-191) can be verified.
 *
 * @example
 * ```typescript
 * import { createPublicClient, http } from 'viem';
 * import { base } from 'viem/chains';
 *
 * const publicClient = createPublicClient({ chain: base, transport: http() });
 * // publicClient.verifyMessage satisfies EVMMessageVerifier
 * ```
 */
type EVMMessageVerifier = (args: {
    address: `0x${string}`;
    message: string;
    signature: `0x${string}`;
}) => Promise<boolean>;
/**
 * Options for SIWX signature verification
 */
interface SIWxVerifyOptions {
    /**
     * EVM message verifier for smart wallet support.
     *
     * Pass `publicClient.verifyMessage` from viem to enable verification of:
     * - Smart contract wallets (EIP-1271)
     * - Counterfactual/undeployed smart wallets (EIP-6492)
     *
     * If not provided, only EOA signatures are verified using standalone
     * ECDSA recovery (no RPC calls required).
     */
    evmVerifier?: EVMMessageVerifier;
}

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
interface EVMSigner {
    /** Sign a message and return hex-encoded signature */
    signMessage: (args: {
        message: string;
        account?: unknown;
    }) => Promise<string>;
    /** Account object (for WalletClient) */
    account?: {
        address: string;
    };
    /** Direct address (for PrivateKeyAccount) */
    address?: string;
}
/**
 * SIWX signer: EVM only in this fork.
 */
type SIWxSigner = EVMSigner;
/**
 * Get address from an EVM signer.
 *
 * @param signer - EVM wallet signer instance
 * @returns The wallet address as a hex string
 */
declare function getEVMAddress(signer: EVMSigner): string;
/**
 * Sign a message with an EVM wallet.
 * Returns hex-encoded signature.
 *
 * @param message - The message to sign
 * @param signer - EVM wallet signer instance
 * @returns Hex-encoded signature
 */
declare function signEVMMessage(message: string, signer: EVMSigner): Promise<string>;

/**
 * Complete client flow for SIWX extension
 *
 * Combines message construction, signing, and payload creation.
 * Supports EVM wallets.
 */

/**
 * Complete SIWX info with chain-specific fields.
 * Used by utility functions that need the selected chain information.
 */
type CompleteSIWxInfo = SIWxExtensionInfo & {
    chainId: string;
    type: SignatureType;
    signatureScheme?: SignatureScheme;
};
/**
 * Verifies that a SIWX challenge is bound to the origin of the resource that issued the 402.
 *
 * Checks `domain` and `uri` only. EIP-4361 `resources` may be cross-origin URIs and are not
 * validated here (matching server-side validateSIWxMessage).
 *
 * @param info - Server extension info from the 402 response
 * @param responseUrl - Final URL of the 402 response (after redirects)
 * @throws Error when domain or uri origin does not match
 */
declare function assertSIWxChallengeBoundToOrigin(info: SIWxExtensionInfo, responseUrl: string | URL): void;
/**
 * Create a complete SIWX payload from server extension info with selected chain.
 *
 * @param serverExtension - Server extension info with chain selected (includes chainId, type)
 * @param signer - Wallet that can sign messages (EVMSigner)
 * @param requestUrl - Final URL of the 402 response (after redirects)
 * @returns Complete SIWX payload with signature
 *
 * @example
 * ```typescript
 * // EVM wallet
 * const completeInfo = { ...extension.info, chainId: "eip155:8453", type: "eip191" };
 * const payload = await createSIWxPayload(completeInfo, evmWallet, response.url);
 * ```
 */
declare function createSIWxPayload(serverExtension: CompleteSIWxInfo, signer: SIWxSigner, requestUrl: string | URL): Promise<SIWxPayload>;

/**
 * Header parsing for SIWX extension
 *
 * Parses the SIGN-IN-WITH-X header from client requests.
 * Requires base64-encoded JSON per x402 v2 spec.
 */

/**
 * Parse SIGN-IN-WITH-X header into structured payload.
 *
 * Expects base64-encoded JSON per x402 v2 spec (CHANGELOG-v2.md line 335).
 *
 * @param header - The SIGN-IN-WITH-X header value (base64-encoded JSON)
 * @returns Parsed SIWX payload
 * @throws Error if header is invalid or missing required fields
 *
 * @example
 * ```typescript
 * const header = request.headers.get('SIGN-IN-WITH-X');
 * if (header) {
 *   const payload = parseSIWxHeader(header);
 *   // payload.address, payload.signature, etc.
 * }
 * ```
 */
declare function parseSIWxHeader(header: string): SIWxPayload;

/**
 * Message validation for SIWX extension
 *
 * Validates SIWX payload fields before cryptographic verification.
 * Per CHANGELOG-v2.md validation rules (lines 318-329).
 */

/**
 * Validate SIWX message fields.
 *
 * Performs validation per spec (CHANGELOG-v2.md lines 318-329):
 * - Domain binding: domain MUST match configured origin host
 * - URI validation: uri origin MUST exactly match configured origin
 * - Temporal validation:
 *   - issuedAt MUST be recent (< 5 minutes by default)
 *   - expirationTime MUST be in the future
 *   - notBefore (if present) MUST be in the past
 * - Nonce: MUST be unique (via optional checkNonce callback)
 *
 * @param message - The SIWX payload to validate
 * @param expectedOrigin - Configured public origin for domain/URI matching
 * @param options - Validation options
 * @returns Validation result
 *
 * @example
 * ```typescript
 * const payload = parseSIWxHeader(header);
 * const result = await validateSIWxMessage(
 *   payload,
 *   new URL('https://api.example.com'),
 *   { checkNonce: (n) => !usedNonces.has(n) }
 * );
 *
 * if (!result.isValid) {
 *   return { error: result.invalidMessage };
 * }
 * ```
 */
declare function validateSIWxMessage(message: SIWxPayload, expectedOrigin: URL, options?: SIWxValidationOptions): Promise<SIWxValidationResult>;

/**
 * Signature verification for SIWX extension
 *
 * Routes to chain-specific verification based on chainId namespace:
 * - EVM (eip155:*): EOA by default, smart wallet (EIP-1271/EIP-6492) with verifier
 */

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
declare function verifySIWxSignature(payload: SIWxPayload, options?: SIWxVerifyOptions): Promise<SIWxVerifyResult>;

/**
 * JSON Schema builder for SIWX extension
 *
 * Per CHANGELOG-v2.md lines 276-292
 */

/**
 * Build JSON Schema for SIWX extension validation.
 * This schema validates the client proof payload structure.
 *
 * @returns JSON Schema for validating SIWX client payloads
 */
declare function buildSIWxSchema(): SIWxExtensionSchema;

/**
 * CAIP-122 message construction for SIWX extension
 *
 * Constructs the canonical message string for signing.
 * Routes to chain-specific formatters based on chainId namespace.
 */

/**
 * Construct CAIP-122 compliant message string for signing.
 *
 * Routes to the appropriate chain-specific message formatter based on the
 * chainId namespace prefix:
 * - `eip155:*` → SIWE (EIP-4361) format via siwe library
 *
 * @param serverInfo - Server extension info with chain selected (includes chainId)
 * @param address - Client wallet address
 * @returns Message string ready for signing
 * @throws Error if chainId namespace is not supported
 *
 * @example
 * ```typescript
 * // EVM (Ethereum, Base, etc.)
 * const completeInfo = { ...extension.info, chainId: "eip155:8453", type: "eip191" };
 * const evmMessage = createSIWxMessage(completeInfo, "0x1234...");
 * ```
 */
declare function createSIWxMessage(serverInfo: CompleteSIWxInfo, address: string): string;

/**
 * Header encoding for SIWX extension
 *
 * Encodes SIWX payload for the SIGN-IN-WITH-X HTTP header.
 * Per CHANGELOG-v2.md line 335: header should be base64-encoded.
 */

/**
 * Encode SIWX payload for SIGN-IN-WITH-X header.
 *
 * Uses base64 encoding per x402 v2 spec (CHANGELOG-v2.md line 335).
 *
 * @param payload - Complete SIWX payload with signature
 * @returns Base64-encoded JSON string
 *
 * @example
 * ```typescript
 * const payload = await createSIWxPayload(serverInfo, signer, response.url);
 * const header = encodeSIWxHeader(payload);
 *
 * fetch(url, {
 *   headers: { 'SIGN-IN-WITH-X': header }
 * });
 * ```
 */
declare function encodeSIWxHeader(payload: SIWxPayload): string;

/**
 * EVM Sign-In-With-Ethereum (SIWE) support
 *
 * Implements EIP-4361 compliant message format and signature verification
 * for EVM chains (Ethereum, Base, Polygon, etc.)
 */

/**
 * Extract numeric chain ID from CAIP-2 EVM chainId.
 *
 * @param chainId - CAIP-2 format chain ID (e.g., "eip155:8453")
 * @returns Numeric chain ID (e.g., 8453)
 * @throws Error if chainId format is invalid
 *
 * @example
 * ```typescript
 * extractEVMChainId("eip155:1")    // 1 (Ethereum mainnet)
 * extractEVMChainId("eip155:8453") // 8453 (Base)
 * extractEVMChainId("eip155:137")  // 137 (Polygon)
 * ```
 */
declare function extractEVMChainId(chainId: string): number;
/**
 * Format SIWE message following EIP-4361 specification.
 *
 * Uses the siwe library to ensure message format matches verification.
 *
 * @param info - Server-provided extension info
 * @param address - Client's EVM wallet address (0x-prefixed)
 * @returns Message string ready for signing
 *
 * @example
 * ```typescript
 * const message = formatSIWEMessage(serverInfo, "0x1234...abcd");
 * // Returns EIP-4361 formatted message:
 * // "api.example.com wants you to sign in with your Ethereum account:
 * // 0x1234...abcd
 * //
 * // Sign in to access your content
 * //
 * // URI: https://api.example.com/data
 * // Version: 1
 * // Chain ID: 8453
 * // Nonce: abc123
 * // Issued At: 2024-01-01T00:00:00.000Z"
 * ```
 */
declare function formatSIWEMessage(info: CompleteSIWxInfo, address: string): string;
/**
 * Verify EVM signature.
 *
 * Supports:
 * - EOA signatures (standard ECDSA via EIP-191) - always available
 * - EIP-1271 (deployed smart contract wallets) - requires verifier
 * - EIP-6492 (counterfactual/pre-deploy smart wallets) - requires verifier
 *
 * @param message - The SIWE message that was signed
 * @param address - The claimed signer address
 * @param signature - The signature to verify
 * @param verifier - Optional message verifier for smart wallet support.
 *                   Pass publicClient.verifyMessage for EIP-1271/EIP-6492 support.
 *                   Without this, only EOA signatures are verified.
 * @returns true if signature is valid
 *
 * @example
 * ```typescript
 * // EOA-only verification (default, no RPC required)
 * const valid = await verifyEVMSignature(message, address, signature);
 *
 * // Smart wallet verification with viem PublicClient
 * import { createPublicClient, http } from 'viem';
 * import { base } from 'viem/chains';
 *
 * const publicClient = createPublicClient({ chain: base, transport: http() });
 * const valid = await verifyEVMSignature(
 *   message,
 *   address,
 *   signature,
 *   publicClient.verifyMessage
 * );
 * ```
 */
declare function verifyEVMSignature(message: string, address: string, signature: string, verifier?: EVMMessageVerifier): Promise<boolean>;

export { type CompleteSIWxInfo, type EVMMessageVerifier, type EVMSigner, SIGN_IN_WITH_X, type SIWxErrorCode, type SIWxExtension, type SIWxExtensionInfo, type SIWxExtensionSchema, type SIWxPayload, SIWxPayloadSchema, type SIWxSigner, type SIWxValidationCode, type SIWxValidationOptions, type SIWxValidationResult, type SIWxVerifyCode, type SIWxVerifyOptions, type SIWxVerifyResult, type SignatureScheme, type SignatureType, assertSIWxChallengeBoundToOrigin, buildSIWxSchema, createSIWxMessage, createSIWxPayload, encodeSIWxHeader, extractEVMChainId, formatSIWEMessage, getEVMAddress, parseSIWxHeader, signEVMMessage, validateSIWxMessage, verifyEVMSignature, verifySIWxSignature };
