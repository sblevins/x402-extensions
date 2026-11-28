/**
 * Sign-In-With-X (SIWX) extension, EVM only (fork of @x402/extensions; see the repository README).
 *
 * Kept: parsing, validating and verifying a SIWX header on the server, building the extension's
 * JSON schema, and creating, signing and encoding a SIWX payload with an EVM signer.
 */

// Constants
export { SIGN_IN_WITH_X, SIWxPayloadSchema } from "./types";

// Types
export type {
  SIWxExtension,
  SIWxExtensionInfo,
  SIWxExtensionSchema,
  SIWxPayload,
  SignatureScheme,
  SignatureType,
  SIWxValidationCode,
  SIWxValidationResult,
  SIWxValidationOptions,
  SIWxVerifyCode,
  SIWxErrorCode,
  SIWxVerifyResult,
  EVMMessageVerifier,
  SIWxVerifyOptions,
} from "./types";
export type { CompleteSIWxInfo } from "./client";

// Server
export { parseSIWxHeader } from "./parse";
export { validateSIWxMessage } from "./validate";
export { verifySIWxSignature } from "./verify";
export { buildSIWxSchema } from "./schema";

// Client
export { createSIWxMessage } from "./message";
export { assertSIWxChallengeBoundToOrigin, createSIWxPayload } from "./client";
export { encodeSIWxHeader } from "./encode";
export { getEVMAddress, signEVMMessage, type SIWxSigner, type EVMSigner } from "./sign";

// Chain utilities - EVM
export { formatSIWEMessage, verifyEVMSignature, extractEVMChainId } from "./evm";
