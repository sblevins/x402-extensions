"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/sign-in-with-x/index.ts
var sign_in_with_x_exports = {};
__export(sign_in_with_x_exports, {
  SIGN_IN_WITH_X: () => SIGN_IN_WITH_X,
  SIWxPayloadSchema: () => SIWxPayloadSchema,
  assertSIWxChallengeBoundToOrigin: () => assertSIWxChallengeBoundToOrigin,
  buildSIWxSchema: () => buildSIWxSchema,
  createSIWxMessage: () => createSIWxMessage,
  createSIWxPayload: () => createSIWxPayload,
  encodeSIWxHeader: () => encodeSIWxHeader,
  extractEVMChainId: () => extractEVMChainId,
  formatSIWEMessage: () => formatSIWEMessage,
  getEVMAddress: () => getEVMAddress,
  parseSIWxHeader: () => parseSIWxHeader,
  signEVMMessage: () => signEVMMessage,
  validateSIWxMessage: () => validateSIWxMessage,
  verifyEVMSignature: () => verifyEVMSignature,
  verifySIWxSignature: () => verifySIWxSignature
});
module.exports = __toCommonJS(sign_in_with_x_exports);

// src/sign-in-with-x/types.ts
var import_zod = require("zod");
var SIGN_IN_WITH_X = "sign-in-with-x";
var SIWxPayloadSchema = import_zod.z.object({
  domain: import_zod.z.string(),
  address: import_zod.z.string(),
  statement: import_zod.z.string().optional(),
  uri: import_zod.z.string(),
  version: import_zod.z.string(),
  chainId: import_zod.z.string(),
  type: import_zod.z.enum(["eip191", "ed25519"]),
  nonce: import_zod.z.string(),
  issuedAt: import_zod.z.string(),
  expirationTime: import_zod.z.string().optional(),
  notBefore: import_zod.z.string().optional(),
  requestId: import_zod.z.string().optional(),
  resources: import_zod.z.array(import_zod.z.string()).max(1024).optional(),
  signatureScheme: import_zod.z.enum(["eip191", "eip1271", "eip6492", "siws"]).optional(),
  signature: import_zod.z.string()
});

// src/sign-in-with-x/parse.ts
var import_utils = require("@x402/core/utils");
function parseSIWxHeader(header) {
  if (!import_utils.Base64EncodedRegex.test(header)) {
    throw new Error("Invalid SIWX header: not valid base64");
  }
  const jsonStr = (0, import_utils.safeBase64Decode)(header);
  let rawPayload;
  try {
    rawPayload = JSON.parse(jsonStr);
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new Error("Invalid SIWX header: not valid JSON");
    }
    throw error;
  }
  const parsed = SIWxPayloadSchema.safeParse(rawPayload);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join(", ");
    throw new Error(`Invalid SIWX header: ${issues}`);
  }
  return parsed.data;
}

// src/sign-in-with-x/validate.ts
var DEFAULT_MAX_AGE_MS = 5 * 60 * 1e3;
async function validateSIWxMessage(message, expectedOrigin, options = {}) {
  const maxAge = options.maxAge ?? DEFAULT_MAX_AGE_MS;
  if (message.domain !== expectedOrigin.host) {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_domain_mismatch",
      invalidMessage: `Domain mismatch: expected "${expectedOrigin.host}", got "${message.domain}"`
    };
  }
  let messageUri;
  try {
    messageUri = new URL(message.uri);
  } catch {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_uri_mismatch",
      invalidMessage: `Invalid URI: "${message.uri}" is not a valid URL`
    };
  }
  if (messageUri.origin !== expectedOrigin.origin) {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_uri_mismatch",
      invalidMessage: `URI mismatch: expected origin "${expectedOrigin.origin}", got "${messageUri.origin}"`
    };
  }
  const issuedAt = new Date(message.issuedAt);
  if (isNaN(issuedAt.getTime())) {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_issued_at",
      invalidMessage: "Invalid issuedAt timestamp"
    };
  }
  const age = Date.now() - issuedAt.getTime();
  if (age > maxAge) {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_issued_at_too_old",
      invalidMessage: `Message too old: ${Math.round(age / 1e3)}s exceeds ${maxAge / 1e3}s limit`
    };
  }
  if (age < 0) {
    return {
      isValid: false,
      invalidReason: "invalid_siwx_issued_at_in_future",
      invalidMessage: "issuedAt is in the future"
    };
  }
  if (message.expirationTime) {
    const expiration = new Date(message.expirationTime);
    if (isNaN(expiration.getTime())) {
      return {
        isValid: false,
        invalidReason: "invalid_siwx_expiration_time",
        invalidMessage: "Invalid expirationTime timestamp"
      };
    }
    if (expiration < /* @__PURE__ */ new Date()) {
      return {
        isValid: false,
        invalidReason: "invalid_siwx_expired",
        invalidMessage: "Message expired"
      };
    }
  }
  if (message.notBefore) {
    const notBefore = new Date(message.notBefore);
    if (isNaN(notBefore.getTime())) {
      return {
        isValid: false,
        invalidReason: "invalid_siwx_not_before",
        invalidMessage: "Invalid notBefore timestamp"
      };
    }
    if (/* @__PURE__ */ new Date() < notBefore) {
      return {
        isValid: false,
        invalidReason: "invalid_siwx_not_yet_valid",
        invalidMessage: "Message not yet valid (notBefore is in the future)"
      };
    }
  }
  if (options.checkNonce) {
    const nonceValid = await options.checkNonce(message.nonce);
    if (!nonceValid) {
      return {
        isValid: false,
        invalidReason: "invalid_siwx_nonce",
        invalidMessage: "Nonce validation failed (possible replay attack)"
      };
    }
  }
  return { isValid: true };
}

// src/sign-in-with-x/evm.ts
var import_viem = require("viem");
var import_siwe = require("@signinwithethereum/siwe");
function extractEVMChainId(chainId) {
  const match = /^eip155:(\d+)$/.exec(chainId);
  if (!match) {
    throw new Error(`Invalid EVM chainId format: ${chainId}. Expected eip155:<number>`);
  }
  return parseInt(match[1], 10);
}
function formatSIWEMessage(info, address) {
  const numericChainId = extractEVMChainId(info.chainId);
  const siweMessage = new import_siwe.SiweMessage({
    domain: info.domain,
    address,
    statement: info.statement,
    uri: info.uri,
    version: info.version,
    chainId: numericChainId,
    nonce: info.nonce,
    issuedAt: info.issuedAt,
    expirationTime: info.expirationTime,
    notBefore: info.notBefore,
    requestId: info.requestId,
    resources: info.resources
  });
  return siweMessage.prepareMessage();
}
async function verifyEVMSignature(message, address, signature, verifier) {
  const args = {
    address,
    message,
    signature
  };
  if (verifier) {
    return verifier(args);
  }
  try {
    return await (0, import_viem.verifyMessage)(args);
  } catch {
    return false;
  }
}

// src/sign-in-with-x/verify.ts
async function verifySIWxSignature(payload, options) {
  if (payload.chainId.startsWith("eip155:")) {
    return await verifyEVMPayload(payload, options?.evmVerifier);
  }
  return verifyFailure(
    "invalid_siwx_unsupported_chain",
    `Unsupported chain namespace: ${payload.chainId}. Supported: eip155:* (EVM)`
  );
}
function verifyFailure(invalidReason, invalidMessage) {
  return { isValid: false, invalidReason, invalidMessage };
}
async function verifyEVMPayload(payload, verifier) {
  try {
    extractEVMChainId(payload.chainId);
  } catch (error) {
    return verifyFailure(
      "invalid_siwx_chain_id",
      error instanceof Error ? error.message : "Invalid EVM chainId format"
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
      resources: payload.resources
    },
    payload.address
  );
  try {
    const valid = await verifyEVMSignature(message, payload.address, payload.signature, verifier);
    if (!valid) {
      return verifyFailure("invalid_siwx_signature", "Signature verification failed");
    }
    return {
      isValid: true,
      payer: payload.address
    };
  } catch (error) {
    return verifyFailure(
      "invalid_siwx_verifier_error",
      error instanceof Error ? error.message : "Signature verification failed"
    );
  }
}

// src/sign-in-with-x/schema.ts
function buildSIWxSchema() {
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    properties: {
      domain: { type: "string" },
      address: { type: "string" },
      statement: { type: "string" },
      uri: { type: "string", format: "uri" },
      version: { type: "string" },
      chainId: { type: "string" },
      type: { type: "string" },
      nonce: { type: "string" },
      issuedAt: { type: "string", format: "date-time" },
      expirationTime: { type: "string", format: "date-time" },
      notBefore: { type: "string", format: "date-time" },
      requestId: { type: "string" },
      resources: { type: "array", items: { type: "string", format: "uri" } },
      signature: { type: "string" }
    },
    required: [
      "domain",
      "address",
      "uri",
      "version",
      "chainId",
      "type",
      "nonce",
      "issuedAt",
      "signature"
    ]
  };
}

// src/sign-in-with-x/message.ts
function createSIWxMessage(serverInfo, address) {
  if (serverInfo.chainId.startsWith("eip155:")) {
    return formatSIWEMessage(serverInfo, address);
  }
  throw new Error(
    `Unsupported chain namespace: ${serverInfo.chainId}. Supported: eip155:* (EVM)`
  );
}

// src/sign-in-with-x/sign.ts
function getEVMAddress(signer) {
  if (signer.account?.address) {
    return signer.account.address;
  }
  if (signer.address) {
    return signer.address;
  }
  throw new Error("EVM signer missing address");
}
async function signEVMMessage(message, signer) {
  if (signer.account) {
    return signer.signMessage({ message, account: signer.account });
  }
  return signer.signMessage({ message });
}

// src/sign-in-with-x/client.ts
function assertSIWxChallengeBoundToOrigin(info, responseUrl) {
  const origin = typeof responseUrl === "string" ? new URL(responseUrl) : responseUrl;
  if (info.domain !== origin.host) {
    throw new Error(
      `SIWX challenge domain "${info.domain}" does not match response origin host "${origin.host}"`
    );
  }
  let uriOrigin;
  try {
    uriOrigin = new URL(info.uri).origin;
  } catch {
    throw new Error(`SIWX challenge uri "${info.uri}" is not a valid URL`);
  }
  if (uriOrigin !== origin.origin) {
    throw new Error(
      `SIWX challenge uri origin "${uriOrigin}" does not match response origin "${origin.origin}"`
    );
  }
}
async function createSIWxPayload(serverExtension, signer, requestUrl) {
  assertSIWxChallengeBoundToOrigin(serverExtension, requestUrl);
  const address = getEVMAddress(signer);
  const message = createSIWxMessage(serverExtension, address);
  const signature = await signEVMMessage(message, signer);
  return {
    domain: serverExtension.domain,
    address,
    statement: serverExtension.statement,
    uri: serverExtension.uri,
    version: serverExtension.version,
    chainId: serverExtension.chainId,
    type: serverExtension.type,
    nonce: serverExtension.nonce,
    issuedAt: serverExtension.issuedAt,
    expirationTime: serverExtension.expirationTime,
    notBefore: serverExtension.notBefore,
    requestId: serverExtension.requestId,
    resources: serverExtension.resources,
    signatureScheme: serverExtension.signatureScheme,
    signature
  };
}

// src/sign-in-with-x/encode.ts
var import_utils2 = require("@x402/core/utils");
function encodeSIWxHeader(payload) {
  return (0, import_utils2.safeBase64Encode)(JSON.stringify(payload));
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SIGN_IN_WITH_X,
  SIWxPayloadSchema,
  assertSIWxChallengeBoundToOrigin,
  buildSIWxSchema,
  createSIWxMessage,
  createSIWxPayload,
  encodeSIWxHeader,
  extractEVMChainId,
  formatSIWEMessage,
  getEVMAddress,
  parseSIWxHeader,
  signEVMMessage,
  validateSIWxMessage,
  verifyEVMSignature,
  verifySIWxSignature
});
//# sourceMappingURL=index.js.map