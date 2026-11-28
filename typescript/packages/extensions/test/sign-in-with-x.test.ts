/**
 * Tests for Sign-In-With-X Extension
 */

import { describe, it, expect, vi } from "vitest";
import {
  SIWxPayloadSchema,
  parseSIWxHeader,
  encodeSIWxHeader,
  validateSIWxMessage,
  createSIWxMessage,
  createSIWxPayload,
  verifySIWxSignature,
  type EVMMessageVerifier,
  type SIWxPayload,
  type SIWxValidationCode,
  type SIWxValidationOptions,
} from "../src/sign-in-with-x/index";
import { safeBase64Encode } from "@x402/core/utils";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { randomBytes } from "crypto";
import type { SIWxExtension } from "../src/sign-in-with-x/index";

/**
 * Test-only helper: builds a complete SIWX extension with nonce/issuedAt.
 *
 * @param opts - Challenge configuration
 * @param opts.domain - Server domain
 * @param opts.resourceUri - Full resource URI
 * @param opts.network - CAIP-2 network identifier(s)
 * @param opts.statement - Human-readable signing statement
 * @param opts.expirationSeconds - Challenge TTL in seconds
 * @returns Extension object keyed by "sign-in-with-x"
 */
function createTestChallenge(opts: {
  domain: string;
  resourceUri: string;
  network: string | string[];
  statement?: string;
  expirationSeconds?: number;
}): Record<string, SIWxExtension> {
  const networks = Array.isArray(opts.network) ? opts.network : [opts.network];
  return {
    "sign-in-with-x": {
      info: {
        domain: opts.domain,
        uri: opts.resourceUri,
        version: "1",
        nonce: randomBytes(16).toString("hex"),
        issuedAt: new Date().toISOString(),
        ...(opts.expirationSeconds !== undefined && {
          expirationTime: new Date(Date.now() + opts.expirationSeconds * 1000).toISOString(),
        }),
        ...(opts.statement && { statement: opts.statement }),
        resources: [opts.resourceUri],
      },
      supportedChains: networks.map(n => ({
        chainId: n,
        type: n.startsWith("solana:") ? ("ed25519" as const) : ("eip191" as const),
      })),
      schema: { header: "sign-in-with-x", type: "object" },
    },
  };
}

const API_ORIGIN = new URL("https://api.example.com");

/**
 * Returns a 402 response URL bound to the challenge's declared uri origin.
 *
 * @param info - Challenge info containing uri
 * @param info.uri - The URI declared in the challenge
 * @returns Request URL with matching origin
 */
function boundRequestUrl(info: { uri: string }): string {
  return info.uri;
}

const validPayload = {
  domain: "api.example.com",
  address: "0x1234567890123456789012345678901234567890",
  statement: "Sign in to access your content",
  uri: "https://api.example.com/data",
  version: "1",
  chainId: "eip155:8453",
  type: "eip191" as const,
  nonce: "abc123def456",
  issuedAt: new Date().toISOString(),
  expirationTime: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
  resources: ["https://api.example.com/data"],
  signature: "0xabcdef1234567890",
};

describe("Sign-In-With-X Extension", () => {
  describe("SIWxPayloadSchema", () => {
    it("should validate a correct payload", () => {
      const result = SIWxPayloadSchema.safeParse(validPayload);
      expect(result.success).toBe(true);
    });

    it("should reject payload missing required fields", () => {
      const invalidPayload = { domain: "example.com" };
      const result = SIWxPayloadSchema.safeParse(invalidPayload);
      expect(result.success).toBe(false);
    });

    it("should accept 1024 resources", () => {
      const result = SIWxPayloadSchema.safeParse({
        ...validPayload,
        resources: Array.from({ length: 1024 }, () => "https://api.example.com/data"),
      });
      expect(result.success).toBe(true);
    });

    it("should reject a resources list longer than 1024 without an issue per element", () => {
      const result = SIWxPayloadSchema.safeParse({
        ...validPayload,
        resources: Array.from({ length: 5000 }, () => 1),
      });
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.issues).toHaveLength(1);
        expect(result.error.issues[0]?.code).toBe("too_big");
        expect(result.error.issues[0]?.path).toEqual(["resources"]);
      }
    });

    it("should accept payload with optional fields omitted", () => {
      const minimalPayload = {
        domain: "api.example.com",
        address: "0x1234567890123456789012345678901234567890",
        uri: "https://api.example.com",
        version: "1",
        chainId: "eip155:8453",
        type: "eip191" as const,
        nonce: "abc123",
        issuedAt: new Date().toISOString(),
        signature: "0xabcdef",
      };
      const result = SIWxPayloadSchema.safeParse(minimalPayload);
      expect(result.success).toBe(true);
    });
  });

  describe("parseSIWxHeader", () => {
    it("should parse base64-encoded header", () => {
      const encoded = safeBase64Encode(JSON.stringify(validPayload));
      const parsed = parseSIWxHeader(encoded);
      expect(parsed.domain).toBe(validPayload.domain);
      expect(parsed.address).toBe(validPayload.address);
      expect(parsed.signature).toBe(validPayload.signature);
    });

    it("should throw on invalid base64", () => {
      expect(() => parseSIWxHeader("not-valid-base64!@#")).toThrow("not valid base64");
    });

    it("should throw on invalid JSON in base64", () => {
      const invalidJson = safeBase64Encode("not valid json");
      expect(() => parseSIWxHeader(invalidJson)).toThrow("not valid JSON");
    });

    it("should throw on missing required fields", () => {
      const incomplete = safeBase64Encode(JSON.stringify({ domain: "example.com" }));
      expect(() => parseSIWxHeader(incomplete)).toThrow("Invalid SIWX header");
    });

    it("should throw one resources issue when the list is longer than 1024", () => {
      const encoded = safeBase64Encode(
        JSON.stringify({
          ...validPayload,
          resources: Array.from({ length: 5000 }, () => 1),
        }),
      );
      expect(() => parseSIWxHeader(encoded)).toThrow(
        "Invalid SIWX header: resources: Too big: expected array to have <=1024 items",
      );
    });
  });

  describe("encodeSIWxHeader", () => {
    it("should encode payload as base64 and round-trip correctly", () => {
      const encoded = encodeSIWxHeader(validPayload);
      const decoded = parseSIWxHeader(encoded);
      expect(decoded.domain).toBe(validPayload.domain);
      expect(decoded.address).toBe(validPayload.address);
      expect(decoded.signature).toBe(validPayload.signature);
    });
  });

  describe("validateSIWxMessage", () => {
    it("should validate correct message", async () => {
      const now = new Date();
      const payload = {
        ...validPayload,
        issuedAt: now.toISOString(),
        expirationTime: new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
      };

      const result = await validateSIWxMessage(payload, API_ORIGIN);
      expect(result).toEqual({ isValid: true });
    });

    it("should reject domain mismatch", async () => {
      const result = await validateSIWxMessage(
        validPayload,
        new URL("https://different.example.com"),
      );
      expect(result).toEqual({
        isValid: false,
        invalidReason: "invalid_siwx_domain_mismatch",
        invalidMessage: expect.stringContaining("Domain mismatch"),
      });
    });

    const failureCases: Array<{
      invalidReason: SIWxValidationCode;
      overrides: Partial<SIWxPayload>;
      options?: SIWxValidationOptions;
    }> = [
      {
        invalidReason: "invalid_siwx_uri_mismatch",
        overrides: { uri: "https://evil.example.com/data" },
      },
      { invalidReason: "invalid_siwx_issued_at", overrides: { issuedAt: "not-a-date" } },
      {
        invalidReason: "invalid_siwx_issued_at_too_old",
        overrides: { issuedAt: new Date(Date.now() - 10 * 60 * 1000).toISOString() },
      },
      {
        invalidReason: "invalid_siwx_issued_at_in_future",
        overrides: { issuedAt: new Date(Date.now() + 60 * 1000).toISOString() },
      },
      {
        invalidReason: "invalid_siwx_expiration_time",
        overrides: { expirationTime: "not-a-date" },
      },
      {
        invalidReason: "invalid_siwx_expired",
        overrides: { expirationTime: new Date(Date.now() - 1000).toISOString() },
      },
      { invalidReason: "invalid_siwx_not_before", overrides: { notBefore: "not-a-date" } },
      {
        invalidReason: "invalid_siwx_not_yet_valid",
        overrides: { notBefore: new Date(Date.now() + 60 * 1000).toISOString() },
      },
      { invalidReason: "invalid_siwx_nonce", overrides: {}, options: { checkNonce: () => false } },
    ];

    it.each(failureCases)(
      "should reject with $invalidReason",
      async ({ invalidReason, overrides, options }) => {
        const result = await validateSIWxMessage(
          { ...validPayload, issuedAt: new Date().toISOString(), ...overrides },
          API_ORIGIN,
          options,
        );
        expect(result).toMatchObject({ isValid: false, invalidReason });
      },
    );

    it("should propagate checkNonce errors to the caller", async () => {
      const payload = { ...validPayload, issuedAt: new Date().toISOString() };
      await expect(
        validateSIWxMessage(payload, API_ORIGIN, {
          checkNonce: () => {
            throw new Error("nonce store unavailable");
          },
        }),
      ).rejects.toThrow("nonce store unavailable");
    });

    it("should reject origin-prefix attacker domain", async () => {
      const payload = {
        ...validPayload,
        uri: "https://api.example.com.attacker.test/data",
      };

      const result = await validateSIWxMessage(payload, API_ORIGIN);
      expect(result).toMatchObject({
        isValid: false,
        invalidReason: "invalid_siwx_uri_mismatch",
      });
      expect(result).toHaveProperty("invalidMessage", expect.stringContaining("URI mismatch"));
    });

    it("should reject malformed signed URI", async () => {
      const payload = {
        ...validPayload,
        uri: "not-a-valid-uri",
      };

      const result = await validateSIWxMessage(payload, API_ORIGIN);
      expect(result).toMatchObject({
        isValid: false,
        invalidReason: "invalid_siwx_uri_mismatch",
      });
      expect(result).toHaveProperty("invalidMessage", expect.stringContaining("Invalid URI"));
    });
  });

  describe("createSIWxMessage", () => {
    it("should create EIP-4361 format message", () => {
      const serverInfo = {
        domain: "api.example.com",
        uri: "https://api.example.com",
        statement: "Sign in to access",
        version: "1",
        chainId: "eip155:8453",
        type: "eip191" as const,
        nonce: "abc12345def67890",
        issuedAt: "2024-01-01T00:00:00.000Z",
        resources: ["https://api.example.com"],
      };

      const message = createSIWxMessage(serverInfo, "0x1234567890123456789012345678901234567890");

      expect(message).toContain("api.example.com wants you to sign in");
      expect(message).toContain("0x1234567890123456789012345678901234567890");
      expect(message).toContain("Nonce: abc12345def67890");
      expect(message).toContain("Chain ID: 8453");
    });
  });

  describe("Integration - encode/parse roundtrip", () => {
    it("should roundtrip through encode and parse", () => {
      const encoded = encodeSIWxHeader(validPayload);
      const parsed = parseSIWxHeader(encoded);

      expect(parsed.domain).toBe(validPayload.domain);
      expect(parsed.address).toBe(validPayload.address);
      expect(parsed.signature).toBe(validPayload.signature);
    });
  });

  describe("Integration - full signing and verification", () => {
    it("should sign and verify a message with a real wallet", async () => {
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
        statement: "Sign in to access your content",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));
      const header = encodeSIWxHeader(payload);
      const parsed = parseSIWxHeader(header);

      const validation = await validateSIWxMessage(parsed, API_ORIGIN);
      expect(validation.isValid).toBe(true);

      const verification = await verifySIWxSignature(parsed);
      expect(verification.isValid).toBe(true);
      expect(verification.payer?.toLowerCase()).toBe(account.address.toLowerCase());
    });

    it("should reject tampered signature", async () => {
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));
      payload.signature = "0x" + "00".repeat(65); // Invalid signature

      const verification = await verifySIWxSignature(payload);
      expect(verification.isValid).toBe(false);
      expect(verification.invalidReason).toBe("invalid_siwx_signature");
    });

    it("should work for auth-only endpoints (no enrichment)", async () => {
      const account = privateKeyToAccount(generatePrivateKey());
      const resourceUri = "https://api.example.com/resource";

      const extensions = createTestChallenge({
        domain: "api.example.com",
        resourceUri,
        network: "eip155:8453",
        statement: "Sign in to access",
        expirationSeconds: 300,
      });

      const ext = extensions["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));
      const header = encodeSIWxHeader(payload);

      const parsed = parseSIWxHeader(header);
      const validation = await validateSIWxMessage(parsed, API_ORIGIN);
      expect(validation.isValid).toBe(true);

      const result = await verifySIWxSignature(parsed);
      expect(result.isValid).toBe(true);
      expect(result.payer?.toLowerCase()).toBe(account.address.toLowerCase());
    });
  });

  describe("Smart wallet verification (evmVerifier option)", () => {
    it("should use provided verifier for EVM signatures", async () => {
      const mockVerifier: EVMMessageVerifier = vi.fn().mockResolvedValue(true);
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));

      const result = await verifySIWxSignature(payload, {
        evmVerifier: mockVerifier,
      });

      expect(mockVerifier).toHaveBeenCalledOnce();
      expect(mockVerifier).toHaveBeenCalledWith({
        address: expect.any(String),
        message: expect.any(String),
        signature: expect.any(String),
      });
      expect(result.isValid).toBe(true);
    });

    it("should fallback to EOA verification when no verifier provided", async () => {
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));

      // No verifier - should still work for EOA
      const result = await verifySIWxSignature(payload);
      expect(result.isValid).toBe(true);
      expect(result.payer?.toLowerCase()).toBe(account.address.toLowerCase());
    });

    it("should return error when verifier returns false", async () => {
      const mockVerifier: EVMMessageVerifier = vi.fn().mockResolvedValue(false);
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));

      const result = await verifySIWxSignature(payload, {
        evmVerifier: mockVerifier,
      });

      expect(result.isValid).toBe(false);
      expect(result.invalidReason).toBe("invalid_siwx_signature");
      expect(result.invalidMessage).toContain("Signature verification failed");
    });

    it("should return error when verifier throws", async () => {
      const mockVerifier: EVMMessageVerifier = vi.fn().mockRejectedValue(new Error("RPC error"));
      const account = privateKeyToAccount(generatePrivateKey());

      const extension = createTestChallenge({
        domain: "api.example.com",
        resourceUri: "https://api.example.com/resource",
        network: "eip155:8453",
      });

      const ext = extension["sign-in-with-x"];
      const completeInfo = {
        ...ext.info,
        chainId: ext.supportedChains[0].chainId,
        type: ext.supportedChains[0].type,
      };
      const payload = await createSIWxPayload(completeInfo, account, boundRequestUrl(completeInfo));

      const result = await verifySIWxSignature(payload, {
        evmVerifier: mockVerifier,
      });

      expect(result.isValid).toBe(false);
      expect(result.invalidReason).toBe("invalid_siwx_verifier_error");
      expect(result.invalidMessage).toContain("RPC error");
    });
  });

  describe("createSIWxMessage - chain routing", () => {
    it("should route EVM chains to SIWE format", () => {
      const info = {
        domain: "api.example.com",
        uri: "https://api.example.com",
        version: "1",
        chainId: "eip155:1",
        type: "eip191" as const,
        nonce: "abc12345678",
        issuedAt: "2024-01-01T00:00:00.000Z",
      };

      const message = createSIWxMessage(info, "0x1234567890123456789012345678901234567890");

      expect(message).toContain("wants you to sign in with your Ethereum account:");
      expect(message).toContain("Chain ID: 1");
    });

    it("should throw for unsupported chain namespaces", () => {
      const info = {
        domain: "api.example.com",
        uri: "https://api.example.com",
        version: "1",
        chainId: "cosmos:cosmoshub-4",
        type: "eip191" as const,
        nonce: "abc12345678",
        issuedAt: "2024-01-01T00:00:00.000Z",
      };

      expect(() => createSIWxMessage(info, "cosmos1...")).toThrow("Unsupported chain namespace");
    });
  });

  describe("verifySIWxSignature - chain routing", () => {
    it("should reject unsupported chain namespace", async () => {
      const payload = {
        ...validPayload,
        chainId: "cosmos:cosmoshub-4",
        type: "eip191" as const,
      };

      const result = await verifySIWxSignature(payload);
      expect(result.isValid).toBe(false);
      expect(result.invalidReason).toBe("invalid_siwx_unsupported_chain");
      expect(result.invalidMessage).toContain("Unsupported chain namespace");
    });

    it("should return error for malformed EVM chainId", async () => {
      const payload = {
        ...validPayload,
        chainId: "eip155:not-a-number",
      };

      const result = await verifySIWxSignature(payload);
      expect(result.isValid).toBe(false);
      expect(result.invalidReason).toBe("invalid_siwx_chain_id");
      expect(result.invalidMessage).toContain("Invalid EVM chainId format");
    });
  });
});
