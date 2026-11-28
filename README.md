# x402-extensions (stripped fork)

A fork of `@x402/extensions` that keeps only the EVM Sign-In-With-X (SIWX) code, for `sblevins/package-reputation`.
It only ever removes upstream code; nothing is added or rewritten beyond what the removals require.

- Upstream package: `@x402/extensions` 2.30.0 on npm.
- Upstream repository: https://github.com/x402-foundation/x402 (this repository is a GitHub fork of it, with its full history).
- Base: the upstream tag `npm-@x402/extensions@v2.30.0` (commit `3414a56618e94f5aeff1c03295f7d5879a56157a`).
- Package location: `typescript/packages/extensions`, as upstream.

## What is kept

The subpath `@x402/extensions/sign-in-with-x`, for EVM chains (`eip155:*`) only:

- server side: `parseSIWxHeader`, `validateSIWxMessage`, `verifySIWxSignature` (EOA by default, smart wallets through the `evmVerifier` option), `buildSIWxSchema`, `SIGN_IN_WITH_X`, `SIWxPayloadSchema`;
- client side: `createSIWxMessage`, `createSIWxPayload`, `assertSIWxChallengeBoundToOrigin`, `encodeSIWxHeader`, `getEVMAddress`, `signEVMMessage`;
- EVM helpers: `formatSIWEMessage`, `verifyEVMSignature`, `extractEVMChainId`;
- the types those use, and the upstream tests for all of it (`test/sign-in-with-x.test.ts`).

Runtime dependencies: `@x402/core` (for `@x402/core/utils`), `viem`, `@signinwithethereum/siwe` and `zod`, each pinned to one exact version.

## What was removed, and why

- Solana support (`solana.ts`, Solana signers, SIWS messages and verification): the consumer signs in EVM wallets only. This removed `tweetnacl`, `@noble/curves` and `@scure/base`.
- The other SIWX server and client helpers: `declareSIWxExtension`, `createSIWxResourceServerExtension`, the settle, request and client hooks, `InMemorySIWxStorage` and `wrapFetchWithSIWx`. The consumer has its own nonce store and request handling.
- Every other extension (`bazaar`, `builder-code`, `offer-receipt`, `payment-identifier`, the two gas-sponsoring extensions) and the package root export. This removed `ajv` and `jose`.
- Every other package, language and tool in the upstream monorepo, and its CI.
  The package now builds alone; `scripts/mirror-cjs-dts.mjs` is copied from the upstream monorepo's `typescript/scripts`.
- Upstream's per-extension READMEs and changelog, which describe removed code.

## Releases

Each release is a commit that includes the built `dist/`, so installing the fork runs no build and no install script.
Tags read `<upstream version>-sblevins.<n>`, for example `2.30.0-sblevins.1`; consumers pin the full commit hash, never the tag:

```json
"@x402/extensions": "github:sblevins/x402-extensions#<full commit sha>&path:/typescript/packages/extensions"
```

## Checks

From `typescript/packages/extensions`: `pnpm install`, then `pnpm typecheck`, `pnpm lint:check`, `pnpm format:check`, `pnpm test` and `pnpm build`.
Commit the rebuilt `dist/` with every source change.

## Taking an upstream change

1. Fetch the new upstream tag: `git fetch upstream "refs/tags/npm-@x402/extensions@v<version>:refs/tags/npm-@x402/extensions@v<version>"`.
2. Read the upstream diff for the kept files between the current base tag and the new one: `git diff "npm-@x402/extensions@v2.30.0" "npm-@x402/extensions@v<version>" -- typescript/packages/extensions/src/sign-in-with-x typescript/packages/extensions/test/sign-in-with-x.test.ts`.
3. Merge the tag into a new release branch; resolve every conflict on a removed file by removing it again, and strip anything new that the consumer does not use.
4. Run the checks, rebuild `dist/`, commit, tag `<version>-sblevins.1`, and bump the consumer's pinned hash in the same change as its updated audit record.

Watch upstream advisories for `@x402/extensions` and for this package's dependencies; a fix that touches kept code is taken the same way.

## License

Apache-2.0, as upstream (`LICENSE`, `NOTICE`).
