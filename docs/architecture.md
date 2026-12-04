# Architecture

medusa is a headless EUDI-ARF holder wallet. Its job is to exercise issuers and verifiers and make every step of the exchange observable.

## Packages

```
packages/cli  ──depends on──▶  packages/core  ──wraps──▶  Credo (@credo-ts/*)
 commander adapter               domain + flows             protocol
      │
      └──depends on──▶  packages/node
                         WalletPlatform: Askar SQLite storage + keys

packages/browser
 WalletPlatform: IndexedDB storage + WebCrypto keys (a frontend for browsers depends on it)
```

- **core** owns wallet state (keys, credentials), the protocol flows, and the domain types frontends see. It takes configuration as arguments, returns data, and throws typed errors. It reads no environment, prints nothing, and does no argument parsing.
- **node** builds the Node.js `WalletPlatform`: `nodePlatform({ path, key })` gives an encrypted Askar SQLite store holding records and keys, plus `@credo-ts/node`'s runtime dependencies. It depends on Credo only, not on core.
- **browser** builds the browser `WalletPlatform`: `browserPlatform({ name?, proxyUrl? })` gives an IndexedDB store holding records (in clear) and P-256 WebCrypto keys generated non-extractable, plus a `fetch` that routes cross-origin http(s) requests through a CORS proxy when `proxyUrl` is set. It depends on Credo only, not on core, and imports no `node:*` module (Biome enforces it).
- **cli** turns argv and environment into core calls and renders the results: JSON on stdout, diagnostics on stderr, non-zero exit codes on failure.

Credo types never cross core's public API (`packages/core/src/index.ts`). Frontends see medusa types such as `Credential`, `ResolvedOffer` and `Wallet`. That lets us upgrade Credo, or swap a flow to `@openid4vc/*` directly, without touching frontends.

### Platforms

core runs wherever Credo runs. It imports no Node.js built-ins and no storage backend; `openWallet({ platform })` takes a `WalletPlatform` (`packages/core/src/platform.ts`): Credo's agent dependencies (fetch, event emitter, WebSocket, file system), a factory for the storage and key management modules, and an optional `prepare()` hook run before the store opens. `@medusa-wallet/node` and `@medusa-wallet/browser` implement it. The platform is the one place Credo types meet a frontend, and the frontend only passes it through. Platform packages depend on Credo, not on core, so core's tests can use them without a dependency cycle.

## Core modules (target shape)

| Module          | Responsibility                                                                                                                                                                         |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `wallet.ts`     | `openWallet({ platform })`: opens the platform's persistent store; owns the Credo agent lifecycle                                                                                      |
| `platform.ts`   | the `WalletPlatform` contract platform packages implement                                                                                                                              |
| `agent.ts`      | Credo agent factory (platform modules + OpenID4VC holder). Internal; also the hook point for attestation providers                                                                     |
| `keys/`         | holder binding keys (fresh P-256 JWK per credential, per HAIP); a self-signed key attester, persisted per wallet, that attests the holder key when the issuer requires key attestation |
| `issuance/`     | offer resolution (`openid-credential-offer://`, `eu-eaa-offer://`, `haip-vci://`); pre-authorized and authorization-code (PAR + PKCE S256 + DPoP) flows                                |
| `presentation/` | OpenID4VP request resolution, DCQL matching, response submission (`direct_post`, `direct_post.jwt`)                                                                                    |
| `credentials/`  | domain `Credential` type, decoding of SD-JWT VC and mdoc records, repository (list/get/delete/import)                                                                                  |
| `errors.ts`     | typed errors carrying the counterparty's HTTP status and body                                                                                                                          |

`credentials.import` stores a credential obtained outside an issuance flow **without** verifying its signature, issuer trust, validity or status.

### Authorization-code flow without a browser

`issuance.startAuthorization(offer)` pushes the authorization request (PAR) and returns the authorization URL plus an `AuthorizationSession`: plain JSON holding the PKCE verifier, the DPoP public key, the `client_id` and `redirect_uri`, and a snapshot of the resolved offer and issuer metadata. A frontend can persist it between the two steps; the DPoP private key stays in the wallet's KMS, so only the wallet that started a session can complete it. When a human step is needed, the frontend shows the URL and passes the URL the browser was redirected to, to `completeAuthorization(session, redirectUrl)`, which exchanges the code and stores the credentials exactly like the pre-authorized flow.

`issuance.receiveWithAuthorization(offer)` does both steps headless. When the authorization server auto-approves, as capture-wallet's does, core follows the redirects itself (https only, unless `allowInsecureHttp`), stops at the first one pointing at the wallet's `redirect_uri` without requesting it, and reads the code from it. A server that answers anything but a redirect, such as a login page, fails with `IssuanceError` carrying its answer.

The defaults are `client_id` `medusa-wallet` and `redirect_uri` `https://medusa-wallet.invalid/callback`; `.invalid` never resolves, so the code reaches no server. The default is a fallback for frontends that cannot receive the redirect, such as the CLI: a frontend that can, such as a web app, passes its own (`${location.origin}/callback`).

## Trust

Credo verifies every credential it receives. medusa's default `trust: 'presented-chain'` makes the root of the X.509 chain carried by the credential its trust anchor: signatures, validity and chain consistency are still checked, but any issuer is accepted. That is the right default for a wallet that exists to test arbitrary issuers. Pass `trust: { certificates: [...] }` to `openWallet` to require specific anchors. DID-signed credentials fall through to Credo's DID resolution.

## Dependency policy

See `SPECS.md` (Frameworks and dependencies). Record here each Credo gap found by an e2e test.

## Known gaps

- The OpenID4VCI Notification Endpoint is not called after storing a credential. capture-wallet advertises one and records `notification_issued`.
- `receive` does not prompt for a tx_code on a TTY; pass `--tx-code`.
- The authorization code flow sends no `state` and supports neither presentation during issuance nor interactive authorization (see `STANDARDS.md`).
- Only `dc+sd-jwt` and `mso_mdoc` responses are stored; W3C formats raise `UnsupportedCredentialError`.
