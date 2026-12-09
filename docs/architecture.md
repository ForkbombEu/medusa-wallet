# Architecture

medusa is a headless EUDI-ARF holder wallet. Its job is to exercise issuers and verifiers and make every step of the exchange observable.

## Packages

```
packages/cli  ──depends on──▶  packages/core  ──wraps──▶  Credo (@credo-ts/*)
 commander adapter               domain + flows             protocol
      │
      └──depends on──▶  packages/node
                         WalletPlatform: Askar SQLite storage + keys

packages/web  ──depends on──▶  packages/core
 Svelte + Vite, static      └──depends on──▶  packages/browser
                                              WalletPlatform: IndexedDB storage + WebCrypto keys
```

- **core** owns wallet state (keys, credentials), the protocol flows, and the domain types frontends see. It takes configuration as arguments, returns data, and throws typed errors. It reads no environment, prints nothing, and does no argument parsing.
- **node** builds the Node.js `WalletPlatform`: `nodePlatform({ path, key })` gives an encrypted Askar SQLite store holding records and keys, plus `@credo-ts/node`'s runtime dependencies. It depends on Credo only, not on core.
- **browser** builds the browser `WalletPlatform`: `browserPlatform({ name?, proxyUrl? })` gives an IndexedDB store holding records (in clear) and P-256 WebCrypto keys generated non-extractable, plus a `fetch` that routes cross-origin http(s) requests through a CORS proxy when `proxyUrl` is set. It depends on Credo only, not on core, and imports no `node:*` module (Biome enforces it).
- **web** is the client-only frontend for browsers: Svelte 5 screens (home with issuances and verifications, receive, credential, issuance, exchange log, settings) over `openWallet({ platform: browserPlatform({ proxyUrl }) })`. It imports only core and browser (Biome enforces it), reaches the wallet through a `GetWallet` function that tests stub, and has no backend: every issuer request goes from the page, through the configured CORS proxy; only the login of the authorization code flow is a top-level navigation to the issuer, which returns to the app's `callback` page. See `docs/web.md`.
- **cli** turns argv and environment into core calls and renders the results: JSON on stdout, diagnostics on stderr, non-zero exit codes on failure.

Credo types never cross core's public API (`packages/core/src/index.ts`). Frontends see medusa types such as `Credential`, `ResolvedOffer` and `Wallet`. That lets us upgrade Credo, or swap a flow to `@openid4vc/*` directly, without touching frontends.

### Platforms

core runs wherever Credo runs. It imports no Node.js built-ins and no storage backend; `openWallet({ platform })` takes a `WalletPlatform` (`packages/core/src/platform.ts`): Credo's agent dependencies (fetch, event emitter, WebSocket, file system), a factory for the storage and key management modules, and an optional `prepare()` hook run before the store opens. `@medusa-wallet/node` and `@medusa-wallet/browser` implement it. The platform is the one place Credo types meet a frontend, and the frontend only passes it through. Platform packages depend on Credo, not on core, so core's tests can use them without a dependency cycle.

## Core modules (target shape)

| Module          | Responsibility                                                                                                                                                                                                                                        |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `wallet.ts`     | `openWallet({ platform })`: opens the platform's persistent store; owns the Credo agent lifecycle                                                                                                                                                     |
| `platform.ts`   | the `WalletPlatform` contract platform packages implement                                                                                                                                                                                             |
| `agent.ts`      | Credo agent factory (platform modules + OpenID4VC holder). Internal; also the hook point for attestation providers                                                                                                                                    |
| `keys/`         | holder binding keys (fresh P-256 JWK per credential, per HAIP); a self-signed key attester, persisted per wallet, that attests the holder key when the issuer requires key attestation or the `attestation` proof type is sent; the proof type choice |
| `issuance/`     | offer resolution (`openid-credential-offer://`, `eu-eaa-offer://`, `haip-vci://`); pre-authorized and authorization-code (PAR + PKCE S256 + DPoP) flows                                                                                               |
| `presentation/` | OpenID4VP request resolution, DCQL matching, response submission (`direct_post`, `direct_post.jwt`)                                                                                                                                                   |
| `credentials/`  | domain `Credential` type, decoding of SD-JWT VC and mdoc records, repository (list/get/delete/deleteAll/import)                                                                                                                                       |
| `exchanges/`    | the exchange log: a recorder around the platform's fetch that groups requests and answers in steps, and their storage (`wallet.exchanges`: list/get/delete/deleteAll)                                                                                 |
| `errors.ts`     | typed errors carrying the counterparty's HTTP status and body                                                                                                                                                                                         |

### Notification

When the issuer metadata has a `notification_endpoint` and a credential response carries a `notification_id`, core tells the issuer what became of that credential once storage is over (OpenID4VCI 1.0 Section 11), through Credo's `sendNotification`: `credential_accepted` for each credential it stored, `credential_failure` for those it could not store (the issuance then fails with the storage error). The request carries the access token of the issuance and, when DPoP is in use, a fresh DPoP proof for the notification endpoint with the latest nonce, retried once if the endpoint asks for a new one. Both flows notify, `completeAuthorization` too, since the DPoP key stays in the wallet. A failed notification does not fail the issuance, whose credentials are stored already: it leaves its error on the exchange's `notification` step, where the CLI and the web app look for it to warn.

Deleting a credential later can send `credential_deleted`, best effort and only when asked: `credentials.delete(id, { notifyIssuer: true })` and `credentials.deleteAll({ notifyIssuer: true })`. A plain delete tells the issuer nothing, since OpenID4VCI 1.0 Section 11.1 defines the event for an issuance a user action made unsuccessful (see `STANDARDS.md`). What that needs (issuer, notification endpoint, the `notification_id` of the credential response that carried this credential, the access token, and the DPoP public key and algorithm) is kept with the credential when it is stored, as metadata of its Credo record (`medusa:notification`, `issuance/notification.ts`); the DPoP private key stays in the wallet's KMS, as for `completeAuthorization`. The access token is therefore stored with the credential, as it is in the exchange log: encrypted with the wallet key on Node.js, in clear in the browser's IndexedDB. The record, not the exchange log, holds it because the log can be deleted on its own and is parsed only for display, and because one credential response is one record, so a `notification_id` maps to its credential without guessing; an imported credential, or one whose issuer offered no notification, keeps nothing and sends nothing. With `notifyIssuer`, `credentials.delete` reads it, deletes the credential and its issuance logs, then notifies; `credentials.deleteAll` does the same for every credential, one after the other, once everything is deleted. Each `credential_deleted` is its own exchange of kind `notification`, naming the deleted credential in `credentialIds`, with a single `notification` step: the deletion rule removes only `issuance` exchanges, so this log survives the deletion that caused it, and `deleteAll` too. A notification that fails (the token expired, the issuer refused it or could not be reached) never stops the deletion: `delete` returns it (`IssuerNotification`, with its `error` and `exchangeId`; `deleteAll` returns the list; without `notifyIssuer`, `undefined` and `[]`), and the CLI and the web app warn.

`credentials.import` stores a credential obtained outside an issuance flow **without** verifying its signature, issuer trust, validity or status.

### Credential request and response encryption

OpenID4VCI 1.0 §10 lets the wallet encrypt the credential request to a key the issuer publishes (`credential_request_encryption`) and ask for the response encrypted to a key of its own (`credential_response_encryption` in the request), and §8.2 requires an encrypted request whenever the response is to be encrypted. Credo 0.7.5 does neither on the holder side: its `requestCredentials` never passes `credentialResponseEncryption` to `@openid4vc/openid4vci` 0.6.0, which can decrypt a response but not encrypt a request, and Credo's JWE callbacks need key agreement from the KMS, which the browser platform does not offer. So core does it below Credo, in its fetch:

- `issuance/encryption.ts` chooses, per credential request, what to encrypt from the issuer metadata and the `encrypt` option (`planEncryption`), and runs Credo's `requestCredentials` inside a fetch layer that turns each POST to the `credential_endpoint` into a JWE (`application/jwt`) carrying `credential_response_encryption`, then decrypts the `application/jwt` answer and hands Credo plain JSON. Error responses, never encrypted, pass through.
- `issuance/jwe.ts` is compact JWE with ECDH-ES (direct key agreement, Concat KDF) on P-256 and AES GCM, on WebCrypto, so it runs on both platforms; the response key is a fresh non-extractable WebCrypto key per request. Tests check it against RFC 7518 Appendix C and against Credo's Askar implementation, both ways.
- The layer sits above the exchange recorder: the log keeps both JWEs as they went over the wire, and the recorder adds the JSON beside them (`plaintext` on the request and the response, `ExchangeRecorder.reveal`).

Credo 0.8.0 (alpha only, on `@openid4vc/openid4vci` 0.9) adds `credentialResponseEncryption: 'required' | 'preferred'` to `requestCredentials` and encrypts the request automatically, with KMS keys. Moving to it would retire this layer but needs key agreement in the browser KMS.

### Authorization-code flow without a browser

`issuance.startAuthorization(offer)` pushes the authorization request (PAR) and returns the authorization URL plus an `AuthorizationSession`: plain JSON holding the PKCE verifier, the DPoP public key, the `client_id` and `redirect_uri`, and a snapshot of the resolved offer and issuer metadata. A frontend can persist it between the two steps; the DPoP private key stays in the wallet's KMS, so only the wallet that started a session can complete it. When a human step is needed, the frontend shows the URL and passes the URL the browser was redirected to, to `completeAuthorization(session, redirectUrl)`, which exchanges the code and stores the credentials exactly like the pre-authorized flow.

`issuance.receiveWithAuthorization(offer)` does both steps headless. When the authorization server auto-approves, as capture-wallet's does, core follows the redirects itself (https only, unless `allowInsecureHttp`), stops at the first one pointing at the wallet's `redirect_uri` without requesting it, and reads the code from it. A server that answers anything but a redirect, such as a login page, fails with `IssuanceError` carrying its answer.

The defaults are `client_id` `medusa-wallet` and `redirect_uri` `https://medusa-wallet.invalid/callback`; `.invalid` never resolves, so the code reaches no server. The default is a fallback for frontends that cannot receive the redirect, such as the CLI: a frontend that can, such as a web app, passes its own (`${location.origin}/callback`).

### Proof types

Each credential request carries one proof of the holder key, of the type the issuer lists in the configuration's `proof_types_supported`. medusa sends `jwt` (OpenID4VCI 1.0 Appendix F.1) by default and `attestation` (Appendix F.3) when the caller passes `proofType: 'attestation'` to `receivePreAuthorized`, `startAuthorization` or `receiveWithAuthorization`, or when a configuration offers only `attestation`. The choice travels in the `AuthorizationSession` (`proofType`), so `completeAuthorization` sends what `startAuthorization` was asked for. A requested proof type that a configuration does not offer with ES256 fails with `IssuanceError` before the token request (before the login, for the authorization code flow), rather than being swapped for the other.

Both go through Credo's credential binding resolver (`keys/holder-binding.ts`). The `jwt` proof is signed by the fresh holder key; when its proof type sets `key_attestations_required`, the resolver attests the key and Credo puts the attestation in the proof's `key_attestation` header. The `attestation` proof is the key attestation alone, with the `c_nonce` Credo got from the nonce endpoint as its `nonce`. Credo 0.7.5 sends `proofs.attestation` for a key attestation exactly when the configuration offers `attestation` and the attestation has a `nonce`, and otherwise falls back to a `jwt` proof carrying it; so the resolver leaves the nonce out of a `jwt` proof's attestation, and refuses to build an `attestation` proof without a `c_nonce` instead of letting Credo send a `jwt` one. Credo takes the `c_nonce` for a second configuration of the same offer from the previous credential response, where OpenID4VCI 1.0 no longer defines one: when it is missing, the attestation proof of that configuration fails with that error.

## Exchange log

`wallet.exchanges` keeps what the wallet exchanged with a counterparty during each flow: every request (method, URL, headers, body) and every answer (status, headers, body), or the error when a request got no answer. It is kept also when the flow fails, which is when it matters most.

- **Capture.** `openWallet` wraps the platform's `fetch` before handing it to Credo, which sends all its HTTP through it. The recorder sits outside the platform's fetch, so a browser platform that goes through a CORS proxy still logs the counterparty's own URLs. Bodies are read from clones, so neither the request nor the response is disturbed. Text bodies (JSON, JWT, SD-JWT, forms, `text/*`) are kept as text, others (CBOR, octet streams) as base64 with `encoding: 'base64'`; a streamed request body is not recorded. Header names are lowercase.
- **Steps.** core brackets each phase of its flows: `offer` (offer by reference, issuer and authorization server metadata), `authorization` (PAR, authorization redirects, token request including DPoP nonce retries), `issuance` (nonce and credential requests, plus what Credo fetches to verify the credentials), `storage`, `notification` (the notification requests, see Notification). A step records when it started and finished, and its error if it threw. A request made outside any step goes to `other`.
- **Exchanges.** Each flow call (`receivePreAuthorized`, `startAuthorization`, `receiveWithAuthorization`) is one exchange, starting with the offer step `resolveOffer` recorded; an offer resolved and never received leaves nothing, unless resolving it failed. `startAuthorization` stores its exchange as `pending` and puts its id in the `AuthorizationSession` (`exchangeId`), so `completeAuthorization` appends to it, even from another process; a redirect URL that is not the redirect leaves it pending. An exchange ends `succeeded` or `failed`, with the error core threw (`name`, `message`, and `IssuanceError.response` as `detail`) and the ids of the credentials stored before the failure. `notification` exchanges record a `credential_deleted` sent after the issuance (see Notification); `verification` is reserved for OpenID4VP.
- **One at a time.** The recorder belongs to the agent and has no way to tell whose request is whose, so core runs exchanges one at a time (a promise-chain mutex): a second issuance started while one runs waits for it.
- **Storage.** Exchanges are Credo generic records tagged `medusa: exchange` and `kind`, so they live in whatever store the platform provides, with no platform code. A failure to store the log never replaces the flow's own result or error.
- **Deletion.** Deleting a credential (`credentials.delete`) also deletes the log of every issuance that stored it; `credentials.deleteAll` deletes every credential and every issuance log, those that stored no credential included. Both keep `notification` exchanges, the logs of telling issuers about the deletion. Deleting an exchange (`exchanges.delete`, `exchanges.deleteAll`) leaves its credentials in place. The CLI and the web app both delete through these, so they follow one rule.
- **Encrypted messages.** A credential request or response encrypted as a JWE (see Credential request and response encryption) is kept as sent, with the JSON medusa encrypted or decrypted in `plaintext` beside its `body`.
- **In clear.** medusa is a test wallet: the log keeps every header and body verbatim, `Authorization` and `DPoP` headers, access tokens, authorization codes, PKCE verifiers and the credentials themselves. It is as protected as the wallet store (encrypted with the wallet key on Node.js) and readable by anyone holding the wallet; delete exchanges you do not want to keep.

## Trust

Credo verifies every credential it receives. medusa's default `trust: 'presented-chain'` makes the root of the X.509 chain carried by the credential its trust anchor: signatures, validity and chain consistency are still checked, but any issuer is accepted. That is the right default for a wallet that exists to test arbitrary issuers. Pass `trust: { certificates: [...] }` to `openWallet` to require specific anchors. DID-signed credentials fall through to Credo's DID resolution.

## Dependency policy

See `SPECS.md` (Frameworks and dependencies). Record here each Credo gap found by an e2e test.

## Known gaps

- `credential_deleted` is opt-in, and works only while the issuance's access token is valid (capture-wallet: 10 minutes): medusa gets no refresh token, so after that the issuer refuses it and the deletion goes ahead with a warning. It also stretches the spec's meaning of the event (see `STANDARDS.md`). Credentials stored before this kept no notification context, so deleting them tells no issuer.
- `receive` does not prompt for a tx_code on a TTY; pass `--tx-code`.
- The authorization code flow sends no `state` and supports neither presentation during issuance nor interactive authorization (see `STANDARDS.md`).
- Only `dc+sd-jwt` and `mso_mdoc` responses are stored; W3C formats raise `UnsupportedCredentialError`.
