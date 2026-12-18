# Testing against capture-wallet

[capture-wallet](https://test-issuer-verifier.credimi.io) ([source](https://github.com/ForkbombEu/credimi-capture-wallet)) is medusa's reference counterparty. Despite the name it is **not a wallet**: it is a stateful OpenID4VCI 1.0 issuer and OpenID4VP 1.0 verifier that records what the wallet sent, for conformance testing. No PID is needed beforehand; it issues the Credimi Demo PID itself.

## Pointing medusa at it

E2E tests read `CAPTURE_WALLET_URL` and are skipped when it is unset. CI sets it to the hosted instance, so every pull request and every push to `main` runs the e2e suite against `https://test-issuer-verifier.credimi.io`.

```sh
# hosted
CAPTURE_WALLET_URL=https://test-issuer-verifier.credimi.io pnpm test:e2e

# local (in a credimi-capture-wallet checkout)
pnpm install && cp env.example .env
pnpm capture-services init --services-base-url http://localhost:8080 --data-dir ./data \
  --credential-configuration-id urn:eu.europa.ec.eudi:pid:1
pnpm dev                       # serves http://localhost:8080
CAPTURE_WALLET_URL=http://localhost:8080 pnpm test:e2e   # back in medusa
```

## Driving a flow

Create a session, hand the `deeplink` to medusa, then read what the service captured:

```sh
curl -s -X POST "$CAPTURE_WALLET_URL/sessions" -H 'Content-Type: application/json' -d '{
  "issuer_configuration_id": "eu-pid-jwt-proof-only",
  "credential_configuration_id": "<id from the issuer metadata>",
  "flow": "pre_authorized_code"
}' | jq -r .deeplink

curl -s "$CAPTURE_WALLET_URL/sessions/<session_id>/events"   # what medusa sent
```

- List the credential configuration IDs from `$CAPTURE_WALLET_URL/.well-known/openid-credential-issuer/issuers/<issuer_configuration_id>`. A configuration must belong to the selected issuer.
- `flow` defaults to `authorization_code`. It requires PAR, PKCE S256 and DPoP. Its authorization server **auto-approves** valid requests: the authorization URL redirects through a chained fake OAuth server and back to the wallet's `redirect_uri` with a code, setting no cookies, so medusa completes it headless (`issuance.receiveWithAuthorization`). Any `client_id` and `redirect_uri` are accepted; medusa defaults to `medusa-wallet` and `https://medusa-wallet.invalid/callback`.
- `credential_offer_mode: "credential_offer_uri"` makes the deeplink carry a URI to fetch instead of the embedded offer. Test both modes.
- Presentation sessions: `POST /openid4vp/sessions` with `dcql_query` (always send one: the default asks for an SD-JWT VC and an mdoc PID together), `response_mode` (`direct_post`, `direct_post.jwt` by default), `request_delivery` (`by_reference` by default, `by_value`, `plain`), `request_uri_method` (`get`, `post`), `client_id_scheme` (`x509_hash` by default, `x509_san_dns`, `decentralized_identifier`, `verifier_attestation`, `redirect_uri` with `plain` only) and `transaction_data`; hand its `deeplink` to medusa. `GET /openid4vp/sessions/<id>` then has `status` (`presentation_validated` or `presentation_invalid`) and `checks` (`presentation_valid`, `vp_token_format_valid`, `nonce_verified`, `holder_binding_verified`, `dcql_query_matched`, `transaction_data_verified`, `errors`), `observed.wallet_response` the form medusa POSTed (decrypted in `raw.presentation_response_decrypted` for `direct_post.jwt`), and `/openid4vp/sessions/<id>/events` the evidence; `GET /openid4vp/client-identifiers` lists the verifier's client id under each prefix. The hosted certificate has no DNS name, so it lists no `x509_san_dns` (2026-12-15). In tests: `createPresentationSession`, `getPresentationSession`, `getPresentationEvents`, `listClientIdentifiers`, and the PID queries `SD_JWT_PID_DCQL` and `MDOC_PID_DCQL` (`packages/core/test/support/capture-wallet.ts`); offline, `FakeVerifier` (`packages/core/test/support/fake-verifier.ts`).
- The full API reference is at `$CAPTURE_WALLET_URL/docs`.

## Issuers and what they demand

| `issuer_configuration_id`       | Proof                                     | Notes                                                                                      |
| ------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------ |
| `eu-pid-jwt-proof-only`         | `jwt` with `header.jwk`                   | Start here: no key attestation needed                                                      |
| `eu-pid-jwt-key-attestation`    | `jwt` + `header.key_attestation`          | Needs key attestation; medusa sends `jwt` + `key_attestation`                              |
| `eu-pid-device-bound` (default) | `jwt` + key attestation, or `attestation` | Needs key attestation; medusa sends `jwt` + `key_attestation`, or `attestation` when asked |
| `attestbook-experimental`       | `jwt` + key attestation, or `attestation` | Experimental; the hosted instance lists no configurations for it (2026-11-27)              |

Wallet attestation client auth (`attest_jwt_client_auth`) is optional; anonymous pre-authorized token requests are accepted. The service trusts the last certificate in an attestation's `x5c` chain, so self-signed test attesters work. medusa's key attester is one: a P-256 key with a self-signed certificate, created once per wallet (`packages/core/src/keys/key-attestation.ts`). capture-wallet records `checks.key_attestation_verified: true` for it.

With the `attestation` proof type (core `proofType: 'attestation'`, CLI `--proof-type attestation`, the web wallet's **Advanced** panel) medusa sends the key attestation alone in `proofs.attestation`, its `nonce` the `c_nonce` from the nonce endpoint. capture-wallet's session (`GET /sessions/<id>`) then records `checks.proof_attestation_present: true`, `proof_jwt_present: false`, `key_attestation_verified: true` and `nonce_verified: true`; with `evidence_mode: "full"`, `raw.credential_request_proofs.attestation` holds the attestation as received.

## Automatic per-issuer suite

The per-issuer suite (`packages/core/test/issuers-*.e2e.test.ts`, see [File layout](#file-layout)) discovers what to test instead of hardcoding it:

1. `GET /issuers` lists the issuers. Each entry carries `credential_configuration_ids` and its metadata URLs.
2. The issuer metadata gives each configuration's format and proof types. The authorization server's `grant_types_supported` gives the flows (`pre_authorized_code`, `authorization_code`).
3. Each issuer × configuration × flow becomes its own test. It creates a session with `POST /sessions`, runs the deeplink through medusa core (`receivePreAuthorized`, or `receiveWithAuthorization` for the authorization code flow), then asserts:
   - what medusa stored: format and type (`vct` / `doctype`)
   - the session status `credential_issued`
   - the last Credo issuer state `Completed`
   - the exchange medusa logged: `succeeded`, naming the stored credential, with messages in its `offer`, `federation`, `authorization` and `issuance` steps
   - the issuer's federation trust (`exchange.issuerTrust`, see Federation below): `trusted via https://federation.credimi.io` with the three-statement chain and matching metadata for an issuer the anchor lists, `unknown` for any other
   - the notification, when the issuer metadata has a `notification_endpoint` (every capture-wallet issuer does): one request to it in the exchange's `notification` step, with no error, and the session's `notifications` holding one `credential_accepted` report for the configuration

On each representative configuration (see Session options), on the Node.js and the browser platform, the suite also receives twice and deletes each credential right away, within the access token's 10 minutes: a plain delete must leave capture-wallet with `credential_accepted` only and no exchange; a delete with `notifyIssuer` must leave one `notification` exchange that succeeded, and the session's `notifications` with `credential_accepted` then `credential_deleted`. The CLI e2e tests do the same through `credentials delete` with and without `--notify-issuer`.

`unsupportedReason` in `packages/core/test/support/issuer-matrix.ts` decides from the metadata which combinations medusa cannot run yet. Those are reported as skipped, with the reason in the test name. The skip list doubles as the backlog:

```sh
CAPTURE_WALLET_URL=https://test-issuer-verifier.credimi.io pnpm vitest run --project e2e --reporter=verbose packages/core
# ✓ … urn:eu.europa.ec.eudi:pid:1.sd-jwt.key-attestation-required via pre_authorized_code
# ✓ … urn:eu.europa.ec.eudi:pid:1.sd-jwt.key-attestation-required via authorization_code
```

Both flows run every configuration the rules accept: no format, proof type or algorithm rule depends on the flow today. A configuration needs the proof type medusa sends by default (`jwt`, or `attestation` when it offers only that) with ES256. Each case asserts what capture-wallet checked of the proof (`checks.proof_jwt_present`, or `checks.proof_attestation_present` and `nonce_verified`).

The **attestation proof type** block runs every runnable combination that also offers `attestation` with ES256 once more, with `proofType: 'attestation'`, over its flow: today the six `eu-pid-device-bound` configurations and the `attestbook-experimental` ones, over both flows. The CLI suite (`packages/cli/test/receive.e2e.test.ts`) sends `--proof-type attestation` over the pre-authorized flow and across `--start`/`--complete`, and checks that a configuration offering only `jwt` is refused; the web suite sends it from the **Advanced** panel in Chromium, through the proxy, with the key attester on WebCrypto. A new issuer or configuration on capture-wallet is covered with no test changes. When medusa gains a capability, relax the matching rule in `unsupportedReason` and its unit test, and the suite starts running those combinations.

`attestbook-experimental` now lists configurations. Its French mobile driving licence (`urn:attestbook:french-mobile-driving-licence:mso_mdoc`) fails over both flows (2026-12-04): Credo refuses the mdoc because its `issuing_country` (FR) does not match the issuer certificate's `countryName` (IT). That is an issuer defect medusa is right to refuse.

### Session options

capture-wallet's start page has an "Advanced" section: `POST /sessions` options that change what the wallet receives without changing the credential configuration. The suite runs them on one representative configuration per format, the first runnable pre-authorized PID (SD-JWT VC `urn:eudi:pid:1`, mdoc `eu.europa.ec.eudi.pid.1`), instead of on every configuration. The variants live in `packages/core/test/support/session-variants.ts`:

| Option                                   | Values run                                                                                                                          | Asserted                                                                |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `credential_offer_mode` × `offer_scheme` | by value and by reference × `openid-credential-offer://`, `eu-eaa-offer://`, `haip-vci://` (the by-value default is the base suite) | the deeplink scheme, then the base assertions                           |
| `digest_algorithm` (SD-JWT VC only)      | `sha-384`, `sha-512`                                                                                                                | base assertions                                                         |
| `fixture_id`                             | all 9 PID fixtures                                                                                                                  | the claim each fixture changes (e.g. `ROSSI`, `München`, `["FR","DE"]`) |
| `document_number`                        | `MEDUSA-42`                                                                                                                         | the stored `document_number`                                            |
| `evidence_mode`                          | `full`                                                                                                                              | base assertions; the session page shows unredacted evidence             |

`status_list_enabled` and `status_reference` are not run by the per-issuer suite; see Token Status List below.

### Token Status List

With `status_list_enabled: true` capture-wallet allocates an entry of a status list at its Status List Service (`https://tsl.credimi.io` for the hosted instance) for each credential and puts the reference in it (`status.status_list`, `uri` and `idx`); `GET /sessions/<id>` lists them in `status_list_references`. The service signs its lists with a self-signed certificate of its own (`CN=Mock EUDI Status List`), not the issuer's chain, so medusa reports `signerLinkedToIssuer: false` and the CLI warns. It answers `application/statuslist+jwt` or `application/statuslist+cwt` by `Accept` (a JWT when there is none), with `Cache-Control: max-age` and an `ETag`; medusa always asks afresh (`cache: 'no-store'`), for a JWT for an SD-JWT VC and a CWT for an mdoc. Both formats carry `aggregation_uri` `https://tsl.credimi.io/token_status_list/aggregation`, a Status List Aggregation (`application/json`, `status_lists`) listing every list of the service; capture-wallet's issuer and authorization server metadata advertise no `status_list_aggregation_endpoint`, so that path is covered by unit tests only (`packages/core/test/status.test.ts`).

`POST /sessions/<id>/status` with `{ "status": "revoked" }` sets every reference the session allocated to `1` (INVALID) at the service, for a test to revoke after medusa stored the credential (`revokeSession` in the support module). It is test-only: the deployment must set `FCAF_SCENARIOS_ENABLED`, which the hosted instance does; each call is recorded in `status_list_updates`.

`packages/cli/test/receive.e2e.test.ts` receives a PID with `status_list_enabled`, once as SD-JWT VC and once as mdoc, checked on receipt (`statusOnReceipt` VALID, no warning, the issuance log holding a `status` step between `issuance` and `storage`), checks it (`credentials status --aggregation`, VALID, signer not linked, the aggregation listing its list, a JWT list signed with `x5c` for the SD-JWT VC, a CWT list signed with `x5chain` for the mdoc), revokes it, and checks it again: INVALID, which only a fresh fetch shows, a warning while the credential stays stored; checked once more with `--strict`, it fails with `StrictModeError` (`status.not_valid`) and the log holds the failed `status` exchange. Receiving the mdoc used to fail (Credo checked its list on receipt against the issuer's root; see `docs/architecture.md`, Token Status List). With `--strict` the suite receives a VALID status-enabled mdoc (the `status` step asks for a CWT, with no error) and is told `credential_accepted`. An SD-JWT VC with `status_reference: "negative_index"` (an `idx` of -1, which the draft forbids) is stored with a `warning: status:` line and `credential_accepted` by default, and refused with `--strict`: `StrictModeError` (`status.reference_malformed`), nothing stored, capture-wallet hears `credential_failure`. A credential revoked before it is received cannot be produced (capture-wallet allocates the reference at issuance, and revoking first answers `status_list_references_not_allocated`), so a revoked credential on receipt, warned about or refused, is covered by unit tests only. The web suite checks on receipt, then on demand before and after the revocation, and once with **Strict mode** on. Not run: the other malformed `status_reference` values.

### Encryption

Every capture-wallet issuer advertises `credential_request_encryption` (a P-256 `ECDH-ES` key) and `credential_response_encryption` (`ECDH-ES`, `A256GCM`), both optional. The suite's `encryption` block receives each representative configuration with `encrypt` over both flows, and the browser platform block once per format. Beyond the base assertions it checks the credential message in medusa's log (request `application/jwt` whose `plaintext` carries `credential_response_encryption`, response a five-part JWE whose `plaintext` holds the credential) and what capture-wallet saw, from `GET /sessions/<id>/requests` (`getSessionRequests`): a credential request with content type `application/jwt`, its body decrypted with `credential_response_encryption`, answered 200 with `application/jwt`. The CLI suite runs `receive --encrypt` and `receive --start --encrypt` then `--complete`; the web smoke test turns on the switch under **Advanced**.

### Credential identifiers

capture-wallet accepts `authorization_details` at PAR and at the token endpoint, and its token response then grants `credential_identifiers`. The suite's `credential identifiers` block receives each representative configuration with `authorizationDetails` over both flows. Beyond the base assertions it checks medusa's log (`authorization_details` naming the configuration in the PAR form body for the authorization code flow, in the token form body for the pre-authorized one; the token response granting one `credential_identifier` for it) and, from `GET /sessions/<id>/requests`, that capture-wallet received a single credential request carrying that `credential_identifier` and no `credential_configuration_id`. The CLI suite runs `receive --authorization-details` and `receive --start --authorization-details` then `--complete`; the web smoke test turns on the switch under **Advanced**.

### Federation

Every capture-wallet issuer publishes an OpenID Federation Entity Configuration at `<credential_issuer>/.well-known/openid-federation` (`application/entity-statement+jwt`), with its credential issuer and authorization server metadata and `authority_hints: ["https://federation.credimi.io"]`. The anchor exposes `federation_fetch_endpoint` (`https://federation.credimi.io/federation_fetch?sub=<issuer>`) and `federation_list_endpoint` (`/federation_list`). Naming the anchor is not membership: on 2026-12-09 the anchor lists `eu-pid-device-bound` and `attestbook-experimental` (and two `beta-capture-wallet` issuers) and answers 404 `not_found` for `eu-pid-jwt-proof-only` and `eu-pid-jwt-key-attestation`, which medusa therefore reports as `not in a known federation`.

core trusts no anchor of its own, so the suite opens its wallets with the frontends' default, the `federation` section of `packages/config/defaults.json` (`https://federation.credimi.io`). It takes the anchor's `federation_list` as its oracle (`listFederationMembers`): a listed issuer must come out `trusted via https://federation.credimi.io`, with the chain issuer → anchor's statement about it → anchor, and `metadata.matches` (the Entity Configuration repeats the well-known metadata, plus a `jwks`); any other issuer must come out `unknown`, and is still received from. These checks live in `support/issuer-suite.ts` (`federationMembers`, and `receivesAndStores`, which every receiving test of the suite goes through), so every file that receives checks the issuer's trust. A guard test in `issuers-pre-authorized-code.e2e.test.ts` fails if no capture-wallet issuer is listed, so the trusted path cannot go unexercised. The browser platform block checks the same through IndexedDB. The CLI suite expects stderr to hold only the `trust:` line, and `trusted via https://federation.credimi.io` exactly for `eu-pid-device-bound`, with its `federation` step in `exchanges show` and the line repeated by `--complete` after `--start`; it also fetches the anchor's keys with `trust-anchor fetch` (they must equal the default's pin), receives with them pinned through `--trust-anchor` and through a config file in `MEDUSA_WALLET_CONFIG` (trusted both times), and with `--no-federation` (no `trust:` line, no `federation` step). The web smoke test pins the anchor's keys from Settings (**Fetch keys** through the proxy, in place of the default), then receives the `eu-pid-device-bound` offer in Chromium, through the proxy, and expects **Issuer trusted via https://federation.credimi.io** on the receive page and in the log's Federation trust step. Unit tests (`packages/core/test/federation.test.ts`) use a fake federation (`test/support/fake-federation.ts`): fresh P-256 keys, statements signed on request, for trusted chains (direct, through an intermediate, the anchor itself) and each way a chain fails.

### Misbehaving issuer

capture-wallet's test-only (FCAF) options make the issuer misbehave on purpose: `offer_mutation` edits the by-value offer with JSON Pointers, and `issuance_response_scenario.par` and `.credential` replace the PAR and Credential Endpoint responses. The hosted instance enables them. `packages/core/test/support/negative-scenarios.ts` lists the cases, run on the representative configurations. Each asserts that:

- medusa throws the expected typed error (`OfferResolutionError`, `IssuanceError`, `TxCodeRequiredError`), at the expected step: resolving the offer, or receiving with it
- `IssuanceError.response` carries the issuer's error body where it sent one (e.g. `{ "error": "invalid_grant" }`)
- nothing is stored
- the wallet logged one `failed` exchange carrying that error, with the messages sent before the failure (none when a by-value offer does not parse)
- capture-wallet logged `issuance_response_scenario_applied`, for response scenarios

The cases cover offers without `credential_issuer`, `credential_configuration_ids` or grants, with no or undefined configurations, from an issuer without metadata, with a wrong pre-authorized code or an added `tx_code`, and credential responses that are an error, a server error, not JSON, missing or empty `credentials`, an unparseable credential (both formats), or deferred (202 with `transaction_id`). Over the authorization code flow they cover offers without that grant or with a wrong `issuer_state`, and PAR responses that are an error, a server error, not JSON, or missing `request_uri`.

### File layout

The suite is split into files so Vitest runs them in parallel, one process each (the `forks` pool), at most four at a time (`maxWorkers` of the `e2e` project in `vitest.config.ts`). Every file declares the same `capture-wallet issuers` describe, so test names read as they did in one file. The shared part lives in `packages/core/test/support/issuer-suite.ts`: the discovered combinations and representatives, the Credimi federation's members, `useNodeWallet` (a fresh wallet in its own temporary directory per test) and the flows each test runs. Each test creates its own capture-wallet session, so no state crosses files.

| File (`packages/core/test/`)                 | Block                                                                                          |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `issuers-pre-authorized-code.e2e.test.ts`    | per-issuer combinations over `pre_authorized_code`; guards: runnable cases, federation members |
| `issuers-authorization-code.e2e.test.ts`     | per-issuer combinations over `authorization_code`                                              |
| `issuers-attestation-proof-type.e2e.test.ts` | attestation proof type                                                                         |
| `issuers-session-options-sd-jwt.e2e.test.ts` | session options on the SD-JWT VC representative                                                |
| `issuers-session-options-mdoc.e2e.test.ts`   | session options on the mdoc representative                                                     |
| `issuers-browser-platform.e2e.test.ts`       | browser platform: receive, delete with notification, encrypted                                 |
| `issuers-deleting-credential.e2e.test.ts`    | deleting a received credential                                                                 |
| `issuers-encryption.e2e.test.ts`             | encryption                                                                                     |
| `issuers-credential-identifiers.e2e.test.ts` | credential identifiers                                                                         |
| `issuers-misbehaving-issuer.e2e.test.ts`     | misbehaving issuer                                                                             |
| `verifiers.e2e.test.ts`                      | verifier: the happy-path matrix, transaction data, redirect, decline, browser platform         |
| `verifiers-misbehaving-verifier.e2e.test.ts` | verifier: FCAF scenarios, refused and reported requests, strict mode, the verifier's answer    |

A run's wall time is set by the slowest files and the four-worker cap. Running in parallel, the files load capture-wallet together and each request slows down, so splitting further gains less than the test count suggests. Uncapped, the worker count follows the machine's cores: on a many-core machine every e2e file hit capture-wallet at once, and it answered with 502 or `server_error` on credential requests, federation results of `invalid` instead of `trusted`, and failed status-list fetches, each test passing alone. Do not raise the cap without several clean full runs. Put a new block in its own file when it would make an existing one the slowest.

## Verifier suite

`packages/core/test/verifiers.e2e.test.ts` presents to capture-wallet's OpenID4VP verifier. It opens one wallet for the file, receives a PID from the `eu-pid-jwt-proof-only` issuer in both formats (`urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof` as `dc+sd-jwt`, `urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof` as `mso_mdoc`), then creates one presentation session per cell, asking for the PID's names and birth date (`SD_JWT_PID_DCQL`, `MDOC_PID_DCQL`), and presents with the default choice. A cell passes when medusa's presentation is accepted (HTTP 200, a succeeded `verification` exchange) and the session reads `status: presentation_validated` with every check `true` (`transaction_data_verified` `null` when the request had none) and no error. Its tests run one at a time.

| Format      | Response mode                    | Delivery                          | Client id prefix                              | Result (hosted, 2026-12-15)                                                                                                                                                               |
| ----------- | -------------------------------- | --------------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| both        | `direct_post`, `direct_post.jwt` | `by_value`                        | `x509_hash`                                   | pass                                                                                                                                                                                      |
| both        | `direct_post`, `direct_post.jwt` | `by_value`                        | `decentralized_identifier`                    | pass                                                                                                                                                                                      |
| both        | `direct_post`, `direct_post.jwt` | `by_reference`, `get`             | `x509_hash`                                   | pass                                                                                                                                                                                      |
| both        | `direct_post`, `direct_post.jwt` | `by_reference`, `get`             | `decentralized_identifier`                    | pass                                                                                                                                                                                      |
| both        | `direct_post`, `direct_post.jwt` | `by_value`, `by_reference`, `get` | `x509_san_dns`                                | fails on the verifier's side: creating the session answers HTTP 500, the hosted certificate has no dNSName SAN                                                                            |
| both        | `direct_post`, `direct_post.jwt` | `plain`                           | `redirect_uri`                                | pass                                                                                                                                                                                      |
| `dc+sd-jwt` | `direct_post`, `direct_post.jwt` | `by_reference`                    | `x509_hash`, with `transaction_data`          | pass, `transaction_data_verified: true`                                                                                                                                                   |
| `dc+sd-jwt` | `direct_post`, `direct_post.jwt` | `by_reference`                    | `x509_hash`, with `redirect_uri`              | pass: `PresentationResult.redirectUri` is the session's; the test follows it and the session counts one visit                                                                             |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_reference`                    | `x509_hash`, with `redirect_uri`              | declined: the verifier answers `{}`, no `redirect_uri` (OpenID4VP 1.0 §8.2)                                                                                                               |
| `dc+sd-jwt` | `direct_post`, `direct_post.jwt` | `by_reference`                    | `x509_hash`, declined                         | pass: the verifier answers 200, records `presentation_invalid` and `access_denied` in `raw.presentation_response_decrypted`                                                               |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_reference`                    | `x509_hash`, no match                         | pass: with `notifyVerifier`, the verifier records `access_denied`                                                                                                                         |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_reference`, `post`            | `x509_hash`                                   | pass (2026-12-14): the Request Object carries back the `wallet_nonce`, client ids match                                                                                                   |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_value`, `by_reference`        | `verifier_attestation`                        | pass, with `trust.verifier_attestation.key_not_in_header` (info) and `.unverifiable` (error): its attestation header names its key by `kid` alone and no key is configured for its issuer |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_reference`                    | `verifier_attestation`, attester keys, strict | pass (2026-12-18): the wallet configured with the attester's JWKS (`<iss>/jwks.json`, the `iss` read from an attestation), strict `trust`: `verifier.trust` `trusted` by its `iss`        |
| `dc+sd-jwt` | `direct_post.jwt`                | `by_reference`                    | `verifier_attestation`, strict                | pass: strict `trust` refuses it (`StrictModeError`), the verifier gets no answer                                                                                                          |

capture-wallet signs its Verifier Attestations with one fixture key and publishes it at `GET /openid4vp/verifier-attestation-issuer/jwks.json`, the attestation's `iss` (`<base>/openid4vp/verifier-attestation-issuer`) followed by `/jwks.json`; configured as a verifier attester (core `verifierAttesters`, CLI config `verifier.attesters`, the web's Settings), it makes its `verifier_attestation` requests verifiable. Without verifier trust anchors, every `x509_hash` cell also reports `trust.verifier.anchors_not_configured`, an error (OpenID4VP 1.0 §5.9.3), so a wallet in strict mode for `trust` refuses them.

A cell `by_reference` asks for `request_uri_method: get` explicitly and checks medusa read it (`requestDelivery`). medusa does not follow a `redirect_uri` itself: it hands it back for the user agent, so the test fetches it, as a browser would, and the session's `redirect_uri_visit_count` reads `1`. `request_uri_method: post` is run in the misbehaving verifier file below, with the behaviours that only apply to it.

On the browser platform (WebCrypto keys, `browserPlatform` over fake-indexeddb, no proxy), the file presents an SD-JWT VC and an mdoc and declines by `direct_post.jwt`, `by_reference`, `x509_hash`: all pass.

`packages/core/test/verifiers-dcql.e2e.test.ts` sends capture-wallet sessions with a `dcql_query` of their own (OpenID4VP 1.0 §6), from a wallet holding two SD-JWT VC PIDs and one mdoc PID of the same issuer: `multiple: true` answered with both SD-JWT VCs, a `credential_sets` option other than the first, the second of two `claim_sets`, each asserted `presentation_validated` with `dcql_query_matched`; a `values` no credential matches, answered with `notifyVerifier` as a decline (the verifier records `access_denied` and no `error_description`); an `etsi_tl` trusted authority, which keeps the credential with a `vp.dcql.trusted_authority_not_checked` warning (then declined); and a `doctype_value` given as an array, which the verifier accepts and medusa reports as `vp.dcql.doctype_value_not_string`. Requests by `scope` are unit-tested only: capture-wallet's sessions always carry a `dcql_query`.

The verifier-side failure is a test of its own that asserts exactly how the verifier fails, so it turns red the day capture-wallet is fixed; then move it back to the passing cells.

- `x509_san_dns`: the hosted verifier certificate has no dNSName SAN, so capture-wallet refuses to create such a session: `POST /openid4vp/sessions` answers `HTTP 400 {"error":"x509_san_dns_requires_dns_san","error_description":"the verifier certificate has no dNSName subject alternative name ..."}` (it answered `HTTP 500 ... there are no SAN-DNS names` from Credo's verifier until December 2026). Against the fake verifier, whose certificate has one, medusa presents under `x509_san_dns` (`packages/core/test/presentation.test.ts`).

Plain `redirect_uri` failed until capture-wallet 2463496: the verifier delivered the request with a nonce of its own while the Credo verification session behind an unsigned request kept the nonce Credo generated, so the session's `checks.errors` read `Verify Error: Invalid Nonce` (SD-JWT VC) and `Unable to verify deviceAuth signature` (mdoc).

### Misbehaving verifier

`packages/core/test/verifiers-misbehaving-verifier.e2e.test.ts` runs every test-only (FCAF) verifier scenario capture-wallet exposes against medusa. `request_mutation` edits the delivered request with JSON Pointers (`request_object`, `request_object_header`, `outer_request`), `request_behavior` changes how it is delivered (signature, signing key, certificate chain, `wallet_nonce`, the `request_uri` answer, Request Object encryption), and `response_scenario` replaces the verifier's answer to the wallet's response; the verifier keeps checking against the request it generated. They need `FCAF_SCENARIOS_ENABLED` on the deployment: the file asks once (`fcafScenariosDisabled`, a session with an empty `response_scenario`) and, when the deployment answers `..._not_enabled`, skips each case that uses a scenario with that answer as the reason, printed in the run's output. The hosted instance enables them. Each case also checks capture-wallet logged the scenario (`vp_request_mutation_applied`, `vp_request_behavior_applied`, `vp_response_scenario_selected`), so a case cannot pass on an unchanged request. Defaults: SD-JWT VC PID, `direct_post.jwt`, `by_reference` (`get`), `x509_hash`. One wallet holds the PID, a second runs strict mode for `presentation`, a third strict mode for `trust`; for the certificate chains, a fourth takes the verifier's own certificate (read from a normal request's `x5c`) as its verifier trust anchor, and a fifth does the same in strict mode for `trust`.

**Refused**: `resolveRequest(uri, { notifyVerifier: true })` fails with `PresentationRequestError` and the code; the exchange is `failed` with that `code`. Told: the error response reached the verifier (200), the session is `presentation_invalid` and its decrypted response carries the code (`walletError`). Not told: no `response_uri` could be read, or no key to encrypt the error response to; `sentErrorResponse.failure` says so and the session holds no wallet response.

| Scenario                                                                                | Code                         | Told |
| --------------------------------------------------------------------------------------- | ---------------------------- | ---- |
| `request_behavior.request_uri_response.status: 500` (its body still the Request Object) | `invalid_request`            | yes  |
| `request_behavior.request_uri_response.body`: not a JWT                                 | `invalid_request_object`     | no   |
| `request_uri_method: PUT` (no FCAF: any string is delivered)                            | `invalid_request_uri_method` | no   |
| `request_object_header` `/typ: jwt`                                                     | `invalid_request_object`     | yes  |
| `request_object` `/exp` in the past                                                     | `invalid_request_object`     | yes  |
| `request_object` without `/response_uri`                                                | `invalid_request`            | no   |
| `request_object` `/response_type: code`                                                 | `unsupported_response_type`  | yes  |
| `request_object` without `/dcql_query`                                                  | `invalid_request`            | yes  |
| `request_object` `/scope` and no `/dcql_query`                                          | `invalid_scope`              | yes  |
| `outer_request` `/client_id` other than the Request Object's                            | `invalid_request`            | yes  |
| `request_object` `/transaction_data` not base64url JSON                                 | `invalid_transaction_data`   | yes  |
| `transaction_data` whose `credential_ids` name no query (no FCAF)                       | `invalid_transaction_data`   | yes  |
| `transaction_data` on an mdoc (no FCAF; `present`, `PresentationError`)                 | `invalid_transaction_data`   | yes  |

Until capture-wallet 5829915 (2026-12-18), `walletAuthorizationResponsePayload` (`src/openid4vp/credo-verifier.ts`) took a decrypted `direct_post.jwt` payload whose text holds exactly two `.` for a JWT and dropped it, answering 400 with no wallet error recorded; it now reads JSON first, and `expectVerifierTold` asserts the acknowledgement (200, the code recorded) for every told case.

**Reported**: `resolveRequest` reports the finding (step `request`, area `presentation` unless the table says `trust`) and `present` sends the presentation all the same, where it can: the session reads what the verifier made of it. A request presented under a client id other than the one capture-wallet generated is `presentation_invalid`: the KB-JWT is bound to the client id as sent. For an `error` finding, the strict wallet for its area refuses with `StrictModeError`, the code `strictErrorCode` maps it to, and tells the verifier, unless the request gives no key to encrypt the Error Response to.

| Scenario                                                                                        | Finding (severity)                                    | Verifier                                                                                   | Strict code                 |
| ----------------------------------------------------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------ | --------------------------- |
| `request_behavior.signature: corrupt`, by reference, by value, under `decentralized_identifier` | `trust.verifier.signature_invalid` (error, `trust`)   | `presentation_validated`                                                                   | `invalid_request_object`    |
| `request_behavior.signing_key: unrelated`, under `x509_hash` and `decentralized_identifier`     | `trust.verifier.signature_invalid` (error, `trust`)   | `presentation_validated`                                                                   | `invalid_request_object`    |
| `/client_id` (both) an `x509_hash` that is not the certificate's                                | `trust.verifier.client_id_mismatch` (error, `trust`)  | `presentation_invalid`                                                                     | `invalid_request`           |
| `/client_id` (both) `verifier_attestation:`, no Verifier Attestation in the `jwt` header        | `trust.verifier_attestation.missing` (error, `trust`) | `presentation_invalid`                                                                     | `invalid_request`           |
| `request_object` without `/client_metadata/jwks` (`direct_post.jwt`)                            | `vp.client_metadata.encryption_key_missing` (error)   | not presented: `present` fails with `PresentationError` (`invalid_request`) before sending | `invalid_request`, not told |
| `request_object` `/aud: https://verifier.invalid`                                               | `vp.request_object.aud_mismatch` (error)              | `presentation_validated`                                                                   | `invalid_request_object`    |
| `request_object` without `/aud`                                                                 | `vp.request_object.aud_missing` (warning)             | `presentation_validated`                                                                   |                             |
| `request_object` without `/iat`                                                                 | `vp.request_object.iat_missing` (warning)             | `presentation_validated`                                                                   |                             |
| `request_object` `/iat` in 2100                                                                 | `vp.request_object.iat_future` (warning)              | `presentation_validated`                                                                   |                             |
| `request_behavior.request_uri_response.content_type: application/jwt`                           | `vp.request_object.content_type` (error)              | `presentation_validated`                                                                   | `invalid_request_object`    |
| `request_object` `/state: not url safe!`                                                        | `vp.request.state_not_url_safe` (error)               | `presentation_invalid`                                                                     | `invalid_request`           |
| `request_object` `/redirect_uri` beside `response_uri`                                          | `vp.request.redirect_uri_with_response_uri` (error)   | `presentation_validated`                                                                   | `invalid_request`           |
| `request_object` `meta.doctype_value` on an SD-JWT VC query                                     | `vp.dcql.meta_not_applicable` (error)                 | `presentation_validated`                                                                   | `invalid_request`           |
| `request_object` response encryption key without `/alg`                                         | `vp.client_metadata.jwk_alg_missing` (error)          | `presentation_validated`                                                                   | `invalid_request`           |
| `transaction_data` of an unknown type (no FCAF)                                                 | `vp.transaction_data.unknown_type` (error)            | `presentation_validated`                                                                   | `invalid_transaction_data`  |

**`request_uri_method: post`**: plain, and with `request_behavior.wallet_nonce` `echo`, `mismatch`, `omit` and `request_object_encryption: none`. medusa POSTs `wallet_metadata`, offering a key to encrypt the Request Object to, and a `wallet_nonce` (capture-wallet's `vp_request_retrieved` reads `wallet_nonce_present: true`), and reports what came back: plain and `echo` answer a Request Object encrypted to that key carrying the nonce (`walletNonce.check: match`, no finding); `mismatch` reports `vp.request_object.wallet_nonce_mismatch` (error), `omit` `vp.request_object.wallet_nonce_missing` (error), and `request_object_encryption: none` a signed-only Request Object with `vp.request_object.not_encrypted` (info). Each presents and is validated.

**Another certificate chain**: `request_behavior.certificate_chain` `unrelated_self_signed`, `untrusted_root`, `incomplete_chain` re-sign the request under a generated chain and recompute the `x509_hash` client id from its leaf. medusa checks a Request Object's chain apart from issuers, against the verifier trust anchors (`verifier-x509.ts`, Verifier trust rules in `STANDARDS.md`), as findings of area `trust`. capture-wallet signs with its leaf alone, so the wallet whose anchor is that certificate reports the verifier's own chain `trusted`, with `trust.verifier.x5c_leaf_is_anchor` (warning: direct trust, no chain to a CA checked), which strict mode for `trust` answers. Each generated chain resolves, `unknown` to that anchor: `unrelated_self_signed` with `trust.verifier.x5c_self_signed_leaf` (warning: a HAIP rule, which the verifier did not declare) and `trust.verifier.untrusted` (warning), `untrusted_root` with `trust.verifier.x5c_includes_anchor` (warning, the self-signed root in `x5c`) and `trust.verifier.untrusted`, `incomplete_chain` with `trust.verifier.x5c_chain_incomplete` (warning). FCAF expects a wallet with a trust list to refuse them: medusa reports them as warnings, so strict mode for `trust` answers all three; a verifier that declares HAIP with `haip-vp://` gets the HAIP report's errors for the first two instead. `with_trust_anchor` (x5c carrying the CA) needs the operator's CA on the deployment, and is skipped with capture-wallet's `verifier_ca_certificate_not_configured` when it has none; where it runs, medusa resolves it, and reports a self-signed CA inside `x5c` as `trust.verifier.x5c_includes_anchor`.

**The verifier's answer** (`response_scenario`): a 400 with an OAuth error body, and a 500, fail `present` with `PresentationError` carrying the answer (`code` the body's `error`), while the session still reads `presentation_validated`; a 200 that is not JSON is accepted with `body: {}` (Credo reads a 2xx body as JSON only); an unknown parameter is kept in `verifierResponse.body`, with `vp.response.no_redirect_uri` (info); a `redirect_uri` the answer adds is handed back; a 400 to a decline fails `decline` with `PresentationError`, the verifier having recorded `access_denied`.

## Writing an e2e test

Create sessions with `createIssuanceSession` (`packages/core/test/support/capture-wallet.ts`). It prints each session's browser page, `capture-wallet session <id>: $CAPTURE_WALLET_URL/ui/sessions/<id>`, under the test name, so any run (local or CI) can be inspected in capture-wallet's UI. Vitest hides output from passing tests when it detects an AI agent (`CLAUDECODE`, `AI_AGENT`); pass `--silent=false` there.

Name it `*.e2e.test.ts`. Assert both sides: what medusa stored (the decoded claims) and what capture-wallet recorded in `/events`. Assert on the session status rather than on log text.
