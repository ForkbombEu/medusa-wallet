# medusa-wallet

A headless EUDI-ARF holder wallet for testing issuers and verifiers.

Testing a credential issuer or verifier normally means a phone, a wallet app, and someone tapping through screens. That is slow, hard to repeat, and hides what went over the wire. medusa is a wallet you drive from a terminal or from code instead: every exchange can be scripted, repeated in CI, and inspected.

Main functionalities:

- a persistent credential store (one SQLite file through Node.js's built-in `node:sqlite`, in clear: it is a test wallet) holding SD-JWT VC (`dc+sd-jwt`) and mdoc (`mso_mdoc`) credentials, decoded into readable claims;
- receiving credentials over OpenID4VCI 1.0: pre-authorized code flow, with or without tx_code, and authorization code flow with PAR, PKCE and DPoP, headless or after a manual login, including issuers that require key attestation, with `jwt` proofs or, on request, the `attestation` proof type, with the credential request and response encrypted on demand (JWE, ECDH-ES), and with `authorization_details` on demand, requesting each `credential_identifier` the token response grants (used also when granted unasked); the issuer's notification endpoint hears whether each credential was stored and, on request, that it was deleted (while the issuance's access token is valid);
- key attestations signed by medusa's own self-signed test attester, by a key and certificate the caller supplies (`keyAttester` in core) or by a real wallet provider given by URL (`walletProviderUrl` in core; the EUDI reference wallet provider by default in the CLI and the web app; `--wallet-provider`, `--no-wallet-provider` or the web's Settings change it), to see how an issuer reacts to each: the holder's public key goes to the provider, the private key never leaves the wallet, a provider that fails fails the issuance, and the exchange log says who signed;
- an issuer assessment before every issuance: when an offer is resolved, medusa fetches the offer, the Credential Issuer Metadata and the Authorization Server Metadata itself and checks them against OpenID4VCI 1.0, RFC 8414 and HAIP 1.0 (`issuer` and `credential_issuer` present and identical, endpoints https, grants, PAR, PKCE `S256`, DPoP, formats and algorithms...), reporting every problem at once as findings (`vci.*`, `haip.vci.*`) where Credo alone would stop at the first; strict mode for issuance refuses an error before any PAR or token request; a grant the server does not advertise is reported and tried anyway, so the server's answer decides, and a token request refused before sending says so;
- credentials that do not verify are kept, not refused: where Credo stops at the first failure and stores nothing, medusa stores a received credential whose signature, `x5c` chain, Disclosures, validity, `typ`, `vct` or mdoc checks fail, that is of another `vct` or `doctype` than the configuration requested, or that is bound to a key the wallet does not hold, as unverified, with a finding for every rule it breaks (`issuance.credential.*`); an imported credential goes through the same checks; one bound to a key the wallet does not hold is never offered to a verifier; strict mode for issuance refuses such a credential and stores nothing; a credential stored before medusa recorded verification reads as not checked;
- issuer trust over OpenID Federation 1.0, report only: on every issuance medusa resolves the issuer's trust chain to a trust anchor whose keys it pins (by default `https://federation.credimi.io`; the trust anchors are a setting), and records `trusted via <anchor>`, `not in a known federation`, `unknown, federation unreachable: <reason>` or `chain invalid: <reason>`, without ever refusing the issuer;
- credential status (IETF Token Status List, draft 16): on every receipt and on demand, for an SD-JWT VC or an mdoc that points at a status list, fetch the list afresh (a JWT for an SD-JWT VC, a CWT for an mdoc), verify it, and report VALID, INVALID (revoked), SUSPENDED or the raw value, every rule the list breaks, who signed the list and whether that is the credential's issuer key, and on request the issuer's Status List Aggregation (the URIs of all its status lists). By default every problem is a warning and the credential is stored; in strict mode for status (`--strict`, config `strict`, the web's Settings switch) medusa refuses as the draft has a relying party refuse: a credential that is not VALID, or whose list breaks a MUST, is not stored and a check of one fails;
- findings instead of failures: everything medusa notices about an issuer, a verifier or a status list (a broken MUST, a SHOULD, a notable fact) is a finding with a stable code (`status.list_expired`, `trust.chain_invalid`, `vp.request.request_uri_post`), a severity (error, warning, info), its area and the spec it cites, always kept in the exchange log, including the OpenID4VP checks Credo skips (Request Object `aud` and `iat`, `state`, `redirect_uri` beside `response_uri`, `transaction_data` types, DCQL claim ids and `meta`, response encryption keys, `vp_formats_supported`); strict mode, off by default and on per area (`status`, `trust`, `issuance`, `presentation`), refuses a flow for an error finding instead;
- an exchange log: every request medusa sends to an issuer or a verifier and every answer, headers and bodies included, kept in the wallet per flow and grouped in steps (offer, federation, authorization, issuance, storage, notification, status; request and presentation for a verifier), also when the flow fails (`wallet.exchanges` in core, `exchanges` in the CLI). A verification also keeps the whole interaction decoded: the Request Object, verifier and trust, `client_metadata` and DCQL query, why each credential matched or not, the presentation sent with its disclosures and key binding, `transaction_data` hashes, the response encryption, any Error Response and its OpenID4VP error code, and the verifier's answer. It is stored in clear inside the wallet, tokens and credentials included;
- a web wallet, a client-only Svelte app: paste an offer and receive it, with the pre-authorized code flow or the authorization code flow (the issuer's login in the same tab, back to `/callback`), browse what was received and read the log of every issuance, failed ones included, in the browser (see [docs/web.md](docs/web.md));
- presenting credentials over OpenID4VP 1.0 with DCQL (`wallet.presentation` in core): resolve a verifier's request (plain, signed by value or by reference, `request_uri_method=post` sending `wallet_metadata`, an encryption key and a `wallet_nonce` it checks comes back; `x509_san_dns`, `x509_hash`, `decentralized_identifier`, `redirect_uri`, `verifier_attestation`, `openid_federation`, or a pre-registered client id), see who asks and whether medusa trusts them, checked apart from issuers (report only: the Request Object signature and the client id binding, the `x5c` chain against optional verifier trust anchors (none configured is an error: §5.9.3 has the wallet validate the chain), or the verifier's client id against a list of trusted client ids (OpenID4VP 1.0 §5.9.3), HAIP's rules on it, the Verifier Attestation, verified with the keys configured for its issuer (its own `x5c` or `jwk` checked too), its own `x5c`, or, as a best effort, the keys its issuer publishes (never trusted), the verifier's OpenID Federation trust chain, each as findings, so a request that fails them is still answered outside strict mode) and which credentials match each query, then present an SD-JWT VC or an mdoc with the claims chosen (the option of each `credential_sets` entry, the claim set, several credentials for a `multiple` query; `trusted_authorities` by `aki` and OpenID Federation; a `scope` mapped to a DCQL query in the settings) (`direct_post` or `direct_post.jwt`, `transaction_data` for SD-JWT VC), or decline with an OpenID4VP error response; on request, a failure is reported to the verifier too;
- inspecting OpenID4VP requests over the W3C Digital Credentials API (`wallet.dcApi` in core): a web page cannot register as a DC API wallet, so medusa takes the request a page passes to `navigator.credentials.get` and the origin, checks and matches it, and builds the `dc_api` or `dc_api.jwt` response bound to the origin for inspection, without sending it; requests medusa does not support (SIOPv2, `response_type` `code`, multi-signed DC API requests) are refused with named errors;
- a HAIP 1.0 report on every presentation request, answered, only inspected or failed to resolve, completed with the answer's own rules on a presentation or decline, report only unless the verifier declared the profile with `haip-vp://` (then a rule not met is an error, which strict mode refuses before presenting): whether the exchange followed the OpenID4VC High Assurance Interoperability Profile's OpenID4VP rules (`response_type` `vp_token` with a `dcql_query`, signed request by `request_uri`, `direct_post.jwt` with ECDH-ES on P-256, `A128GCM` and `A256GCM` offered and an encryption key for that request only, `x509_hash`, an `x5c` without a self-signed leaf or a trust anchor, ES256, holder binding, `trusted_authorities` by `aki`, `dc+sd-jwt`/`mso_mdoc`; a rule that does not apply is left out), kept on the exchange (`profiles.haip`) and as `haip.*` findings; and requests to a verifier's `request_uri` and `response_uri` that say as little as possible about the wallet (no cookies, no `Referer`, an empty `User-Agent` in Node.js);
- automated runs against [capture-wallet](https://test-issuer-verifier.credimi.io), Credimi's test issuer and verifier: the e2e suite discovers every published issuer and credential configuration and tests each one, skipping what medusa does not support yet with the reason.

## Technical specs

- **TypeScript** on Node.js, as a pnpm workspace of five packages:
  - `@medusa-wallet/core`: the wallet domain library. It wraps Credo-TS and exposes medusa's own types. It is platform-neutral: storage and keys come from a platform package.
  - `@medusa-wallet/node`: the Node.js platform, records and keys in one SQLite file through `node:sqlite`, in clear, and keys used through Credo's `node:crypto` key management; no native addon.
  - `@medusa-wallet/browser`: the browser platform, IndexedDB storage and non-extractable WebCrypto keys, with an optional CORS proxy.
  - `@medusa-wallet/cli`: the `medusa-wallet` command, a thin frontend over core.
  - `@medusa-wallet/web`: the web wallet, a static Svelte 5 + Vite app over core and the browser platform, with no backend; its Docker image makes and serves one public test key, the deployment's key attester (`docs/deploy-coolify.md`).
- **[Credo-TS](https://github.com/openwallet-foundation/credo-ts)** 0.8.0-alpha (an exact alpha version, see `SPECS.md`) provides protocols, credential formats and key management; core also uses **`@openid4vc/openid4vp`** 0.11.0, the library under Credo's OpenID4VP holder, to resolve requests and send Authorization Error Responses itself. On Node.js, storage is `node:sqlite` and keys go through `@credo-ts/node`'s `node:crypto` key management; IndexedDB and WebCrypto do in browsers.
- **Svelte 5** and **Vite** for the web wallet, **Shiki** (JSON only, lazy) for its JSON view, **Testing Library** + jsdom for its component tests, **svelte-check** and stylelint for its lint;
- **commander** for the CLI, **esbuild** and Node.js single executable applications (SEA) to ship it as one file, **vitest** for tests, **Biome** for lint and format, **Task** + **mise** for the developer harness.

See [SPECS.md](SPECS.md) for the full specification, [STANDARDS.md](STANDARDS.md) for the standards targeted, and [docs/](docs/) for architecture and testing guides.

## How to run

### Install the CLI

Each release on GitHub ([Releases](https://github.com/ForkbombEu/medusa-wallet/releases)) carries the CLI as one self-contained executable for Linux, `medusa-wallet-linux-x64` and `medusa-wallet-linux-arm64` (Node.js is inside; nothing else to install), with `SHA256SUMS`:

```sh
curl -LO https://github.com/ForkbombEu/medusa-wallet/releases/latest/download/medusa-wallet-linux-x64
chmod +x medusa-wallet-linux-x64
./medusa-wallet-linux-x64 --help
```

Cutting a release: [docs/release.md](docs/release.md).

### From source

Requires [mise](https://mise.jdx.dev), which installs Node.js, pnpm, Task and the GitHub CLI.

```sh
mise install
task install
task run -- --help        # run the CLI from source
task lint && task test    # validate
task build                # emit packages/*/dist and the static web app
task web                  # web wallet dev server on http://localhost:5173
task sea                  # the CLI as one executable, packages/cli/dist/sea/medusa-wallet-<os>-<arch>
```

E2E tests run against capture-wallet; the per-issuer suite tests every issuer × configuration × flow it publishes:

```sh
CAPTURE_WALLET_URL=https://test-issuer-verifier.credimi.io task test:e2e
```

The root `Dockerfile` builds the web wallet into an nginx image (non-root, port 8080, `/healthz`):

```sh
docker build -t medusa-web .
docker run --rm -p 8080:8080 medusa-web   # http://localhost:8080
```

Deploying it on Coolify, and the redirect URI and CORS proxy it depends on: [docs/deploy-coolify.md](docs/deploy-coolify.md).

GitHub Actions (`.github/workflows/ci.yml`) runs lint, the build, unit tests and e2e on every pull request and on every push to `main`; a pull request runs one issuer combination for each distinct behaviour, `main` all of them (`E2E_MATRIX`, see `docs/testing-against-capture-wallet.md`). `.github/workflows/release.yml` builds and publishes the CLI executables when a `vX.Y.Z` tag is pushed (`task release VERSION=x.y.z`), and dry-runs the build on pull requests that touch it.

## Quick GUI guide

The web wallet (`task web`) opens on Home; the top bar leads to Home, Issuance, Verification and Settings. Details and the proxy caveat: [docs/web.md](docs/web.md).

### Home

What the wallet does, **Receive a credential** and **Verify** buttons, and two tabs. **Issuances** lists every issuance, newest first: type, format, issuer, date and status (Succeeded, Failed, Pending, or Received for a credential stored before the wallet kept logs), with **Log** and **Delete** on each row and **Delete all** above the table. A succeeded row opens its credential, a failed one the issuance with its error. **Verifications** lists every presentation and decline, newest first: verifier (its client id), the credentials presented, date and status, with **Log**.

### Receive

Paste an offer deeplink and press **Receive**: the page resolves the offer and receives it in one step, choosing the flow as the CLI does. **Advanced** chooses the proof type: Default (JWT, or Attestation when that is all the issuer offers), JWT or Attestation; its **Encrypt the credential request and response** switch sends the credential request as a JWE and asks for an encrypted answer, and its **Request by credential identifier (authorization_details)** switch names the credentials in `authorization_details` and requests each identifier the issuer grants. A **What the issuer was found with** alert lists what the issuer assessment found in the offer and the issuer's metadata, on the offer review before anything is requested, and beside the error when resolving or receiving fails. Under the result, an alert says whether the issuer is trusted through an OpenID Federation anchor, outside every known federation, or has an invalid chain; it never stops the issuance. An offer that lists several credentials stops after resolving and opens **Advanced** on **Credentials to request**, one switch each, all on: press **Receive** again to request the ones switched on, like the CLI's `--config`. With the pre-authorized code flow, if the offer or the issuer needs a transaction code the page asks for it. An offer with only the authorization code grant takes the tab to the issuer's login, which sends it back to the app's `/callback` page to finish; until then the issuance is Pending. Failures show the error name, its message and, for issuer rejections, the issuer's JSON response, with a link to the exchange log. When the credential was stored but telling the issuer so failed, a warning says why and links to the log.

### Verify

Paste a verifier's OpenID4VP request (`openid4vp://`, `haip-vp://` or https) and press **Resolve**. The page shows the verifier: whether the wallet trusts it, checked against your verifier trust anchors, its federation or your trusted client identifiers (report only), what was found about it and the request, its client id and prefix, the signer and its certificate chain (or who attested it, or its federation entity), the delivery and response mode. Then each credential query, with the credential picked for it (a select when several match) and its claims: the requested ones are always disclosed, every other one has a switch. A request with `credential_sets` shows a **Credential set** select per set (options without a credential disabled, **Leave out** for an optional set); a query with several `claim_sets` a **Claim set** select; a query with `multiple: true` an **Also present** switch per other credential. **Share** presents that choice; **Decline** sends an error response instead, `access_denied` unless **Decline options** picks another code. The result shows the verifier's answer and the `redirect_uri` it returned (not followed), with a link to the exchange log. **Tell the verifier when something fails**, off by default, asks the wallet to send an error response when the request cannot be resolved or answered. A request that cannot be resolved shows its error, a link to the exchange log, and a **What the request was found with** alert with what was found before the failure (the verifier's trust, the Request Object, the DCQL query). The page shows the request's HAIP 1.0 profile report, before any answer and for a request that fails to resolve too, and once answered the exchange's: met or not, how many rules were met, and a row per rule with what happened and the spec it cites (report only).

### Verify: Digital Credentials API

Under the request form, **Advanced: Digital Credentials API (inspect only)** takes the request a verifier page passes to `navigator.credentials.get` and that page's origin; **Inspect** shows the `dc_api` or `dc_api.jwt` response the wallet would return, bound to the origin, and the findings, without sending anything (a web page cannot be a DC API wallet).

### Credential

One view in four columns: the compact claims table, the colour-coded encoded SD-JWT or mdoc (with a copy button), the issuer-signed part with key binding, and the disclosures, each a card collapsed to its number and claim, an alert when its digest is not matched, and its value on one line, with a chevron to open every detail. Click a claim, a coloured part or a section to light up the others. **See the exchange log** opens the log of the issuance that stored it. **Status**, for a credential that points at a Token Status List, shows the list and the index; **Check status** fetches the list afresh and shows Valid, Invalid (revoked), Suspended or the raw value, who signed the list, and a warning when that is not the issuer's key, with a link to the check's log, and what the check on receipt found. A credential with no list, or a malformed reference, can be checked too: the page says No status established and why; in strict mode for credential status, a check of a credential that is not Valid fails. Nothing is ever deleted. **Delete** asks for confirmation in place and also deletes that log; with **Tell the issuer** turned on, the issuer is told too, while the access token of the issuance is still valid, else a warning says why.

### Exchange log

Every request the wallet sent and every answer, in steps (offer and metadata, federation trust, authorization, issuance, storage, notification; a status check has a single status list step; a verification has the presentation request and the presentation), each with its timing; the federation trust step also says what the issuer's trust chain came to. A verification also shows it decoded: the Request Object, the verifier's certificates, `client_metadata`, the DCQL query and why each credential matched or not, then what was presented (disclosures, key binding, mdoc elements), the `transaction_data` hashes, the response encryption, any Error Response with its error code, and the verifier's answer, with the exchange's HAIP 1.0 profile report under the presentation step (the request step when nothing was answered). A message opens to show its request and response headers and bodies: JSON pretty-printed, forms decoded, tokens as sent, base64 labelled; an encrypted request or response also shows its plaintext. **Download JSON** saves the whole exchange.

### Settings

**Network**: the CORS proxy URL (default `https://it.proxy.credimi.io/`) and **Allow insecure http** for a local capture-wallet. The proxy sees tokens and credentials: use test data only.

**Findings**: **Strict mode**, off by default, the areas it applies to (**Credential status** by default, **Issuer trust**, **Issuance**, **Presentation**), and **Findings shown** (Info, Warning by default, or Error). Off, every finding is reported and the flow goes on; on, an error finding of a chosen area refuses the flow (a credential whose status is not Valid is not stored, a verifier's request breaking a MUST is not answered). Every page that shows findings (receive, verification, credential status, exchange log) lists them with their code and the spec they cite, from the level chosen.

**Request URI POST**: what the wallet sends a verifier that asks for `request_uri_method=post`: `wallet_metadata`, an encryption key in it, and a `wallet_nonce`, all on by default. Turn one off to test how a verifier copes without it. The Verification page and the exchange log show what was sent and whether the `wallet_nonce` came back.

**Presentation**: **Scopes**, the DCQL query the wallet answers a verifier that asks by scope with, as JSON (`{ "<scope>": { "credentials": [ … ] } }`); empty by default, so such a request fails as `invalid_scope`.

**Federation**: your OpenID Federation. **Check issuer trust** turns the report on or off; **Trust anchors** lists the anchors with their pinned keys and thumbprints, by default `https://federation.credimi.io`. Remove an anchor, add one by its entity identifier and JWKS (pasted, or fetched with **Fetch keys** for you to check), or **Restore default**.

**Issuer trust**: the CA certificates you expect issuers to chain to, none by default. Every credential is verified against its own chain and received either way; one whose chain reaches none of them gets a warning. Paste a certificate (PEM or base64 DER) and press **Add certificate**; remove one with **Remove**.

**Verifier trust**: the certificates verifiers are trusted through, apart from issuers, none by default. Paste a CA certificate (PEM or base64 DER) and press **Add certificate**; remove one with **Remove**. **Trusted client identifiers** trusts a verifier by its client id instead (OpenID4VP 1.0 §5.9.3), none by default: type one, prefix included (`x509_hash:…`, `x509_san_dns:…`), and press **Add client id**. **Save** stores it all in this browser.

**Key attestation**: who signs the key attestations some issuers require, the EUDI reference wallet provider by default, Medusa's own self-signed test attester, or this deployment's attester when the site serves one: a test key shared by everyone, whose certificate you can copy or download there to register with a test issuer. The provider in use is sent each new holder public key. Type the URL of another provider and press **Add provider**, then choose it under **Key attestations signed by**. What is wrong with a provider's attestation (a bad signature, an expired certificate, a level the issuer does not accept) shows as warnings on the issuance.

## CLI examples

There is no wallet key: the store is in clear, since this is a test wallet. The wallet lives in `~/.medusa-wallet/wallet.db` unless `MEDUSA_WALLET_DIR` or `--wallet-dir` says otherwise. **Back it up before upgrading** from v1.1.0 or earlier: this version opens it, but the older one is not supported on it afterwards. Full reference: [docs/cli.md](docs/cli.md).

| Function                                          | Example                                                                                                                                 |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| Show help                                         | `task run -- --help`                                                                                                                    |
| Inspect an offer, assess its issuer               | `task run -- offer inspect 'openid-credential-offer://?credential_offer=…'`                                                             |
| Receive credentials (pre-authorized)              | `task run -- receive 'openid-credential-offer://…' --tx-code 123456`                                                                    |
| Receive after logging in                          | `task run -- receive 'openid-credential-offer://…' --manual-login`                                                                      |
| Receive encrypted (JWE)                           | `task run -- receive 'openid-credential-offer://…' --encrypt`                                                                           |
| Request by credential identifier                  | `task run -- receive 'openid-credential-offer://…' --authorization-details`                                                             |
| Log in between two commands                       | `task run -- receive '…' --start`, then `task run -- receive --complete '<redirect URL>'`                                               |
| Send the attestation proof type                   | `task run -- receive 'openid-credential-offer://…' --proof-type attestation`                                                            |
| Attest keys with another wallet provider          | `task run -- --wallet-provider <url> receive '…'`, or `--no-wallet-provider` for medusa's own                                           |
| Inspect a presentation request                    | `task run -- present inspect 'openid4vp://?client_id=…&request_uri=…'`                                                                  |
| Present credentials (OpenID4VP)                   | `task run -- present 'openid4vp://…' --credential pid=<id> --disclose pid=given_name`                                                   |
| Pick a credential set option and claim set        | `task run -- present 'openid4vp://…' --credential-set 0=1 --claim-set pid=1`                                                            |
| Present several credentials for a query           | `task run -- present 'openid4vp://…' --credential pid=<id-1> --credential pid=<id-2>`                                                   |
| Decline a presentation request                    | `task run -- present 'openid4vp://…' --decline --error access_denied`                                                                   |
| Inspect a DC API request (not sent)               | `task run -- present dc-api request.json --origin https://verifier.example`                                                             |
| See the HAIP 1.0 report of a request or an answer | `task run -- present inspect 'openid4vp://…'`, `task run -- present 'openid4vp://…'` (stderr `profile: HAIP 1.0: …`, stdout `profiles`) |
| Trust verifiers through a CA                      | config `"verifier": { "trustAnchors": ["<PEM>"] }`, then `present inspect …`                                                            |
| Trust a verifier by its client id                 | config `"verifier": { …, "trustedClientIds": ["x509_hash:…"] }`                                                                         |
| Fetch a federation anchor's keys                  | `task run -- trust-anchor fetch https://anchor.example > anchor-jwks.json`                                                              |
| Use another federation                            | `task run -- --trust-anchor https://anchor.example=anchor-jwks.json receive '…'`                                                        |
| Skip the issuer trust check                       | `task run -- --no-federation receive '…'`                                                                                               |
| Use a config file                                 | `~/.medusa-wallet/config.json`, or `MEDUSA_WALLET_CONFIG` / `--config-file` to name one                                                 |
| See the issuer's federation trust                 | `task run -- exchanges show <id>` (`issuerTrust`; `receive` prints a `trust:` line too)                                                 |
| List credentials                                  | `task run -- credentials list`                                                                                                          |
| Show claims and the issuance logs                 | `task run -- credentials show <id>`                                                                                                     |
| Check a credential's status                       | `task run -- credentials status <id>`                                                                                                   |
| List the issuer's status lists                    | `task run -- credentials status <id> --aggregation`                                                                                     |
| Strict mode (refuse on error findings)            | `task run -- --strict receive "$OFFER"`                                                                                                 |
| Import a credential (verified, kept)              | `task run -- credentials import < pid.sdjwt`                                                                                            |
| Delete a credential and its logs                  | `task run -- credentials delete <id>`, or every one with `credentials delete --all`                                                     |
| Read the exchange log                             | `task run -- exchanges list`, then `task run -- exchanges show <id>`                                                                    |

Try it against capture-wallet:

```sh
OFFER=$(curl -s -X POST https://test-issuer-verifier.credimi.io/sessions -H 'Content-Type: application/json' \
  -d '{"issuer_configuration_id":"eu-pid-jwt-proof-only","credential_configuration_id":"urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof","flow":"pre_authorized_code"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["deeplink"])')
task run -- receive "$OFFER"
```

## License

[Apache-2.0](LICENSE)
