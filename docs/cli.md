# CLI reference

Binary: `medusa-wallet`. In this repo, run it from source with `task run -- <args>` (or `pnpm medusa <args>`).

## Output contract

- Results go to **stdout** as JSON (`credentials show --raw` prints the raw credential). mdoc byte values are rendered as base64url.
- Errors go to **stderr** as `error: <ErrorName>: <message>`, followed by `(exchanges show <id>)` when an exchange logged the failure; a presentation failure puts its OpenID4VP 1.0 §8.5 error code after the name, `error: <ErrorName> [<code>]: <message>`. Issuer error bodies follow as JSON under `response`; presentation failures add a JSON object with `errorCode`, `response` and `sentErrorResponse` (see Presenting).
- Findings (what medusa noticed about an issuer, a verifier or a status list; see `STANDARDS.md`, Findings and strict mode) go to **stderr**, one line each, `<severity>: <area>: <message> [<code>] (<spec>)`, e.g. `error: status: the Status List Token expired at … [status.list_expired] (draft-ietf-oauth-status-list-16 §8.3)`, for those from the config's `findings.level` up (default `warning`: warnings and errors). A failed `receive` or `offer inspect` prints the findings its failure carries (the issuer assessment's, trust, what the flow found) from the level up before the error line; so does a `present`, `present inspect` or `present dc-api` whose request cannot be resolved (`PresentationRequestError`: what the request was found with before it failed, the verifier's trust, the Request Object, the DCQL query). A finding line never changes the exit code by itself: without strict mode an `error` finding is a report, and the exit code stays `0`. Every finding is in the exchange log whatever the level (`exchanges show <id>`, `findings`).
- Exit codes: `0` success, `1` the operation failed (issuer or verifier rejected, credential not found, ...), `2` usage error (bad arguments, an unreadable config or trust anchor file).

## Configuration

| Setting            | Source                                                                                 | Default                                 |
| ------------------ | -------------------------------------------------------------------------------------- | --------------------------------------- |
| Wallet directory   | `--wallet-dir <dir>` or `MEDUSA_WALLET_DIR`                                            | `~/.medusa-wallet`                      |
| Plain-http issuers | `--insecure-http`                                                                      | off                                     |
| Config file        | `--config-file <file>`, `MEDUSA_WALLET_CONFIG` or `<wallet-dir>/config.json`           | none: `packages/config/defaults.json`   |
| Issuer trust check | `--no-federation` turns it off; config `federation.enabled`                            | on                                      |
| Federation anchors | `--trust-anchor <entity-id>=<jwks-file>`, repeatable; config `federation.trustAnchors` | `https://federation.credimi.io`, pinned |
| Key attester       | `--wallet-provider <url>` / `--no-wallet-provider`; config `keyAttestation`            | the EUDI wallet provider                |
| Findings shown     | config `findings.level` (`info`, `warning` or `error`)                                 | `warning`: warnings and errors          |
| Strict mode        | `--strict` / `--no-strict`; config `strict.enabled`                                    | off: every finding is only reported     |
| Strict areas       | config `strict.areas` (`status`, `trust`, `issuance`, `presentation`)                  | `status`                                |
| `request_uri` POST | config `presentation.requestUriPost` (`walletMetadata`, `walletNonce`, `encryption`)   | all sent                                |

The wallet is a persistent SQLite file, `<wallet-dir>/wallet.db`, created on first use, in clear: there is no wallet key (`MEDUSA_WALLET_KEY` is no longer read). A `wallet.db` made by an earlier medusa, which encrypted it with Askar, is refused with a message to use a new wallet directory; it is not migrated. **Back up `wallet.db` before upgrading** from a medusa built on Credo 0.7.5 (v1.1.0 and earlier): this version opens it as it is, but once it has, the older one is not supported on it. `--version` prints the CLI's version and core's, read at build time. Received credentials are verified against the X.509 chain they present; issuer trust anchors from the config file (`issuer.trustAnchors`) are reported against, never enforced (see `docs/architecture.md`, Trust).

### Config file

The federation, the key attester, the findings shown and strict mode come from three places, the first that decides winning: the flags, then the user config file, then the defaults. The defaults are `packages/config/defaults.json` (`@medusa-wallet/config`), the file the web app starts from too: the Credimi test federation, `https://federation.credimi.io` with its pinned JWKS, checked. The CLI reads at most **one** user config file, the first of:

1. `--config-file <file>`;
2. `MEDUSA_WALLET_CONFIG` (empty counts as unset);
3. `<wallet-dir>/config.json`, when it exists (the wallet directory of `--wallet-dir` or `MEDUSA_WALLET_DIR`).

The file chosen is the only one read: files are never merged with each other, only laid over the defaults. When it reads one, every command that opens the wallet says so on stderr first, `config: <file>`; with the defaults only there is no line. The format is the defaults' own, one shared format for both apps, so the same file can configure the CLI and hold the web app's settings:

```json
{
  "federation": {
    "enabled": true,
    "trustAnchors": [
      {
        "entityId": "https://federation.example",
        "jwks": { "keys": [{ "kty": "EC", "kid": "…", "crv": "P-256", "x": "…", "y": "…" }] }
      }
    ]
  },
  "issuer": {
    "trustAnchors": ["-----BEGIN CERTIFICATE-----\nMIIB…\n-----END CERTIFICATE-----"]
  },
  "verifier": {
    "trustAnchors": ["-----BEGIN CERTIFICATE-----\nMIIB…\n-----END CERTIFICATE-----"],
    "trustedClientIds": ["x509_san_dns:verifier.example"],
    "attesters": [
      {
        "issuer": "https://attester.example",
        "jwks": { "keys": [{ "kty": "EC", "kid": "…", "crv": "P-256", "x": "…", "y": "…" }] }
      }
    ]
  },
  "keyAttestation": {
    "walletProviders": ["https://wallet-provider.example/key-attestation/jwk-set"],
    "walletProvider": "https://wallet-provider.example/key-attestation/jwk-set"
  },
  "web": { "proxyUrl": "https://proxy.example/" },
  "findings": { "level": "warning" },
  "strict": { "enabled": false, "areas": ["status"] },
  "presentation": {
    "requestUriPost": { "walletMetadata": true, "walletNonce": true, "encryption": true },
    "scopes": {
      "pid": { "credentials": [{ "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:1"] } }] }
    }
  }
}
```

- Every section is optional. A section the file gives replaces the default's **as a whole**: a `federation` section with one anchor trusts that anchor only, and nothing of the default federation is kept.
- `federation.trustAnchors` (required in the section): the anchors, each an entity identifier (https; http too with `--insecure-http`) and its public JWKS, EC or RSA keys with a `kid` and no private key. An empty list checks no issuer.
- `federation.enabled` (optional, `true`): `false` skips the check.
- `issuer.trustAnchors` (required in the section; the defaults have none, and a file without the section keeps the defaults'): the issuer X.509 trust anchors, PEM or base64 DER certificates (core `trust: { certificates }`, see `STANDARDS.md`, Issuer X.509 trust anchors). Report only: every received credential is still verified against the chain it presents and stored; one whose chain reaches none of them is a warning on stderr, `warning: trust: … [trust.issuer.x5c_untrusted] (medusa policy)` (`trust.issuer.x5c_missing` without a chain), one that reaches one is `trust.issuer.x5c_trusted` (info). Strict mode never refuses for them. They apply to issuers only: verifiers are checked against `verifier.trustAnchors`. A string that is not a certificate is a usage error.
- `verifier.trustAnchors` (required in the section; the defaults have none, and a file without the section keeps the defaults'): the certificates, PEM or base64 DER, a verifier's Request Object `x5c` chain, or its Verifier Attestation's, must reach to be trusted (core `verifierTrustAnchors`, see `STANDARDS.md`, Verifier trust rules). They apply to verifiers only: issuers are not checked against them. An empty list reports every `x509_*` request's chain as not validated, an error (`trust.verifier.anchors_not_configured`, OpenID4VP 1.0 §5.9.3), so `--strict` with `trust` among the config's `strict.areas` refuses every such request. With anchors, a chain that reaches none of them is an error as well (`trust.verifier.untrusted` for a self-signed root that is no anchor, `trust.verifier.x5c_chain_incomplete` for a chain issued by a CA neither in it nor an anchor, OpenID4VP 1.0 §5.9.3), the verifier `not trusted`, and refused alike; a trusted client id (`verifier.trustedClientIds`) still trusts such a verifier, the chain's error kept. An anchor that is the request's own leaf certificate (pinning) trusts it with a warning, `trust.verifier.x5c_leaf_is_anchor`. A string that is not a certificate is a usage error.
- `verifier.trustedClientIds` (optional, none): the client ids of verifiers trusted by name, prefix included (`x509_hash:<hash>`, `x509_san_dns:<dns name>`, `decentralized_identifier:<did>`, `verifier_attestation:<id>`, `openid_federation:<entity id>`; core `verifierTrustedClientIds`, OpenID4VP 1.0 §5.9.3). A request whose client id is one of them, and which authenticates it (signed, its signature and client id binding verified), is trusted by it, with the info finding `trust.verifier.client_id_trusted`; its other findings stay. So a trusted verifier whose `x5c` chain is not validated against an anchor (none configured, or none reached) still carries that error, and `--strict` with `trust` among the config's `strict.areas` still refuses its request. An `x509_san_dns` or `verifier_attestation` client id, which anyone can put in a certificate or an attestation, counts only when a verifier trust anchor already vouches for the certificate or the attester: otherwise trust is left as the anchors found it, with the warning `trust.verifier.client_id_not_authenticated`. To trust one verifier, list its `x509_hash` client id rather than pinning its certificate as an anchor. A string without one of those prefixes, a `redirect_uri` client id included (such a request cannot be signed), is a usage error.
- `verifier.attesters` (optional, none): the Verifier Attestation issuers trusted by their keys (core `verifierAttesters`, OpenID4VP 1.0 §12), each an `issuer`, compared with the attestation's `iss`, and its public `jwks` (`{ "keys": [ … ] }`, EC, RSA or OKP keys, no private key). An attestation from one of them is verified with those keys (the one its header's `kid` names, else each), whatever its header carries, and the verifier is `trusted via <iss>` when one verifies (`trust.verifier_attestation.trusted`, info); when none does, `trust.verifier_attestation.signature_invalid`, an error. An `x5c` or `jwk` the attestation's header carries as well is checked all the same and its findings added, trust left to the configured keys: the chain's validity and anchors (`trust.verifier_attestation.x5c_*`, `.anchors_not_configured` an info), and whether its key is the configured one (`trust.verifier_attestation.header_key_configured`, info; `.header_key_mismatch`, an error, RFC 7515). An attestation header that names its key by `kid` alone, with no `x5c` or `jwk`, is the info `trust.verifier_attestation.key_not_in_header`: §12 leaves how the key is obtained out of scope. Without keys configured for its issuer, medusa then fetches the attester's own keys at `<iss>/jwks.json`, where capture-wallet publishes them (`--insecure-http` for a plain-http `iss`; the request is in the exchange log): a key that verifies the attestation is the warning `trust.verifier_attestation.key_from_attester`, and the attester stays untrusted (`trust.verifier_attestation.issuer_untrusted`, an error); none that verifies is `.signature_invalid`; a fetch that fails is the info `.key_fetch_failed`, and the attestation cannot be verified (`trust.verifier_attestation.unverifiable`, an error). An entry that is not `{ issuer, jwks }`, a key with private material, or an issuer listed twice is a usage error.
- `keyAttestation.walletProvider` (required in the section): the wallet provider that attests the holder keys (core `walletProviderUrl`), one of `keyAttestation.walletProviders`, or `null` for medusa's own self-signed test attester. `keyAttestation.walletProviders` (optional, none): the URLs of the key attestation endpoints to choose from, https (http too with `--insecure-http`), each once; the CLI uses the chosen one, the web app's Settings list them all. The defaults have one, the EUDI reference wallet provider, in use. A file without the section keeps the defaults', so it uses that provider too. See Key attestations below.
- `web.proxyUrl` (a string): the web app's CORS proxy. The CLI checks it like the rest of the file and otherwise ignores it.
- `findings.level` (`"info"`, `"warning"` or `"error"`, required in the section): the least severe finding printed on stderr. The web app's Settings start from the defaults' value.
- `strict.enabled` (`true` or `false`) and `strict.areas` (an array of `"status"`, `"trust"`, `"issuance"`, `"presentation"`), both required in the section: strict mode, and the areas it applies to (see Strict mode below). The web app's Settings start from the defaults' values.
- `presentation.requestUriPost` (optional; each of `walletMetadata`, `walletNonce`, `encryption` `true` or `false`, default `true`): what `present` sends a `request_uri` with `request_uri_method=post` (OpenID4VP 1.0 §5.10.1): `wallet_metadata`, a fresh `wallet_nonce`, and an ephemeral encryption key in `wallet_metadata.jwks` (only with `walletMetadata`). Turning one off is for negative tests: the request still resolves, with an info finding `vp.request.request_uri_post`. The web app's Settings start from the defaults' values.
- `presentation.scopes` (an object, optional; default `{}`): for an OpenID4VP request that asks by `scope` instead of a `dcql_query` (§5.5), the DCQL query each whole `scope` value maps to. With no query for its scope, the request fails with `PresentationRequestError [invalid_scope]`. A config written before the section existed reads as `{}`.
- `status` was the section of `status.enforce`, folded into strict mode (`"strict": { "enabled": true, "areas": ["status"] }`) before any release; a file that still has it is refused with a usage error that says so.
- Any other key is an error. A named file (flag or environment) that is missing, and any chosen file that cannot be read, is not JSON or is not a config, is a usage error (exit `2`), `error: config <file>: <reason>`, for every command that opens the wallet; a missing `<wallet-dir>/config.json` just means the defaults.

The CLI never writes a config file: put one at `<wallet-dir>/config.json` (by default `~/.medusa-wallet/config.json`) to use it every time.

### Strict mode

medusa reports by default: what it finds is printed and logged, and no flow fails for it. `--strict` (or `"strict": { "enabled": true, … }` in the config file; `--no-strict` turns it off over the config) refuses a flow for an `error` finding of an area in the config's `strict.areas` (default `["status"]`): the command exits `1` with `error: StrictModeError: Strict mode (<areas>) refuses it: <message> [<code>]; … (exchanges show <id>)`, followed by one finding line for each finding it was refused for, whatever the level; stdout stays empty. The flag turns strict mode on or off; which areas it covers is chosen in the config only. Each area refuses along its protocol's failure path: `status` stores nothing and tells the issuer `credential_failure` on receipt, and fails `credentials status`; `trust` refuses an issuer whose federation chain is invalid before any request to it; `issuance` refuses an `error` of the issuer assessment before any PAR or token request, and otherwise stores nothing and tells the issuer `credential_failure`; `presentation` answers nothing, and tells the verifier (an Error Response) only with `--notify-verifier`. Warnings and info never refuse. `--enforce-status` and `--no-enforce-status`, which did this for status alone before any release, are gone: they are usage errors (exit `2`).

```sh
task run -- --strict receive "$OFFER"
```

### Federation flags

The flags decide over any config. `--trust-anchor` gives the anchors: given once or more, its anchors replace the configured ones as a whole, defaults included, so to keep the Credimi federation next to another, give both. Each is an entity identifier and a file holding its public JWKS (`{ "keys": [...] }`, EC or RSA keys with a `kid`, no private key). The check never fetches an anchor's keys, since a fetched key would trust whoever answers: get the JWKS from the federation's operator, or with `trust-anchor fetch` (below), checking its key thumbprints with the operator. Of two anchors with the same entity identifier the last wins. `--no-federation` skips the check: no federation request, no `federation` step, no `trust:` line and no `trust` finding; with `--trust-anchor` it is a usage error. Neither flag has an environment variable. A bad value, an unreadable file or a JWKS that is not one is a usage error (exit `2`).

## Commands

| Command                          | Description                                                                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `offer inspect <offer>`          | Resolve an offer and its issuer metadata and assess the issuer (see Issuer assessment), without requesting anything                               |
| `receive <offer> [options]`      | Run the offer's issuance flow and store every credential returned (see below)                                                                     |
| `receive --complete <url>`       | Finish an authorization begun with `receive <offer> --start` (see below)                                                                          |
| `present inspect <request>`      | Resolve an OpenID4VP request, match it against the wallet and check it against HAIP 1.0, without answering it                                     |
| `present <request> [options]`    | Present credentials to an OpenID4VP verifier (DCQL), or decline its request (see Presenting)                                                      |
| `present dc-api [file] --origin` | Build the response a Digital Credentials API wallet would return for an origin, from a request JSON file or stdin, without sending it (see below) |
| `credentials list`               | List stored credentials (id, format, type, issuer, dates, verification)                                                                           |
| `credentials show <id> [--raw]`  | Show a credential with decoded claims and the exchanges that stored it, or print it as issued                                                     |
| `credentials status <id>`        | Fetch the credential's Token Status List afresh and report its status and the list's signer; `--aggregation` also lists the issuer's status lists |
| `credentials import [file]`      | Verify a compact SD-JWT VC or base64url mdoc from a file or stdin as on receipt, and store it whatever that finds (see below)                     |
| `credentials delete <id>\|--all` | Delete a credential and the logs that stored it, or every credential and issuance log                                                             |
| `exchanges list [--kind <kind>]` | List the exchange log, newest first: status, issuer, offer, credentials, error, message count                                                     |
| `exchanges show <id>`            | Show one exchange with every request and answer, in steps, tokens and credentials in clear                                                        |
| `exchanges delete <id>\|--all`   | Delete one exchange, or all of them; credentials stay in the wallet                                                                               |
| `trust-anchor fetch <entity-id>` | Print the public JWKS of a federation anchor's Entity Configuration, to check and pin                                                             |

Offers are accepted by value or by reference, with the schemes `openid-credential-offer://`, `eu-eaa-offer://` and `haip-vci://`.

## Receiving

`receive` picks the flow from the offer's grants: the pre-authorized code flow when the offer has that grant, otherwise the authorization code flow (PAR, PKCE `S256`, DPoP). Any authorization option below selects the authorization code flow even when the offer has both grants.

| Option                    | Flow               | Effect                                                                                                                     |
| ------------------------- | ------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `--tx-code <code>`        | pre-authorized     | transaction code, when the offer requires one                                                                              |
| `--config <id...>`        | both               | request only these credential configuration ids                                                                            |
| `--proof-type <type>`     | both               | `jwt` or `attestation` (see Proof types below); default `jwt`, or `attestation` when a configuration offers only that      |
| `--encrypt`               | both               | encrypt the credential request and ask for an encrypted credential response (see Encryption below)                         |
| `--authorization-details` | both               | send `authorization_details` and request each `credential_identifier` the issuer grants (see Credential identifiers below) |
| `--manual-login`          | authorization code | print the login URL to stderr, then read the URL the browser was redirected to from stdin                                  |
| `--start`                 | authorization code | print `{ "authorizationUrl": … }` on stdout and keep the session for `--complete`                                          |
| `--complete <url>`        | authorization code | finish the pending `--start` with the URL the browser was redirected to; takes no offer                                    |
| `--redirect-uri <uri>`    | authorization code | OAuth `redirect_uri`, default `https://medusa-wallet.invalid/callback`                                                     |
| `--client-id <id>`        | authorization code | OAuth `client_id`, default `medusa-wallet`                                                                                 |

Without `--manual-login` or `--start`, medusa follows the authorization server's redirects itself and reads the code from the redirect to `redirect_uri`, which it never requests. That works when the server approves without a login, as capture-wallet's does; otherwise `receive` fails with `IssuanceError` and the server's answer, and `--manual-login` or `--start` is the way through. With the default `redirect_uri` the browser ends on an error page, because `.invalid` never resolves: copy the address from the address bar and paste it whole: its `state` must be the one medusa sent. A missing or different one is an `error` finding (`vci.authorization_response.state_missing`, `.state_mismatch`), refused only with strict mode on for `issuance`. Otherwise medusa goes on; when the server supports no PKCE, the finding adds that the credential received may be someone else's.

```sh
task run -- receive "$OFFER" --manual-login
# stderr: Log in at:
#         https://issuer.example/authorize?client_id=medusa-wallet&request_uri=…
#         then paste the URL you were redirected to (https://medusa-wallet.invalid/callback...):
# stdin:  https://medusa-wallet.invalid/callback?iss=…&code=…
```

### Credentials that do not verify

A received credential that does not verify (signature, `x5c` chain, Disclosures, `exp`/`nbf`, `typ`, `vct`, the mdoc's checks), that is of another `vct` or `doctype` than the configuration requested, or that is bound to a key the wallet does not hold, is stored anyway: `receive` exits `0`, the credential on stdout has `"verification": "failed"` and a `verificationReport` with its `findings`, and stderr has one line per rule it breaks, e.g. `error: issuance: the SD-JWT VC signature does not verify with the key of its \`x5c\` leaf certificate [issuance.credential.signature_invalid] (RFC 7515 §5.2)` (`STANDARDS.md`, Received credentials). `credentials list`shows`verification` for each credential (`verified`, `failed`, or `unchecked`for one stored before medusa recorded verification),`credentials show`the whole`verificationReport`. One bound to a key the wallet does not hold is never offered to a verifier that asks for holder binding: `present inspect`lists it under`unmatched`with why. With strict mode on and`issuance`in the config's`strict.areas`, `receive`fails with`StrictModeError`instead, stores nothing and tells the issuer`credential_failure`.

`credentials import` runs the same checks, except the type requested (an import has none), and stores the credential whatever they find: stdout has the summary with its `verification`, stderr one line per finding from the config's level up, as for `receive`, and `credentials show` has the `verificationReport` (`checkedOn: "import"`). No `vct` type metadata and no status list is fetched (an issuer named by a DID is still resolved, as on receipt), and no exchange is logged. A credential bound to a key the wallet holds (one it received before, deleted and imported again) can be presented; one bound to a key it does not hold cannot. With strict mode on for `issuance`, an `error` finding fails the import with `StrictModeError` and nothing is stored; an SD-JWT VC Credo cannot decode fails with `UnsupportedCredentialError`, its findings on stderr first.

### Issuer assessment

Before anything else, resolving an offer assesses the issuer: medusa fetches the offer (by reference), the Credential Issuer Metadata and the Authorization Server Metadata itself, once each (signed issuer metadata twice, see below), and checks them against OpenID4VCI 1.0, RFC 8414 and HAIP 1.0 (see `docs/architecture.md`, Issuer assessment; every code with its severity and section in `STANDARDS.md`). Every problem is a finding of area `issuance` (`vci.offer.*`, `vci.issuer_metadata.*`, `vci.as_metadata.*`, `haip.vci.*`), all of them at once, where Credo alone stops at the first one its parsing meets. `offer inspect` runs it alone: stdout prints the resolved offer with `findings` and `documents` (each URL fetched, its status and content type, or why there is none); stderr sums it up and lists the findings from the level up:

```text
assessment: 2 errors, 1 warning, 1 info, in 2 documents fetched
error: issuance: the Credential Issuer Metadata has no credential_issuer [vci.issuer_metadata.credential_issuer_missing] (OpenID4VCI 1.0 §12.2.4)
error: issuance: https://issuer.example: the Authorization Server Metadata has no issuer [vci.as_metadata.issuer_missing] (RFC 8414 §2)
warning: issuance: https://issuer.example has no dpop_signing_alg_values_supported [haip.vci.dpop_missing] (OpenID4VC HAIP 1.0 §4)
```

Signed Credential Issuer Metadata (`application/jwt`, OpenID4VCI 1.0 §12.2.3) is verified by medusa itself: medusa asks for it (`Accept: application/jwt, application/json`), checks its header and claims and its signature (the key from `x5c`, a DID `kid`, or `jwk`; `trust_chain` and a bare `kid` are not resolved), then asks the same URL for `application/json` and compares the two. `documents` lists both requests, each with the `accept` it sent. A bad signature or a broken rule is an `error` finding (`vci.issuer_metadata.signed_signature_invalid`, `signed_x5c_invalid`, `signed_invalid`), a key medusa cannot establish a `warning` (`signed_key_unresolved`), a difference between the two forms a `warning` (`signed_mismatch`), or an `error` when the signed form lacks a parameter (`signed_parameter_missing`). The flow then goes on with the unsigned metadata (or, when the issuer serves none, `unsigned_unavailable`, with the signed claims, unverified), and `vci.issuer_metadata.signed_rejected` says so (`info`; a `warning` when the unverified claims are used); `--strict` with `issuance` refuses it for the error findings. Signed metadata that verifies is used as is; `offer inspect` then reports `vci.issuer_metadata.signed` and `signed_verified`, both `info`, so stderr shows only the summary line at the default level. Every code is in `STANDARDS.md`.

When Credo cannot resolve the offer (as for both errors above), the command still fails with `OfferResolutionError` and exit `1`, the findings printed before it. `receive` prints them with the rest of the issuance's findings, after a success or before a failure. HAIP findings are errors for a `haip-vci://` offer, warnings otherwise. With `--strict` and `issuance` among the config's `strict.areas`, an `error` finding refuses `receive` and `receive --start` with `StrictModeError` before any PAR or token request (`receive --complete` checks again before the token request); `offer inspect` never refuses.

```sh
task run -- offer inspect "$OFFER"
```

### Proof types

Each credential request proves the holder key with one of the proof types the configuration lists in `proof_types_supported`. `--proof-type jwt` sends a JWT signed by the holder key, carrying a key attestation in its `key_attestation` header when the issuer requires one. `--proof-type attestation` sends the key attestation alone (`proofs.attestation`), carrying the issuer's `c_nonce` as `nonce`. Without the option medusa sends `jwt`, or `attestation` to a configuration that offers only that. A proof type a requested configuration does not offer with ES256 exits with `1` and `IssuanceError` before the token request; with `--start` before the login, and `--complete` sends what `--start` was given. `exchanges show` prints the credential request with its proof.

```sh
task run -- receive "$OFFER" --proof-type attestation
```

### Key attestations

An issuer that requires key attestations, or that is sent the `attestation` proof type, gets a `key-attestation+jwt` for the new holder key. By default a real wallet provider signs it, the EUDI reference one at `https://wallet-provider.eudiw.dev/key-attestation/jwk-set`; `--wallet-provider <url>` names another with the same interface, whether or not the config lists it, and `--no-wallet-provider` has medusa's own self-signed test attester sign, with no request to anyone. With `--start` and `--complete` the attestation is asked for by `--complete`, so give the flag there.

**The provider is sent the holder's public key**, a new one for each credential, and the issuer's `c_nonce` for an `attestation` proof; nothing else (see `STANDARDS.md`). A provider that cannot be reached, answers an error or gives anything but the attestation asked for fails the command with exit code `1`, `error: IssuanceError: The wallet provider <url> gave no usable key attestation: <reason>`, followed by its answer as `response`; medusa never signs in its place. An attestation that is the one asked for but breaks a rule (a signature that does not verify, an expired certificate, a level the issuer does not accept) is sent all the same, with a `warning` for each on stderr (`vci.key_attestation.*`). `exchanges show` prints who signed each attestation and what it claims in `keyAttestations`, and the request to the provider in the `issuance` step.

```sh
task run -- --no-wallet-provider receive "$OFFER"
task run -- --wallet-provider https://wallet-provider.example/key-attestation/jwk-set receive "$OFFER"
```

### Logging in between two commands

`--start` and `--complete` split the login over two invocations, for scripts or a login that takes a while:

```sh
task run -- receive "$OFFER" --start          # stdout: { "authorizationUrl": "https://issuer.example/authorize?…" }
# log in at authorizationUrl, copy the address the browser lands on
task run -- receive --complete 'https://medusa-wallet.invalid/callback?iss=…&code=…&state=…'   # stdout: the credentials
```

### Issuer trust

Every `receive` resolves the issuer's OpenID Federation trust chain first (see `docs/architecture.md`, Issuer trust) and reports it on stderr, report only: it never fails the command nor changes stdout. `receive`, `receive --start` and `receive --complete` print one line naming the exchange that holds the chain and the federation requests:

```text
trust: trusted via https://federation.credimi.io (exchanges show <id>)
trust: not in a known federation: https://federation.credimi.io has no Subordinate Statement about https://… (HTTP 404) (exchanges show <id>)
trust: unknown, federation unreachable: could not fetch https://federation.credimi.io/federation_fetch?sub=…: HTTP 502 Bad Gateway (exchanges show <id>)
trust: chain invalid: the statement of https://federation.credimi.io about https://… expired at … (exchanges show <id>)
```

The result is also a finding of area `trust`, printed after the line from the level up: `trust.trusted` (info), `trust.not_in_federation` (warning), `trust.chain_invalid` (error), and for a trusted chain whose `openid_credential_issuer` metadata gives another value for a parameter medusa used `trust.metadata_mismatch` (warning: `the issuer metadata differs from the federation's in <parameters>`), and `trust.metadata_policy_applied` (info) when the chain's `metadata_policy` was applied to that metadata first. A policy that fails makes the chain invalid (`trust: chain invalid: the federation's metadata policy fails: <reason>`), its differences then compared without the policy. With `--strict` and `trust` among the config's `strict.areas`, an invalid chain fails the receive with `StrictModeError` before any request to the issuer. A receive that fails prints its error instead; its exchange still holds the result. With `--no-federation` there is no check, no line and no finding.

`trust-anchor fetch <entity-id>` gets an anchor's keys to pin. It fetches `<entity-id>/.well-known/openid-federation` directly (with `--insecure-http`, an http entity identifier too), checks it as a chain's statement (`typ`, `iss` = `sub` = the entity identifier, `iat`, `exp`, a `jwks` of EC or RSA public keys) signed by one of its own keys, and prints that JWKS on stdout, ready for `--trust-anchor`. It needs no wallet. stderr lists each key's RFC 7638 SHA-256 thumbprint and the statement's times: anyone could have answered, so compare the thumbprints with the federation's operator before pinning. A failure is `TrustAnchorError` (exit `1`).

```sh
medusa-wallet trust-anchor fetch https://federation.example > anchor-jwks.json
medusa-wallet --trust-anchor https://federation.example=anchor-jwks.json receive '…'
```

When the issuer has a notification endpoint, `receive` and `receive --complete` tell it each credential was stored (`credential_accepted`; see `docs/architecture.md`, Notification). A notification that fails does not fail the command: the credentials are stored, stdout prints them, the exit code is `0`, and stderr says `warning: issuance: the issuer was not notified (credential_accepted): <message> [issuance.notification_failed] (OpenID4VCI 1.0 §11)`; the issuance exchange's `notification` step holds the request and the answer.

`--start` keeps one pending authorization, `<wallet-dir>/pending-authorization.json` (mode 0600). A second `--start` replaces it, with a warning on stderr. `--complete` takes `--redirect-uri`, `--client-id`, `--config`, `--proof-type`, `--encrypt` and `--authorization-details` from it, so they go with `--start`. A URL that is not a redirect to the session's `redirect_uri` is a usage error and leaves the session pending; any other outcome spends the code and deletes the file. `--manual-login` cannot be combined with `--start` or `--complete`, nor `--tx-code` with either.

The file holds what `AuthorizationSession` holds: the PKCE code verifier, useful only with this session's code and only until the token request; the DPoP public key, whose private key stays in the wallet store; the `client_id`, `redirect_uri` and the resolved offer. Nothing in it can obtain a credential without the wallet file.

### Encryption

`--encrypt` sends the credential request as a JWE and asks the issuer to encrypt the credential response (OpenID4VCI 1.0 §10): ECDH-ES on P-256, with `A256GCM` or `A128GCM`, no compression. The request is encrypted to the first P-256 `ECDH-ES` key with a `kid` in the issuer's `credential_request_encryption.jwks`; the response to a fresh P-256 key medusa makes for each credential request. It fails with `IssuanceError`, before sending the credential request, when the issuer does not advertise both `credential_request_encryption` and `credential_response_encryption`, or supports none of these algorithms, and after it when the response cannot be decrypted. An issuer that answers in clear, or encrypts with another `enc` or `kid`, gets an `error` finding (`vci.credential_response.*`) and the credential is stored all the same; `--strict` with area `issuance` refuses it instead, storing nothing. Without `--encrypt` the credential request goes in clear, unless the issuer sets `encryption_required`: then medusa encrypts what the issuer requires, a required response along with the request.

```sh
task run -- receive "$OFFER" --encrypt
```

### Credential identifiers

`--authorization-details` names the requested configurations (`--config`, or every offered one) as `authorization_details` of type `openid_credential` (OpenID4VCI 1.0 §5.1.1): in the PAR request of the authorization code flow, with `--start` too, or in the token request of the pre-authorized flow. The token response then grants `credential_identifiers` per configuration, and medusa sends one credential request per identifier, carrying `credential_identifier` and no `credential_configuration_id` (§8.2), and stores every credential. When the token response grants none for a requested configuration, `receive` exits with `1` and `IssuanceError` before any credential request. Without the option, medusa still uses identifiers an issuer grants unasked, as §8.2 requires. `exchanges show` prints `authorization_details` in the PAR or token form body, `credential_identifiers` in the token response and `credential_identifier` in each credential request.

```sh
task run -- receive "$OFFER" --authorization-details
```

## Presenting

`present` answers an OpenID4VP 1.0 authorization request with DCQL (see `docs/architecture.md`, Presentation): a URI of any scheme (`openid4vp://`, `haip-vp://`, `https://`...), plain, with a signed Request Object by value, or by reference. It never asks anything: without options it presents, for each query the request needs, the first credential that satisfies it (the most recently stored) with the fewest claims a claim set allows. `present inspect <request>` stops before answering and prints what `present` would work from, the resolved request: the verifier, the response mode and delivery, the queries, `matches` (each query's candidate credentials with `disclosedPaths`, the claims each would disclose by default), `unmatched` (with why), `transactionData`, `findings` and the request as resolved (`raw`).

Both print to stderr first who the verifier is, as the request identifies it (with `verifier_attestation`, who attested it and, when medusa had it apart from the header, the attester key the attestation verifies with: `key <kid> configured`, or `key <kid> fetched from <iss>/jwks.json`, which never makes it trusted; with `openid_federation`, its entity and key), and whether medusa trusts whoever signed it, checked apart from issuers (`verifier.trustAnchors` in the config file for `x5c` chains and Verifier Attestations, `verifier.attesters` for Verifier Attestations by their issuer's keys, the federation's anchors for `openid_federation`, `verifier.trustedClientIds` for any of them by its client id, `trusted via its client id`), report only; then one line per finding of the request from the level up: what the request does against OpenID4VP 1.0 (area `presentation`), and what medusa found about its signer (area `trust`, `STANDARDS.md`, Verifier trust rules: a self-signed leaf, a trust anchor inside the `x5c`, a broken, expired or incomplete chain, an untrusted root, the Verifier Attestation's checks, the verifier's federation trust chain):

```text
verifier: x509_hash:Uvo3… (x509_hash): not trusted: no verifier trust anchors configured
error: trust: the x5c of the request was not checked against verifier trust anchors: none configured, so its trust chain cannot be validated [trust.verifier.anchors_not_configured] (OpenID4VP 1.0 §5.9.3)
verifier: x509_san_dns:verifier.example (x509_san_dns): trusted via its client id
request_uri POST: wallet_metadata (encryption key medusa-request-…), wallet_nonce 3q2-…; Request Object signed, not encrypted; wallet_nonce missing from the Request Object
error: presentation: the Request Object does not carry the wallet_nonce medusa sent [vp.request_object.wallet_nonce_missing] (OpenID4VP 1.0 §5.10.1)
verifier: verifier_attestation:verifier.example (verifier_attestation, attested by https://attester.example): not trusted: no verifier trust anchors configured
error: trust: the Verifier Attestation issuer https://attester.example was not checked: no verifier trust anchors configured, so trust in it cannot be established [trust.verifier_attestation.issuer_not_checked] (OpenID4VP 1.0 §5.9.3)
verifier: verifier_attestation:verifier.example (verifier_attestation, attested by https://attester.example, key k-1 fetched from https://attester.example/jwks.json): not trusted: the Verifier Attestation is signed by a key its issuer https://attester.example publishes itself, which nothing vouches for: no keys are configured for it
warning: trust: the Verifier Attestation is signed by the key k-1 its issuer publishes at https://attester.example/jwks.json: the attester's own key, not one configured as trusted [trust.verifier_attestation.key_from_attester] (medusa policy)
error: trust: the Verifier Attestation is signed by a key its issuer https://attester.example publishes itself, which nothing vouches for: no keys are configured for it [trust.verifier_attestation.issuer_untrusted] (OpenID4VP 1.0 §5.9.3)
```

For a request with `request_uri_method=post`, medusa POSTs to `request_uri` itself (`STANDARDS.md`) and the `request_uri POST:` line says what it sent (`wallet_metadata` with the kid of the encryption key it offered, the `wallet_nonce`, as the config's `presentation.requestUriPost` allows), whether the Request Object came encrypted (its `alg` and `enc`) or only signed, and whether the `wallet_nonce` came back, is missing, came back as another value, or was not sent. `present inspect` prints the same in `requestDelivery.post` on stdout, and `exchanges show <id>` in `verification.request.requestUriPost`, beside the POST and its answer (the decrypted Request Object as the response's `plaintext`). A missing or other `wallet_nonce`, an encrypted Request Object naming another `kid`, and a `client_id` that differs from the Request Object's are `error` findings: reported, and refused only with `--strict` and `presentation` among the config's `strict.areas` (`invalid_request_object`, or `invalid_request` for the `client_id`).

With `--strict` and `trust` among the config's `strict.areas`, a request with an `error` trust finding (an expired chain, a Verifier Attestation whose `sub` is not the client id...) is refused before anything is sent: `error: StrictModeError [invalid_request]: …`.

A request that does not authenticate its verifier is reported and presented to all the same (`STANDARDS.md`, Verifier trust rules): a Request Object whose signature does not verify (`trust.verifier.signature_invalid`), a client id its signer does not match (`trust.verifier.client_id_mismatch`), a `verifier_attestation` request without a usable Verifier Attestation, an `openid_federation` one whose federation gives no key for it, a pre-registered verifier (`trust.verifier.pre_registered_unknown`), an `x509_san_dns` or `x509_hash` Request Object without `x5c` or whose leaf cannot be read (`trust.verifier.x5c_missing`, `trust.verifier.x5c_leaf_unreadable`), and a client id under prefix `origin` outside the Digital Credentials API (`trust.verifier.origin_outside_dc_api`, which OpenID4VP 1.0 §5.9.3 has the wallet refuse) are `error` findings, the verifier line then reading `invalid: …` (or `not trusted: …`). With `--strict` and `trust` among the config's `strict.areas` they are refused before anything is sent, `invalid_request_object` for the signature and `invalid_request` for the rest. A signed `redirect_uri` request (`trust.verifier.redirect_uri_signed`) and a client id prefix medusa does not answer, a draft's `x509_san_uri` (`trust.verifier.client_id_prefix_unsupported`), are warnings: presented to, the verifier `not trusted`, even with `--strict`. A `direct_post.jwt` request whose `client_metadata` gives no key to encrypt the response to is reported too (`vp.client_metadata.encryption_key_missing`): `present inspect` shows it, and `present` fails with `PresentationError [invalid_request]` before sending anything.

The request's findings include the OpenID4VP checks Credo skips (`STANDARDS.md`, Findings and strict mode), e.g. `error: presentation: the Request Object's aud is "https://wallet.example", not https://self-issued.me/v2 (the wallet sent no wallet_metadata issuer) [vp.request_object.aud_mismatch] (OpenID4VP 1.0 §5.8)`. A Request Object expired, not yet valid or of another `typ` than `oauth-authz-req+jwt` (`vp.request_object.expired`, `vp.request_object.not_yet_valid`, `vp.request_object.typ`) and a request URI whose `client_id` is not the Request Object's (`vp.request.client_id_mismatch`, for `request_uri_method` `get` as for `post`; the verifier line and the KB-JWT then carry the Request Object's signed `client_id`) are `error` findings too, presented to without `--strict`. `present` prints after them, the same way, what presenting found: algorithms the verifier's `vp_formats_supported` does not list (`vp.formats.alg_not_supported`, a warning) and an answer without `redirect_uri` (`vp.response.no_redirect_uri`, info). With `--strict` and `presentation` among the config's `strict.areas`, a request with an `error` finding is refused before anything is sent: `StrictModeError` with its §8.5 code (`error: StrictModeError [invalid_request]: …`), then its finding lines and the JSON object of a failure (`errorCode`, and `sentErrorResponse` with `--notify-verifier`, below), and the verifier hears an Error Response only with `--notify-verifier`.

stdout gets the result: `{ "exchangeId", "ok": true, "verifierResponse": { "status", "body" }, "redirectUri"?, "presentedCredentialIds", "choice", "findings" }` for a presentation the verifier accepted (a 2xx answer); medusa never follows `redirectUri`. `exchangeId` names the `verification` exchange that logged it, for `exchanges show <id>`.

Once the answer is sent, `present` (and `present --decline`) prints one more stderr line, the OpenID4VC HAIP 1.0 report of the exchange (`STANDARDS.md`), whatever the level; `present inspect` prints it last too, for the rules the request alone decides, and both print it before the error of a request that fails to resolve or that strict mode refuses, as far as the request could be read: `profile: HAIP 1.0: met (13/13)`, or `profile: HAIP 1.0: not met (8/10): request_uri_signed, response_mode` naming each rule not met. The count is of the rules that apply to the exchange: one that does not (the encryption rules of a `direct_post` answer, holder binding of a decline, `redirect_uri` when the verifier answered without one) is left out. It is a report only, except for a request sent as `haip-vp://`: there each rule not met is an error, and `--strict` for `presentation` refuses the request before anything is sent (`StrictModeError`, exit 1). stdout's result (the resolved request, for `present inspect`) adds `"profiles": { "haip": { "met", "items": [{ "rule", "met", "spec", "detail" }] } }`, and the findings `haip.<rule>` (a warning per rule not met, an error for `haip-vp://`), those the request alone decides with the request's own, once each, and `haip.met` or `haip.not_met` (info, once answered) are printed with the others from the level up. A later failure (a refused presentation, no matching credential) prints the line before its error too; `exchanges show <id>` has `profiles` too. Requests to the verifier's `request_uri` and `response_uri` carry only `Accept` and `Content-Type`, an empty `User-Agent`, no cookies and no `Referer`.

| Option                            | Effect                                                                                                                                                                         |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--credential <query>=<id>`       | answer the query with this credential, of those `present inspect` lists in `matches` (repeatable; several for one query only when it has `multiple: true`, presented in order) |
| `--credential-set <set>=<option>` | answer this option of the `credential_sets` entry, positions from 0 as `present inspect` lists them, or `none` to leave an optional set out (repeatable, once per set)         |
| `--claim-set <query>=<claim-set>` | disclose this claim set of the query, a position from 0 in its `claim_sets` (repeatable, once per query)                                                                       |
| `--disclose <query>=<path>`       | disclose this claim for the query (repeatable): the paths given replace the query's default claims, not add to them, and must still cover a claim set of the query             |
| `--notify-verifier`               | when resolving or presenting fails for a reason the request is answerable for, send the verifier an Authorization Error Response with the failure's code (§8.5)                |
| `--decline`                       | send the verifier an Authorization Error Response instead of a presentation; stdout: `{ "exchangeId", "error", "errorDescription"?, "verifierResponse", "redirectUri"? }`      |
| `--error <code>`                  | with `--decline`: the §8.5 code to send, default `access_denied` (see below for the codes)                                                                                     |
| `--error-description <text>`      | with `--decline`: the `error_description` to send, as given                                                                                                                    |

The flags build the choice through core's `buildPresentationChoice` (see `docs/architecture.md`, Presentation). Each `credential_sets` entry answers the option `--credential-set` picks; else, when a flag names one of its queries, the first option that can be answered and holds every query named; else, if the set is required, its first option that can be answered (the default), and if it is optional, nothing. A query answered takes its credentials from `--credential`, else its first candidate, and its claims from `--disclose`, else the claim set `--claim-set` picks, else the first claim set the credential satisfies, in the verifier's order. `--disclose` replaces the default claims of its query outright: the paths given for a query are all it discloses (with, for an SD-JWT VC, the claims that cannot be hidden), so list every claim to disclose, the default ones included. A query the request does not have, and a pick the request does not accept (a credential that is no candidate, several for a query without `multiple`, an option or claim set that cannot be answered, leaving a required set out), is a usage error (exit `2`): nothing is sent and the verifier is told nothing. A choice that needs a query no credential satisfies goes to `present` as core's default, which fails with `NoMatchingCredentialError` (exit `1`) and tells the verifier with `--notify-verifier`, as a decline would: `access_denied` with no `error_description`, so that a `values` mismatch looks like a refusal (§15.4.1).

`present inspect` prints, after the findings, one stderr line per thing the request lets the user pick, with the flag that picks it: each credential set and its options (`, no credential` for one that cannot be answered, `(default)` for the one `present` answers without flags), each query with `multiple: true`, and each claim set of a query with the candidates that satisfy it:

```text
credential set 0 (required):
  option 0: pid-mdoc, no credential  --credential-set 0=0
  option 1: pid-sd-jwt (default)  --credential-set 0=1
query pid-sd-jwt claim set 1: ["given","birth"], satisfied by <id>  --claim-set pid-sd-jwt=1
```

stdout's resolved request has the same: `credentialSets[].satisfiable`, and on each candidate of `matches` the `claimSets` it satisfies (`index`, `claimIds`, `disclosedPaths`).

A claim path is the keys and array positions from the top of the SD-JWT VC payload, separated by `/`, a segment of digits being an array position: `given_name`, `address/street_address`, `nationalities/0`. An mdoc's is `<namespace>/<element>`, e.g. `eu.europa.ec.eudi.pid.1/family_name` (dots never separate). A key holding a `/` or made of digits goes as a JSON array of strings and non-negative integers: `--disclose 'pid=["a/b","0"]'`. A path discloses the claim and everything below it.

```sh
task run -- present inspect "$REQUEST"
task run -- present "$REQUEST"
task run -- present "$REQUEST" --credential pid=<id> --disclose pid=given_name --disclose pid=address/locality
task run -- present "$REQUEST" --credential-set 0=1 --claim-set pid=1
task run -- present "$REQUEST" --credential pid=<id-1> --credential pid=<id-2>   # a query with multiple: true
task run -- present "$REQUEST" --decline --error access_denied --error-description 'not today'
```

`--decline` always sends the error response: `access_denied` by default, or any of `invalid_request`, `invalid_request_object`, `invalid_client`, `access_denied`, `vp_formats_not_supported`, `invalid_request_uri_method`, `invalid_transaction_data`, `invalid_scope`, `unsupported_response_type` (another is a usage error). It is encrypted to the verifier's key for `direct_post.jwt`, and fails with `PresentationError` when it cannot be sent or the verifier answers non-2xx. `--credential`, `--disclose`, `--credential-set` and `--claim-set` do not go with it, nor `--error` and `--error-description` without it.

Without `--notify-verifier` a failure tells the verifier nothing: OpenID4VP 1.0 §15.1 has the wallet ask the user before answering with an error, and the flag is that consent. With it, a request that cannot be resolved but names a `response_uri`, a request nothing in the wallet satisfies (`access_denied`), or `transaction_data` medusa cannot sign (`invalid_transaction_data`) gets the error response, in the same exchange; it applies to `present inspect` too, for a failed resolution.

A failure exits with `1` and prints, for a request that cannot be resolved, the findings made before the failure (from the level up, e.g. `trust.verifier.anchors_not_configured` before `transaction_data` naming no query fails it), then the error with its §8.5 code (the code of the failure, or, for a refusal, the `error` of the verifier's answer), the exchange that logged it, and a JSON object with what it carries: `errorCode`, the §8.5 code it maps to (the table in `docs/architecture.md`, Presentation); `response`, the verifier's `{ status, body }` for a refusal, or the body of an error answer to the `request_uri` fetch; `sentErrorResponse`, with `--notify-verifier`, the error sent, the verifier's answer, and `failure` when it did not get it or refused it.

```text
error: NoMatchingCredentialError [access_denied]: No credential in the wallet satisfies the query pid (exchanges show <id>)
{
  "errorCode": "access_denied",
  "sentErrorResponse": { "error": "access_denied", "verifierResponse": { "status": 200, "body": {} } }
}
```

| Error                                 | When                                                                                                                                                                   |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PresentationRequestError`            | the request cannot be resolved: not a request, a Request Object that cannot be fetched or read, ...                                                                    |
| `UnsupportedPresentationRequestError` | a `PresentationRequestError` for what medusa refuses by design, named: SIOPv2 (`response_type` with `id_token`), `response_type` `code`, a multi-signed DC API request |
| `NoMatchingCredentialError`           | no credential in the wallet satisfies a query the request needs                                                                                                        |
| `PresentationError`                   | the choice is not one the request accepts, the response cannot be built (no key to encrypt it to) or sent, or the verifier refuses it                                  |

### Digital Credentials API (inspect)

A web page cannot register as a Digital Credentials API wallet, so medusa never answers OpenID4VP over the DC API (OpenID4VP 1.0 Appendix A); `present <request>` refuses such a request. `present dc-api` inspects one instead: give it what the verifier's page passes to `navigator.credentials.get` as JSON (the whole options `{ "digital": { "requests": [...] } }`, the `requests` list, one `{ "protocol", "data" }`, or `data` alone), from a file or stdin (`-`, the default), and `--origin`, the page's web origin as the browser would report it (`scheme://host[:port]`, no path; required). It reads `openid4vp-v1-unsigned` and `openid4vp-v1-signed` requests, checks them for the origin (`expected_origins`, the client id `origin:<origin>` of an unsigned request) and as `present` checks a request, matches the DCQL query, and builds the response a wallet would return with the default choice: `{ "vp_token" }` for `dc_api`, `{ "response": "<JWE>" }` encrypted to the verifier's key for `dc_api.jwt`, each presentation bound to `origin:<origin>`. Nothing is sent.

stderr gets the verifier as for `present`, then a `dc-api:` line with the protocol, response mode, origin and binding, and the exchange that logged it, then the findings (codes `vp.dc_api.*` and the checks of `present`) from the level up. stdout gets `{ "exchangeId", "request", "choice", "presentedCredentialIds", "response": { "protocol", "data" }, "payload", "vpToken", "audience", "transactionData"?, "encryption"?, "findings" }`: `response` is what the page would get, `payload` what `dc_api.jwt` encrypts, `vpToken` each presentation decoded.

```sh
task run -- present dc-api request.json --origin https://verifier.example
pbpaste | task run -- present dc-api --origin https://verifier.example
```

What would fail fails as for `present`, exit `1`: `PresentationRequestError` (`UnsupportedPresentationRequestError` for `openid4vp-v1-multisigned`, `invalid_request_object`), `StrictModeError` with `--strict` and `presentation` among the strict areas (e.g. an origin missing from `expected_origins`, otherwise an error finding), `NoMatchingCredentialError`, `PresentationError`. `exchanges show <id>` then holds `verification.errorResponse`, the Error Response the wallet would return, marked not sent. Only `--origin` applies: the options of `present` are usage errors here.

## Exchange log

Every `receive`, `receive --start` and `receive --complete` adds to the wallet's exchange log what medusa sent to the issuer and what it answered, also when the flow fails; `--start` and `--complete` write to the same exchange. `present` and `present --decline` add a `verification` exchange each, also when they fail, as does a `present inspect` whose request cannot be resolved, and every `present dc-api` (nothing is sent: its `presentation` step holds the response built); its `steps` are `request` and `presentation`, its `counterparty` the verifier's client id, its `credentialIds` the credentials presented. `exchanges list` prints each exchange without its messages: `id`, `kind` (`issuance`, `notification` for a `credential_deleted` sent when a credential was deleted, `status` for a status check, or `verification` for an answer to a verifier), `status` (`pending` between `--start` and `--complete`, then `succeeded` or `failed`), `startedAt`, `finishedAt`, `counterparty` (the credential issuer), `offer`, `credentialIds`, `error` (`name`, `message`, and `code`, a verification's §8.5 error code), `issuerTrust` (an issuance's federation trust: `status` `trusted` with `anchor`, `chain` and `metadata`, or `unknown` or `invalid` with `reason`) and `messages`, how many requests it holds; it leaves out a verification's decoded `verification` too. `exchanges show <id>` prints the whole exchange as core stores it (see `docs/architecture.md`, Exchange log): its `steps` (`offer`, `federation`, `authorization`, `issuance`, `storage`, `notification`, `status`, `other`), each with its requests and answers, headers and bodies included, and the error's `detail`, e.g. the issuer's answer. An encrypted credential request or response is kept as the JWE that went over the wire, with its JSON beside it in `plaintext`. A verification adds `verification`, the whole interaction decoded: the Request Object (JWT, header, claims), the verifier, its signer and trust, `client_metadata`, the DCQL query and why each credential matched it or not; the presentation sent (the choice, `vp_token` decoded: SD-JWT VC disclosures and key binding JWT, mdoc DeviceResponse), the `transaction_data` hashes, the response encryption (`alg`, `enc`, `kid`, the verifier key and its thumbprint), the Error Response sent, and the verifier's answer and `redirect_uri` (see `docs/architecture.md`, Presentation).

The log keeps access tokens, authorization codes, PKCE verifiers, DPoP proofs and the credentials in clear inside the wallet file, which is itself in clear: anyone who can read the file can read them. `exchanges delete --all` clears it; deleting an exchange leaves its credentials in place. An unknown id exits with `1` and `ExchangeNotFoundError`.

`credentials show <id>` adds `exchangeIds` to the credential: the ids of the issuance exchanges that stored it, newest first, for `exchanges show <id>`. A credential that was imported, or stored before the wallet kept the log, has `[]`. `--raw` prints the credential alone, as issued.

## Status

`credentials status <id>` checks the status of a credential that points at a Token Status List: `status.status_list` in an SD-JWT VC, or in an mdoc's MSO (`credentials show` prints it as `statusList`, `{ "uri", "idx" }`). It fetches the Status List Token from `uri` every time, past any HTTP cache, asking for a JWT (`application/statuslist+jwt`) for an SD-JWT VC and for a CWT (`application/statuslist+cwt`, which ISO/IEC 18013-5 requires) for an mdoc, verifies it with the key it carries (a JWT's `x5c` chain or `jwk`, a CWT's `x5chain`), and prints:

```json
{
  "credentialId": "…",
  "established": true,
  "status": "INVALID",
  "value": 1,
  "idx": 2556,
  "uri": "https://tsl.credimi.io/token_status_list/EU/urn:eudi:pid:1/…",
  "signer": {
    "method": "x5c",
    "subject": "CN=Mock EUDI Status List",
    "issuer": "CN=Mock EUDI Status List",
    "thumbprint": "…"
  },
  "signerLinkedToIssuer": false,
  "list": {
    "format": "jwt",
    "issuedAt": "…",
    "expiresAt": "…",
    "ttl": 120,
    "bits": 1,
    "aggregationUri": "https://tsl.credimi.io/token_status_list/aggregation"
  },
  "findings": [
    {
      "code": "status.signer_not_linked",
      "severity": "info",
      "message": "the status list is not signed by the credential's issuer key: CN=Mock EUDI Status List",
      "spec": "draft-ietf-oauth-status-list-16 §11.3",
      "step": "status",
      "area": "status"
    }
  ],
  "checkedAt": "…",
  "exchangeId": "…"
}
```

`status` is `VALID` (`0`), `INVALID` (`1`, revoked), `SUSPENDED` (`2`) or `APPLICATION_SPECIFIC`, with the raw `value`. Without strict mode the exit code is `0` whatever the status: it is a report, and the credential stays in the wallet. `signer.method` is `x5c` or `jwk` for a JWT list, `x5chain` for a CWT list; `list.format` says which it was, and `list.aggregationUri` is the list's `aggregation_uri`, when it has one. `signerLinkedToIssuer` is true only when the list is signed by the key that signed the credential (the SD-JWT VC's `x5c` leaf, or the mdoc's issuer certificate); when it is not, the check reports `status.signer_not_linked`, an info finding (printed with `findings.level` `info`). A status that cannot be established is reported too, and the exit code stays `0`: stdout prints the check with `"established": false`, `reason` (`code` and `message` of the finding that says why, and the list's error answer as `response`), `idx` and `uri` when the reference is well formed, and what the list still said: `signer`, `list`, and, when its signature or chain does not verify, `unverified` (`{ "status", "value" }`, which establishes nothing); stderr starts with `status: not established: <message> [<code>] (exchanges show <id>)`, whatever `findings.level`, then the finding lines. Reasons: no reference (`status.no_reference`, info), a malformed one, a `uri` that is not https without `--insecure-http` (not fetched, `status.uri_insecure`, a warning: the draft has no TLS requirement; with `--insecure-http` it is fetched and the warning stays, as for an aggregation uri that is not https), a list that cannot be fetched or answers an error, or one no status can be read from (a body that is neither a CWT nor a JWT, no key to verify it with, a signature or chain that does not verify, `lst`, an index beyond the list). Reading goes on past each problem as far as it can, so a list whose signature does not verify still has every rule it breaks reported. An established status has `"established": true`. `--aggregation` also fetches the Status List Aggregation, from the list's `aggregation_uri` or else the issuer metadata's `status_list_aggregation_endpoint` (kept when the credential was received), and adds it as `aggregation`: `{ "source": "status_list" | "issuer_metadata", "uri", "statusLists": [<Status List Token URIs>] }`. It never changes the exit code: when none is advertised `aggregation` is absent and the check reports `status.aggregation_not_advertised` (info); when it cannot be fetched or read (an HTTP error, not `application/json`, no `status_lists` array of URIs) `aggregation.error` says why and the check reports `status.aggregation_unavailable` (warning).

```sh
task run -- credentials status <id> --aggregation
```

Each check is a `status` exchange in the log, failed ones included (`exchanges list --kind status`); the error names it as `(exchanges show <id>)`. Without strict mode, a status that is not `VALID` is reported, never a failure: stderr says `error: status: The credential's status is INVALID (0x01) in <uri> at index <idx> [status.not_valid] (draft-ietf-oauth-status-list-16 §8.3)` and the exit code stays `0`. So is a list the status could still be read from but that breaks a rule: `findings` lists what (and every other finding of the check), each with its `code`, `severity` (`error` for a MUST, `warning` for a SHOULD, `info` for a fact), `message` and the rule as `spec`, e.g. `status.list_expired`, and stderr prints a finding line for each from the level up. The rule table of every check, with its finding code and its reference, is in `STANDARDS.md` (Token Status List rules).

### Strict status

`--strict` (or `"strict": { "enabled": true, "areas": ["status"] }` in the config file; `--no-strict` turns it off over the config), with `status` among the config's `strict.areas` (the default), makes medusa refuse a credential as draft-ietf-oauth-status-list has a relying party refuse it (see Strict mode above). `credentials status` then exits with `1`: `error: StrictModeError: Strict mode (status) refuses it: The credential's status is INVALID (0x01) in <uri> at index <idx> [status.not_valid] (exchanges show <id>)` for a status that is not `VALID`, or the same with `<what breaks a MUST> [<code>]` for a list that breaks a MUST of the draft or a status that cannot be established for an `error` (a list that answers an error then adds its body as JSON under `response`), each followed by its finding line; stdout stays empty and the credential stays in the wallet. A status not established for a warning or info alone (a `uri` not fetched, no reference) is not refused. Problems that break only a SHOULD (an `iat` in the future) stay warnings, and so does a list signed by another key than the credential's: the draft leaves trust in the list's signer to the ecosystem (§11.3).

```sh
task run -- --strict credentials status <id>
```

### Checking the status on receipt

Every `receive` (and `receive --complete`) checks every received credential that points at a status list before it is stored, exactly as `credentials status` does, as the `status` step of the issuance exchange, between `issuance` and `storage`; a credential without a reference is not checked. stdout prints each credential with `statusOnReceipt`, what the check found: `{ "checkedAt", "strict", "status", "value", "signerLinkedToIssuer", "findings" }` (`status` and `value` absent when none could be established), also kept for `credentials show`. Without strict mode it never fails: the credentials are stored, the exit code is `0`, and what was found (a status that is not `VALID`, a rule the list breaks, or a status that cannot be established at all) is printed as finding lines after the `trust:` line, e.g. `error: status: The credential's status is INVALID (0x01) in <uri> at index <idx> [status.not_valid] (draft-ietf-oauth-status-list-16 §8.3)` or `error: status: The credential's status list reference is malformed: … [status.reference_malformed] (draft-ietf-oauth-status-list-16 §8.3)`; the issuance exchange holds them (`exchanges show <id>`). With `--strict` the same `error` findings fail the receive: exit `1`, `error: StrictModeError: Strict mode (status) refuses it: <what was found> [<code>] (exchanges show <id>)`, nothing is stored, the issuer is told `credential_failure`, and the issuance exchange is logged as failed.

```sh
task run -- --strict receive "$OFFER"
```

## Deleting

`credentials delete <id>` deletes the credential and the log of every issuance that stored it, and prints `{ "deleted": "<id>" }`; an unknown id exits with `1` and `CredentialNotFoundError`. `credentials delete --all` deletes every credential and every issuance log, failed issuances that stored nothing included, and prints `{ "deleted": [<credential ids>] }`. The issuer is not told, unless `--notify-issuer` is given: then each issuer that gave the credential a `notification_id` is told `credential_deleted` (see `docs/architecture.md`, Notification; it goes beyond what OpenID4VCI 1.0 Section 11.1 defines the event for, hence opt-in), which works only while the access token of the issuance is valid (capture-wallet: 10 minutes; medusa has no refresh token). A notification the issuer does not get never stops the delete: the exit code stays `0` and stderr prints the finding of its exchange, `warning: issuance: the issuer was not notified (credential_deleted): <message> [issuance.notification_failed] (OpenID4VCI 1.0 §11)`. Each notification is logged as a `notification` exchange (`exchanges list --kind notification`), which the delete keeps. Deleting an exchange works the other way: `exchanges delete <id>` prints `{ "deleted": "<id>" }`, `exchanges delete --all` prints `{ "deleted": [<exchange ids>] }`, and both leave the credentials in the wallet. Both commands take an id or `--all`; both or neither is a usage error (exit `2`). The web app deletes by the same rule, core's (see `docs/architecture.md`, Exchange log).
