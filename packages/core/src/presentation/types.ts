import type { CredentialFormat } from '../credentials/types.js'
import type { Finding } from '../findings.js'
import type { ExchangeProfiles } from './haip.js'
import type { RequestUriPostLog } from './request-uri-post.js'

/*
 * The domain of OpenID4VP 1.0 presentation with DCQL: what a resolved authorization request says, what the wallet
 * holds for it, what to present, and how it went. Plain data, JSON-serialisable: no Credo type crosses here.
 */

/**
 * The error codes of an Authorization Error Response (OpenID4VP 1.0 §8.5, with the RFC 6749 and RFC 9101 codes it
 * names). `docs/architecture.md` (Presentation) maps each failure medusa detects to one of them.
 */
export type PresentationErrorCode =
  | 'invalid_request'
  | 'invalid_request_object'
  | 'invalid_client'
  | 'access_denied'
  | 'vp_formats_not_supported'
  | 'invalid_request_uri_method'
  | 'invalid_transaction_data'
  | 'invalid_scope'
  | 'unsupported_response_type'

export const PRESENTATION_ERROR_CODES: readonly PresentationErrorCode[] = [
  'invalid_request',
  'invalid_request_object',
  'invalid_client',
  'access_denied',
  'vp_formats_not_supported',
  'invalid_request_uri_method',
  'invalid_transaction_data',
  'invalid_scope',
  'unsupported_response_type',
]

/** The credential formats medusa presents. A query for another format matches nothing. */
export const PRESENTED_FORMATS: readonly CredentialFormat[] = ['dc+sd-jwt', 'mso_mdoc']

/**
 * The client identifier prefixes (OpenID4VP 1.0 §5.9) of a request medusa resolves. `pre-registered` is a client id
 * without a prefix (§5.9.2): medusa knows no pre-registered verifier, and reports one
 * (`trust.verifier.pre_registered_unknown`). `x509_san_uri`, a draft's, is a prefix medusa does not answer: it reports
 * it (`trust.verifier.client_id_prefix_unsupported`), checks nothing it requires, and presents under the client id as
 * sent. `origin` is the DC API's (Appendix A, `wallet.dcApi.inspect`); outside it, medusa reports it
 * (`trust.verifier.origin_outside_dc_api`, §5.9.3 has the wallet refuse it) and presents under the client id as sent.
 * A prefix `@openid4vc/openid4vp` does not know fails the resolution.
 */
export type VerifierClientIdPrefix =
  | 'x509_san_dns'
  | 'x509_hash'
  | 'decentralized_identifier'
  | 'redirect_uri'
  | 'verifier_attestation'
  | 'openid_federation'
  | 'pre-registered'
  | 'x509_san_uri'
  | 'origin'

/**
 * A claims path pointer as a DCQL query carries it (OpenID4VP 1.0 §7): an object key (string), an array position
 * (non-negative integer), or every element of an array (null). For an mdoc, `[namespace, element]`.
 */
export type ClaimsPathPointer = Array<string | number | null>

/**
 * The path to one claim of a credential: object keys and array positions, from the top of the SD-JWT VC payload, or
 * `[namespace, element]` for an mdoc. `Credential.claims` has the same shape, without the registered SD-JWT VC claims
 * it surfaces as fields (`iss`, `vct`, `iat`...). A path stands for the claim and everything below it.
 */
export type ClaimPath = Array<string | number>

/** One certificate of the X.509 chain that signed a request, as plain data. */
export interface SignerCertificate {
  subject: string
  issuer: string
  /** ISO 8601. */
  notBefore: string
  /** ISO 8601. */
  notAfter: string
  /** The DNS names of its subjectAltName (what `x509_san_dns` compares with the client id). */
  sanDnsNames: string[]
  /** The URIs of its subjectAltName. */
  sanUris: string[]
  /** Base64 DER, as in `x5c`. */
  der: string
}

/** The Verifier Attestation JWT (OpenID4VP 1.0 §12) a `verifier_attestation` request carries in its `jwt` header. */
/** An attester key a Verifier Attestation verifies with, and where medusa had it. */
export interface AttesterKeySummary {
  source: 'configured' | 'fetched'
  /** The key's `kid`, when it has one. */
  kid?: string
  /** RFC 7638 JWK thumbprint (SHA-256, base64url). */
  thumbprint: string
  /** For `fetched`: where medusa fetched it, `<iss>/jwks.json`. */
  url?: string
}

export interface VerifierAttestationSummary {
  /** Who issued the attestation. */
  iss?: string
  /** The client id it attests, without prefix. */
  sub?: string
  /** ISO 8601, from `exp`. */
  expiresAt?: string
  /** The `redirect_uris` it allows, when it lists any. */
  redirectUris?: string[]
  /** The `x5c` chain the attestation is signed with, leaf first, when its header carries one. */
  chain?: SignerCertificate[]
  /**
   * The attester key the attestation's signature verifies with, when medusa had it apart from the header: `configured`
   * for its issuer (`verifierAttesters`), or `fetched` from the attester itself (`url`, never trusted). Absent when
   * no such key verifies it.
   */
  attesterKey?: AttesterKeySummary
  /** The attestation as received. */
  jwt: string
}

/** Who signed the Request Object (RFC 9101), from the key material its JOSE header carries. */
export interface PresentationRequestSigner {
  /**
   * `x5c`: an X.509 chain in the header (`x509_san_dns`, `x509_hash`); `did`: a DID URL in `kid`, resolved to its key
   * (`decentralized_identifier`); `jwk`: a bare key in the header; `verifier_attestation`: the `cnf` key of the
   * Verifier Attestation JWT in the `jwt` header; `federation`: the key `kid` names in the verifier's
   * `openid_credential_verifier` metadata, from its OpenID Federation Entity Configuration (`openid_federation`).
   */
  method: 'x5c' | 'did' | 'jwk' | 'verifier_attestation' | 'federation'
  /** The JWS `alg`. */
  alg: string
  /** For `x5c`: the chain as the header gives it, leaf first. */
  chain?: SignerCertificate[]
  /** For `did`: the DID URL that names the key. */
  didUrl?: string
  /** For `verifier_attestation`: the attestation. */
  attestation?: VerifierAttestationSummary
  /** For `federation`: the verifier's Entity Identifier and the `kid` of the key. */
  entityId?: string
  kid?: string
  /**
   * RFC 7638 JWK thumbprint (SHA-256, base64url) of the key the signer names, whether the request verifies with it or
   * not (its findings say); absent when no key could be had: a DID that does not resolve, a Verifier Attestation
   * without `cnf`, a federation `kid` its metadata does not list.
   */
  thumbprint?: string
}

/**
 * Whether medusa trusts whoever signed the request, checked apart from issuers (`WalletOptions.verifierTrustAnchors`
 * for X.509 chains and Verifier Attestations, `federationTrustAnchors` for `openid_federation`,
 * `verifierTrustedClientIds` for any of them by its client id). Report only: whatever it says, the request can be
 * presented to; what it rests on is in the request's findings of area `trust`.
 * - `trusted`: an X.509 chain (the request's, or its Verifier Attestation's) that verifies up to a verifier trust
 *   anchor, an OpenID Federation trust chain up to a federation trust anchor, or, with `clientId`, a client id the
 *   request authenticates that is one of `WalletOptions.verifierTrustedClientIds` (for `x509_san_dns` and
 *   `verifier_attestation`, only when an anchor already vouches for the certificate or attester).
 * - `unknown`: nothing vouches for the verifier: no anchors configured, a chain up to a root no anchor is, an unsigned
 *   request (`redirect_uri`, signed or not), a request signed by a DID or a bare key, a pre-registered verifier or one
 *   under a prefix medusa does not answer, a verifier in no
 *   known federation or one whose federation gives no metadata; with `unreachable`, its federation could not be
 *   fetched.
 * - `invalid`: the request does not authenticate its verifier, or the chain is broken: a Request Object signature
 *   that does not verify, or an `x509_*` one without `x5c` or with an unreadable leaf, a client id its signer does not
 *   match, a Verifier Attestation missing, unreadable, without `cnf` or whose signature does not verify, a federation
 *   `kid` not listed (or no key of the metadata verifying a Request Object without one), a certificate not signed by
 *   the next, one expired or not yet valid, an invalid federation statement.
 */
export type VerifierTrust =
  | {
      status: 'trusted'
      /**
       * The subject of the anchor certificate, the federation trust anchor's Entity Identifier, the `iss` of a Verifier
       * Attestation issuer configured by its keys (`WalletOptions.verifierAttesters`), or with `clientId` the verifier's
       * client id, prefix included.
       */
      anchor: string
      /** The verifier is trusted by its client id, one of `WalletOptions.verifierTrustedClientIds`, not by an anchor. */
      clientId?: true
      /** ISO 8601. */
      checkedAt: string
    }
  | { status: 'unknown'; reason: string; unreachable?: true; checkedAt: string }
  | { status: 'invalid'; reason: string; checkedAt: string }

/** The one-line summary the CLI and the web app show: `trusted via <anchor>`, `trusted via client id <id>`, or why not. */
export function describeVerifierTrust(trust: VerifierTrust): string {
  if (trust.status === 'trusted') {
    return trust.clientId ? `trusted via client id ${trust.anchor}` : `trusted via ${trust.anchor}`
  }
  if (trust.status === 'unknown') {
    return trust.unreachable ? `unknown, unreachable: ${trust.reason}` : `not trusted: ${trust.reason}`
  }
  return `invalid: ${trust.reason}`
}

/** The verifier, as the request identifies it. */
export interface PresentationVerifier {
  clientIdPrefix: VerifierClientIdPrefix
  /**
   * The effective client id, prefix included (e.g. `x509_hash:<hash>`): what the presentation is bound to (the KB-JWT
   * `aud`, the mdoc SessionTranscript), and the exchange's `counterparty`.
   */
  clientId: string
  /** Absent for an unsigned request. */
  signer?: PresentationRequestSigner
  trust: VerifierTrust
}

/**
 * The OpenID4VP response modes medusa answers with: the Authorization Response POSTed to `response_uri` as a form, in
 * clear (`direct_post`) or encrypted to the verifier's key as a JWE in `response` (`direct_post.jwt`). `dc_api` and
 * `dc_api.jwt` are not supported.
 */
export type PresentationResponseMode = 'direct_post' | 'direct_post.jwt'

/**
 * How the request reached the wallet (OpenID4VP 1.0 §5, RFC 9101):
 * - `plain`: its parameters in the URI, unsigned.
 * - `by_value`: a signed Request Object in the `request` parameter.
 * - `by_reference`: a signed Request Object fetched from `request_uri`, with `request_uri_method` (`get` when absent).
 *   For `post`, medusa POSTs `wallet_metadata` and a `wallet_nonce` itself (OpenID4VP 1.0 §5.10.1): `post` says what it
 *   sent and what came back.
 */
export type PresentationRequestDelivery =
  | { type: 'plain' }
  | { type: 'by_value' }
  | { type: 'by_reference'; requestUri: string; requestUriMethod: 'get' | 'post'; post?: RequestUriPostLog }

/** One claim a query asks for (`claims`, OpenID4VP 1.0 §6.3). */
export interface RequestedClaim {
  /** `id`, which `claim_sets` refer to. */
  id?: string
  /** `path`; for an mdoc `[namespace, element]`, also when the verifier sent `namespace` and `claim_name`. */
  path: ClaimsPathPointer
  /** `values`: the claim matches only with one of these. */
  values?: Array<string | number | boolean>
  /** `intent_to_retain` (mdoc). */
  intentToRetain?: boolean
}

/** One DCQL Credential Query (OpenID4VP 1.0 §6.1), as the verifier sent it. */
export interface PresentationQuery {
  /** `id`: the key of its presentation in `vp_token`, and of its entry in `matches` and `PresentationChoice`. */
  id: string
  /** `format`, e.g. `dc+sd-jwt` or `mso_mdoc` (see PRESENTED_FORMATS). */
  format: string
  /** `meta`, as sent: `vct_values` for SD-JWT VC, `doctype_value` for mdoc. */
  meta?: Record<string, unknown>
  /** `claims`, in order; absent when the query names no claim. */
  claims?: RequestedClaim[]
  /** `claim_sets`: alternative sets of claim ids, the verifier's preferred first. */
  claimSets?: string[][]
  /** `multiple` (default false): whether several credentials may answer the query. */
  multiple: boolean
  /** `require_cryptographic_holder_binding` (default true). */
  requireCryptographicHolderBinding: boolean
  /** `trusted_authorities`, as sent. */
  trustedAuthorities?: Array<{ type: string; values: string[] }>
  /**
   * Whether the presentation must answer it: always without `credential_sets`; with them, when it is in every option
   * of a required set.
   */
  required: boolean
}

/** A Credential Set Query (`credential_sets`, OpenID4VP 1.0 §6.2). */
export interface PresentationCredentialSet {
  /** `options`: each a list of query ids that together satisfy the set, the verifier's preferred first. */
  options: string[][]
  /** `required` (default true). */
  required: boolean
  /** `purpose`, as sent. */
  purpose?: string | number | Record<string, unknown>
  /**
   * For each option, in order: whether the wallet holds a candidate for every query it names, so that the option can
   * be answered (absent on a request not resolved by medusa). `buildPresentationChoice` answers the first satisfiable
   * option of each required set by default.
   */
  satisfiable?: boolean[]
}

/** A claim set of a query (`claim_sets`, OpenID4VP 1.0 §6.4.1) that a candidate satisfies. */
export interface CandidateClaimSet {
  /** Its position in the query's `claim_sets`: the verifier's preference, first preferred. */
  index: number
  /** The claim ids it names. */
  claimIds: string[]
  /** What presenting the candidate with this claim set discloses, the minimum (as `PresentationCandidate`). */
  disclosedPaths: ClaimPath[]
}

/** A credential the wallet holds that satisfies a query. */
export interface PresentationCandidate {
  credentialId: string
  /**
   * What presenting it discloses by default, the minimum: the claims of the first claim set of the query it satisfies
   * (every requested claim without `claim_sets`; none when the query names no claim, as OpenID4VP 1.0 §6.4.1 has it).
   * For an SD-JWT VC they include the claims that are not selectively disclosable, which it always discloses.
   */
  disclosedPaths: ClaimPath[]
  /**
   * For a query with `claim_sets`: the claim sets the credential satisfies, in the verifier's order. `disclosedPaths`
   * is the first one's.
   */
  claimSets?: CandidateClaimSet[]
}

/** A query no credential in the wallet satisfies. Reported, not an error: presenting fails only if it is needed. */
export interface UnmatchedQuery {
  queryId: string
  /**
   * Why each credential of the query's format and type falls short (a missing claim, a value not among `values`, an
   * untrusted authority); empty when the wallet holds none.
   */
  reasons: string[]
}

/** One `transaction_data` entry (OpenID4VP 1.0 §5.1, §8.4), decoded from its base64url JSON. */
export interface PresentationTransactionData {
  /** `type`. */
  type: string
  /** `credential_ids`: the ids of the queries whose presentation may carry its hash. */
  queryIds: string[]
  /** `transaction_data_hashes_alg`, when given (`sha-256` otherwise). */
  hashAlgorithms?: string[]
  /** Of `queryIds`, those the wallet holds a candidate for. */
  matchedQueryIds: string[]
  /** The entry as decoded, every field included. */
  decoded: Record<string, unknown>
  /** The entry as sent, base64url. */
  encoded: string
}

/**
 * An OpenID4VP authorization request, resolved and verified, with what the wallet holds for it: also what
 * `present inspect` prints. Resolving it records the `request` step of a `verification` exchange that `present` and
 * `decline` continue (see Presentation).
 */
export interface ResolvedPresentationRequest {
  verifier: PresentationVerifier
  responseMode: PresentationResponseMode
  /** `response_uri`: where the Authorization Response, or Error Response, goes. */
  responseUri: string
  requestDelivery: PresentationRequestDelivery
  /** `nonce`. */
  nonce: string
  /** `state`, when given. */
  state?: string
  /** `dcql_query.credentials`, in order. */
  queries: PresentationQuery[]
  /** `dcql_query.credential_sets`, when given. */
  credentialSets?: PresentationCredentialSet[]
  /**
   * `scope`, when the request asked by scope (OpenID4VP 1.0 §5.5) and the caller's settings map it to the DCQL query
   * `queries` comes from (`ResolveRequestOptions.scopes`). `raw` keeps the request as sent, without that query.
   */
  scope?: string
  /**
   * For every query id, the credentials in the wallet that satisfy it, most recently stored first, so the default is
   * the credential received last; empty for an unmatched query.
   */
  matches: Record<string, PresentationCandidate[]>
  /** The queries `matches` has no candidate for, with why. */
  unmatched: UnmatchedQuery[]
  /** `transaction_data`, when given. */
  transactionData?: PresentationTransactionData[]
  /**
   * What medusa found resolving the request (area `presentation`, step `request`), e.g. a Request Object without the
   * `wallet_nonce` medusa sent (`vp.request_object.wallet_nonce_missing`, OpenID4VP 1.0 §5.10.1). Also kept in
   * `Exchange.findings`.
   * With strict mode on for `presentation`, an `error` among them refuses the request instead (StrictModeError).
   */
  findings: Finding[]
  /**
   * The interoperability profiles the request was checked against (`haip`, OpenID4VC HAIP 1.0): the rules it decides
   * alone, each one not met also among `findings`. The answer's rules are in its exchange's `profiles`.
   */
  profiles?: ExchangeProfiles
  /**
   * The authorization request as resolved: the Request Object's claims for a signed request, the URI's parameters for
   * a plain one (`dcql_query`, `client_metadata`, every parameter as sent).
   */
  raw: Record<string, unknown>
}

/** What to present for one query. */
export interface PresentationSelection {
  /** One of the query's candidates (`ResolvedPresentationRequest.matches`). */
  credentialId: string
  /**
   * The claims to disclose; default the candidate's `disclosedPaths`. They must cover the claims of a claim set of the
   * query the credential satisfies (the default does), and may add more of the credential's claims.
   */
  disclosedPaths?: ClaimPath[]
}

/** What to present: exactly the queries `credentials` names, each with its credential. */
export interface PresentationChoice {
  /** By query id. */
  credentials: Record<string, PresentationSelection>
  /**
   * By query id, the credentials presented for it after the one in `credentials`, in order: only for a query with
   * `multiple: true` (OpenID4VP 1.0 §6.1), each a different candidate.
   */
  additional?: Record<string, PresentationSelection[]>
}

/** The verifier's HTTP answer to an Authorization Response or Error Response: its JSON object, or text. */
export interface VerifierResponse {
  status: number
  body: Record<string, unknown> | string | null
}

/** A presentation the verifier accepted (a 2xx answer); one it refuses fails with PresentationError. */
export interface PresentationResult {
  /** The `verification` exchange that logged it. */
  exchangeId: string
  ok: true
  verifierResponse: VerifierResponse
  /** `redirect_uri` from the verifier's answer, for the user agent to follow; medusa does not follow it. */
  redirectUri?: string
  /** The credentials presented, in the order of the choice. */
  presentedCredentialIds: string[]
  /** What was presented, defaults applied. */
  choice: PresentationChoice
  /** Every finding of the exchange, those of the request first (as `Exchange.findings`). */
  findings: Finding[]
}

/**
 * An Authorization Error Response medusa sent the verifier (OpenID4VP 1.0 §8.5) because the caller asked it to
 * (`notifyVerifier`), and how it went.
 */
export interface SentErrorResponse {
  error: PresentationErrorCode
  errorDescription?: string
  /** The verifier's answer; absent when it got none. */
  verifierResponse?: VerifierResponse
  /**
   * Why the verifier did not get it, or refused it: no `response_uri` known, no key to encrypt to, a network error, a
   * non-2xx answer. Absent when it answered 2xx.
   */
  failure?: string
}

/** A declined request: the Authorization Error Response the verifier accepted (a 2xx answer). */
export interface DeclineResult {
  /** The `verification` exchange that logged it. */
  exchangeId: string
  error: PresentationErrorCode
  errorDescription?: string
  verifierResponse: VerifierResponse
  /** `redirect_uri` from the verifier's answer; medusa does not follow it. */
  redirectUri?: string
}

/**
 * Why each credential DCQL looked at for a query is, or is not, one of its candidates: what a tester needs to see
 * why the wallet offered what it did.
 */
export interface QueryMatchLog {
  queryId: string
  /** The candidates, as `ResolvedPresentationRequest.matches` lists them. */
  candidates: string[]
  /**
   * The credentials Credo matched the query against that are not candidates, each with why: a type, format or
   * `meta` that does not match, a claim missing or whose value is not among `values`, an untrusted authority.
   */
  rejected: Array<{ credentialId: string; reasons: string[] }>
}

/** The authorization request as received, decoded: verified when `resolved` is there, else as far as it could be read. */
export interface VerificationRequestLog {
  /** The parameters of the authorization request URI as given (`client_id`, `request`, `request_uri`...), JSON ones parsed. */
  parameters: Record<string, unknown>
  /**
   * The signed Request Object (RFC 9101), by value or as `request_uri` answered it: the compact JWT as received and
   * its JOSE header. Its claims are `payload`.
   */
  requestObject?: {
    jwt: string
    header: Record<string, unknown>
    /**
     * The certificates of its `x5c` header, decoded without verifying them, when resolution failed (once it
     * succeeds, `resolved.verifier.signer` holds the verified chain).
     */
    chain?: SignerCertificate[]
  }
  /**
   * The request's parameters: the Request Object's claims, or the URI's parameters for a plain request
   * (`client_id`, `response_mode`, `response_uri`, `nonce`, `state`, `client_metadata`, `dcql_query`,
   * `transaction_data`...). Verified when `resolved` is there; absent when nothing could be read.
   */
  payload?: Record<string, unknown>
  /** The request as resolved, `raw` aside (it is `payload`): verifier, signer, trust, queries, matches. */
  resolved?: Omit<ResolvedPresentationRequest, 'raw'>
  /** For each query, which credentials are candidates and why the others are not. */
  matching?: QueryMatchLog[]
  /**
   * For `request_uri_method=post`: the `wallet_metadata` and `wallet_nonce` medusa POSTed, whether the Request Object
   * came encrypted, and the `wallet_nonce` and `client_id` checks; kept when resolving failed.
   */
  requestUriPost?: RequestUriPostLog
}

/** One SD-JWT disclosure, decoded. */
export interface DecodedDisclosure {
  /** As sent, base64url. */
  encoded: string
  /** Its digest, as the issuer-signed JWT's `_sd` lists it (`_sd_alg`, default `sha-256`). */
  digest?: string
  salt: string
  /** The claim name; absent for an array element. */
  name?: string
  value: unknown
}

/** One presentation of `vp_token`, decoded. */
export type DecodedPresentation =
  | {
      format: 'dc+sd-jwt'
      /** As sent. */
      encoded: string
      /** The issuer-signed JWT. */
      issuerSigned: { header: Record<string, unknown>; payload: Record<string, unknown> }
      /** The disclosures presented, in order. */
      disclosures: DecodedDisclosure[]
      /** The Key Binding JWT: `aud`, `nonce`, `iat`, `sd_hash`, `transaction_data_hashes`... */
      keyBinding?: { header: Record<string, unknown>; payload: Record<string, unknown> }
    }
  | {
      format: 'mso_mdoc'
      /** As sent, base64url. */
      encoded: string
      /** The DeviceResponse (ISO/IEC 18013-5): `version`, `status`, and each document. */
      version: string
      status: number
      documents: Array<{
        docType: string
        /** The issuer-signed elements disclosed, by namespace; byte strings as base64url. */
        issuerSigned: Record<string, Record<string, unknown>>
        /** The device-signed elements, by namespace. */
        deviceSigned: Record<string, Record<string, unknown>>
        /** How the device authenticated the response. */
        deviceAuth?: 'deviceSignature' | 'deviceMac'
      }>
    }
  | {
      format: 'unknown'
      encoded: unknown
      /** Why it could not be decoded. */
      error: string
    }

/**
 * How a `direct_post.jwt` response was encrypted (OpenID4VP 1.0 §8.3): the JWE's protected header, and the
 * verifier's key it was encrypted to. The ephemeral key in `epk` is public; its private half never leaves the KMS.
 */
export interface ResponseEncryptionLog {
  /** `alg`, e.g. `ECDH-ES`. */
  alg?: string
  /** `enc`, e.g. `A128GCM`. */
  enc?: string
  /** `kid`: the verifier key's id. */
  kid?: string
  /** The whole protected header: `epk`, `apu`, `apv`... */
  header: Record<string, unknown>
  /** The key of `client_metadata.jwks` the response was encrypted to. */
  verifierJwk?: Record<string, unknown>
  /** Its RFC 7638 thumbprint (SHA-256, base64url). */
  verifierJwkThumbprint?: string
}

/** The hash of one `transaction_data` entry, as signed into a presentation (OpenID4VP 1.0 §8.4, B.3.3). */
export interface TransactionDataHashLog {
  /** The entry's position in `transaction_data`. */
  index: number
  type: string
  /** The query whose presentation carries the hash. */
  queryId: string
  credentialId: string
  /** `transaction_data_hashes_alg` of the KB-JWT. */
  hashAlgorithm: string
  /** The hash, base64url, as the KB-JWT carries it. */
  hash: string
}

/** The Authorization Response medusa sent, decoded. */
export interface VerificationPresentationLog {
  /** What was presented: per query, the credential and the claim paths disclosed. */
  choice: PresentationChoice
  /** `vp_token`, per query id, each presentation decoded; absent when the presentation could not be built. */
  vpToken?: Record<string, DecodedPresentation[]>
  /** Each `transaction_data` entry and where its hash went. */
  transactionData?: TransactionDataHashLog[]
  /**
   * The response's parameters as JSON (`vp_token`, `state`): for `direct_post.jwt` what medusa encrypted. Absent when
   * the presentation could not be built.
   */
  payload?: Record<string, unknown>
  /** For `direct_post.jwt`. */
  encryption?: ResponseEncryptionLog
}

/** An Authorization Error Response medusa sent (a decline, or `notifyVerifier`), and how it went. */
export interface VerificationErrorResponseLog extends SentErrorResponse {
  /** The response's parameters as JSON (`error`, `error_description`, `state`): for `direct_post.jwt` what medusa encrypted. */
  payload?: Record<string, unknown>
  /** For `direct_post.jwt`. */
  encryption?: ResponseEncryptionLog
}

/**
 * What a `verification` exchange went through, decoded, beside the HTTP messages of its steps: enough to tell the
 * whole interaction from the log alone (`Exchange.verification`). Plain JSON; it holds what the verifier sent and
 * what medusa sent it, never a key of the wallet's.
 */
export interface VerificationLog {
  request: VerificationRequestLog
  /** The Authorization Response, once built. */
  presentation?: VerificationPresentationLog
  /** The Authorization Error Response, when one was sent. */
  errorResponse?: VerificationErrorResponseLog
  /** The verifier's HTTP answer to the response medusa sent. */
  verifierResponse?: VerifierResponse
  /** `redirect_uri` from that answer; medusa does not follow it. */
  redirectUri?: string
}
