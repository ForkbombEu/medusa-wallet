import type { IssuerTrust } from '../federation/types.js'
import type { Finding } from '../findings.js'
import type { KeyAttestationLog } from '../keys/key-attestation.js'
import type { ExchangeProfiles } from '../presentation/haip.js'
import type { VerificationLog, VerifierTrust } from '../presentation/types.js'

/**
 * What the wallet was doing: receiving credentials (OpenID4VCI), telling an issuer later what became of one
 * (`notification`: the OpenID4VCI notification endpoint, today `credential_deleted`), checking a credential's status
 * against its Status List Token (`status`), or answering a verifier's OpenID4VP request (`verification`): presenting
 * credentials or declining.
 */
export type ExchangeKind = 'issuance' | 'notification' | 'status' | 'verification'

/** `pending` while an authorization code flow waits for the login between its two calls. */
export type ExchangeStatus = 'pending' | 'succeeded' | 'failed'

/**
 * The phase of a flow a message belongs to:
 * - `request`: resolving an OpenID4VP authorization request: fetching its Request Object from `request_uri`, what
 *   Credo fetches to verify it (a DID document, `client_metadata.jwks_uri`), matching its DCQL query against the
 *   wallet's credentials and evaluating the verifier's trust.
 * - `presentation`: answering it: building the presentation and POSTing the Authorization Response to `response_uri`,
 *   or the Authorization Error Response of a decline or, when the caller asked for it, of a failure; and the
 *   verifier's answer.
 * - `offer`: resolving the credential offer and the issuer and authorization server metadata: the issuer assessment
 *   fetches each document once and checks it (its findings are in this step), then Credo resolves the offer from
 *   those answers.
 * - `federation`: resolving the issuer's OpenID Federation trust chain (entity statements). Report only: whatever it
 *   finds, kept in `Exchange.issuerTrust`, the flow goes on.
 * - `authorization`: pushed authorization request, authorization redirects, token request (DPoP nonce retries included).
 * - `issuance`: nonce and credential requests, the wallet provider's key attestation for them, and what Credo fetches
 *   to verify the credentials.
 * - `storage`: storing the received credentials.
 * - `notification`: telling the issuer which credentials were stored (OpenID4VCI notification endpoint). Its error
 *   does not fail the exchange: the credentials are stored already.
 * - `status`: fetching a credential's Status List Token (and its aggregation), the only step of a `status` exchange;
 *   in an `issuance` exchange, the check of the received credentials that point at a status list, before any is
 *   stored. What it finds is in `Exchange.findings`; the warnings and errors among them are also its error, which does
 *   not fail the exchange, unless strict mode is on for `status`: an `error` then fails the step and the exchange
 *   with StrictModeError.
 * - `other`: requests made during an exchange outside any of the above.
 */
export type ExchangeStepName =
  | 'request'
  | 'presentation'
  | 'offer'
  | 'federation'
  | 'authorization'
  | 'issuance'
  | 'storage'
  | 'notification'
  | 'status'
  | 'other'

/**
 * A request as the wallet sent it, to the counterparty's own URL. Header names are lowercase; every header is kept,
 * `authorization` and `dpop` included. A body whose content type is not text is base64 with `encoding: 'base64'`.
 */
export interface ExchangeRequest {
  method: string
  url: string
  headers: Record<string, string>
  body?: string
  encoding?: 'base64'
  /**
   * The body before medusa encrypted it, when the request was sent as a JWE: an encrypted credential request, or the
   * Authorization Response (or Error Response) of `direct_post.jwt`, as JSON.
   */
  plaintext?: string
  /** ISO 8601 time the request was sent. */
  at: string
}

/** The counterparty's answer, recorded like the request. */
export interface ExchangeResponse {
  status: number
  statusText?: string
  headers: Record<string, string>
  body?: string
  encoding?: 'base64'
  /** The body as medusa decrypted it, when the answer was a JWE (credential response encryption). */
  plaintext?: string
  /** ISO 8601 time the response headers arrived. */
  at: string
}

/** One HTTP round trip: the response, or the error when the request never got one (network failure, CORS...). */
export interface ExchangeMessage {
  request: ExchangeRequest
  response?: ExchangeResponse
  error?: { message: string; at: string }
}

export interface ExchangeStep {
  name: ExchangeStepName
  startedAt: string
  finishedAt?: string
  messages: ExchangeMessage[]
  /** Set when the step threw. */
  error?: { name: string; message: string }
}

/** Why an exchange failed: the error core threw, with what the counterparty answered when known. */
export interface ExchangeError {
  name: string
  message: string
  /**
   * The `response` of the error (IssuanceError, StatusCheckError, PresentationRequestError, PresentationError: the
   * counterparty's answer) or `TxCodeRequiredError.txCode`, as plain JSON.
   */
  detail?: unknown
  /**
   * For a `verification`: the OpenID4VP 1.0 §8.5 error code of the failure (`errorCode` of PresentationRequestError,
   * NoMatchingCredentialError or PresentationError), whether or not medusa sent it to the verifier
   * (`verification.errorResponse` says), or, when the verifier refused the response, the `error` its answer carries.
   */
  code?: string
}

/**
 * Everything the wallet sent to a counterparty and everything it answered during one flow, in steps. Stored in the
 * wallet in clear, tokens and credentials included: medusa is a test wallet.
 */
export interface Exchange {
  id: string
  kind: ExchangeKind
  status: ExchangeStatus
  startedAt: string
  finishedAt?: string
  /**
   * The credential issuer URL, once the offer names it; for a `status` exchange, the status list uri; for a
   * `verification`, the verifier's effective client id (`x509_hash:...`), once the request is resolved.
   */
  counterparty?: string
  /** The credential offer URI as given to `resolveOffer`. */
  offer?: string
  /** For a `verification`: the authorization request URI as given to `resolveRequest`. */
  request?: string
  /**
   * Credentials stored during the exchange, even when it failed afterwards; for a `notification` exchange, the
   * credential it told the issuer about; for a `status` exchange, the credential whose status it checked; for a
   * `verification`, the credentials presented, set when the presentation is sent, so a refused one still names them.
   */
  credentialIds: string[]
  error?: ExchangeError
  /** For an issuance: what the issuer's OpenID Federation trust chain says of it, once the `federation` step ran. */
  issuerTrust?: IssuerTrust
  /**
   * For an issuance: the key attestations obtained for its proofs, in order, each with the attester that signed it.
   * Absent when no proof needed one.
   */
  keyAttestations?: KeyAttestationLog[]
  /** For a `verification`: whether the wallet's trust policy trusts the request's signer, once it is resolved. */
  verifierTrust?: VerifierTrust
  /**
   * For a `verification`: the request, the presentation or Error Response and the verifier's answer, decoded (see
   * VerificationLog), beside the HTTP messages of the steps.
   */
  verification?: VerificationLog
  /**
   * Everything medusa found during the flow (Finding: code, severity, area, the spec it cites, the step it was found
   * in), always kept whatever the frontends show and whether strict mode is on. Empty when there is none.
   */
  findings: Finding[]
  /**
   * For a `verification`: the interoperability profiles it was checked against (`haip`, OpenID4VC HAIP 1.0), report
   * only. Of a request that was not answered, or failed to resolve, the rules the request decides alone.
   */
  profiles?: ExchangeProfiles
  steps: ExchangeStep[]
}

export interface ExchangeFilter {
  kind?: ExchangeKind
}

/** The stored exchanges. Deleting an exchange leaves its credentials in the wallet. */
export interface ExchangeLog {
  /** Newest first. */
  list(filter?: ExchangeFilter): Promise<Exchange[]>
  get(id: string): Promise<Exchange | undefined>
  /** Does nothing when there is no exchange with this id. */
  delete(id: string): Promise<void>
  deleteAll(filter?: ExchangeFilter): Promise<void>
}
