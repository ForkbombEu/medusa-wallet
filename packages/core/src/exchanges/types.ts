import type { IssuerTrust } from '../federation/types.js'

/**
 * What the wallet was doing: receiving credentials (OpenID4VCI), telling an issuer later what became of one
 * (`notification`: the OpenID4VCI notification endpoint, today `credential_deleted`), checking a credential's status
 * against its Status List Token (`status`), or, later, presenting them (OpenID4VP).
 */
export type ExchangeKind = 'issuance' | 'notification' | 'status' | 'verification'

/** `pending` while an authorization code flow waits for the login between its two calls. */
export type ExchangeStatus = 'pending' | 'succeeded' | 'failed'

/**
 * The phase of a flow a message belongs to:
 * - `offer`: resolving the credential offer and the issuer and authorization server metadata.
 * - `federation`: resolving the issuer's OpenID Federation trust chain (entity statements). Report only: whatever it
 *   finds, kept in `Exchange.issuerTrust`, the flow goes on.
 * - `authorization`: pushed authorization request, authorization redirects, token request (DPoP nonce retries included).
 * - `issuance`: nonce and credential requests, and what Credo fetches to verify the credentials.
 * - `storage`: storing the received credentials.
 * - `notification`: telling the issuer which credentials were stored (OpenID4VCI notification endpoint). Its error
 *   does not fail the exchange: the credentials are stored already.
 * - `status`: fetching a credential's Status List Token (and its aggregation), the only step of a `status` exchange;
 *   in an `issuance` exchange, the check of the received credentials that point at a status list, before any is
 *   stored. Without `enforceStatus` what it finds wrong is its error, a warning that does not fail the exchange; with
 *   it, a refused credential fails the step and the exchange with IssuanceError.
 * - `other`: requests made during an exchange outside any of the above.
 */
export type ExchangeStepName =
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
  /** The body before medusa encrypted it, when the request was sent as a JWE (credential request encryption). */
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
  /** `IssuanceError.response` or `TxCodeRequiredError.txCode`, as plain JSON. */
  detail?: unknown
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
  /** The credential issuer URL, once the offer names it; for a `status` exchange, the status list uri. */
  counterparty?: string
  /** The credential offer URI as given to `resolveOffer`. */
  offer?: string
  /**
   * Credentials stored during the exchange, even when it failed afterwards; for a `notification` exchange, the
   * credential it told the issuer about; for a `status` exchange, the credential whose status it checked.
   */
  credentialIds: string[]
  error?: ExchangeError
  /** For an issuance: what the issuer's OpenID Federation trust chain says of it, once the `federation` step ran. */
  issuerTrust?: IssuerTrust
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
