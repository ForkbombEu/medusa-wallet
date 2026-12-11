import type { CredentialStatus } from './credentials/status.js'
import type { PresentationErrorCode, SentErrorResponse, VerifierResponse } from './presentation/types.js'

/** Base class for every error core throws, so frontends can tell expected failures from bugs. */
export class MedusaError extends Error {
  override name = 'MedusaError'
}

/** The wallet store could not be opened or created, e.g. because the key is wrong. */
export class WalletOpenError extends MedusaError {
  override name = 'WalletOpenError'
}

export class CredentialNotFoundError extends MedusaError {
  override name = 'CredentialNotFoundError'

  constructor(readonly credentialId: string) {
    super(`No credential with id ${credentialId}`)
  }
}

/** The input is not a credential format medusa can parse (SD-JWT VC or mdoc). */
export class UnsupportedCredentialError extends MedusaError {
  override name = 'UnsupportedCredentialError'
}

/** The credential offer could not be parsed, fetched, or its issuer metadata resolved. */
export class OfferResolutionError extends MedusaError {
  override name = 'OfferResolutionError'
}

/** The offer requires a transaction code (tx_code) and none was given. */
export class TxCodeRequiredError extends MedusaError {
  override name = 'TxCodeRequiredError'

  constructor(readonly txCode: TxCodeSpec) {
    super(`The offer requires a transaction code${txCode.description ? `: ${txCode.description}` : ''}`)
  }
}

/** A token or credential request was rejected; `response` holds what the issuer sent, when known. */
export class IssuanceError extends MedusaError {
  override name = 'IssuanceError'

  constructor(
    message: string,
    readonly response: unknown,
    options?: ErrorOptions,
  ) {
    super(message, options)
  }
}

/** An OpenID Federation trust anchor's keys could not be fetched, or are not usable as a trust anchor's. */
export class TrustAnchorError extends MedusaError {
  override name = 'TrustAnchorError'
}

/**
 * A credential's status could not be checked: it carries no status list reference medusa can follow, or the Status
 * List Token could not be fetched or verified. The status is unknown, not invalid. `exchangeId` names the `status`
 * exchange that logged the attempt, when a request was sent; `response` holds the body of an error answer.
 */
export class StatusCheckError extends MedusaError {
  override name = 'StatusCheckError'
  readonly exchangeId: string | undefined
  readonly response: unknown

  constructor(message: string, options: ErrorOptions & { exchangeId?: string | undefined; response?: unknown } = {}) {
    const { exchangeId, response, ...errorOptions } = options
    super(message, errorOptions)
    this.exchangeId = exchangeId
    this.response = response
  }
}

/**
 * Status is enforced (`enforceStatus`) and the credential's status, established from its Status List Token, is not
 * VALID: INVALID (revoked), SUSPENDED or application-specific. `status` is the whole result of the check, and
 * `exchangeId` the `status` exchange that logged it.
 */
export class StatusNotValidError extends MedusaError {
  override name = 'StatusNotValidError'
  readonly exchangeId: string

  constructor(readonly status: CredentialStatus) {
    super(
      `Status is enforced, and the credential's status is ${status.status} (0x${status.value.toString(16).padStart(2, '0')}) in ${status.uri} at index ${status.idx}`,
    )
    this.exchangeId = status.exchangeId
  }
}

/**
 * Where a presentation failure was logged, and the Error Response medusa sent the verifier about it, when the caller
 * asked it to (`notifyVerifier`).
 */
export interface PresentationFailureOptions extends ErrorOptions {
  /** The `verification` exchange that logged the failure. */
  exchangeId?: string | undefined
  sentErrorResponse?: SentErrorResponse | undefined
}

/**
 * An OpenID4VP authorization request could not be resolved: not a request medusa can parse, a Request Object that
 * cannot be fetched or does not verify, a client id prefix, response mode or response type medusa does not support, a
 * malformed DCQL query or `transaction_data`. `errorCode` is the OpenID4VP 1.0 §8.5 code the failure maps to;
 * `exchangeId` names the failed `verification` exchange; `response` holds the body of an error answer to the
 * `request_uri` fetch; `sentErrorResponse` says how telling the verifier went, with `notifyVerifier`.
 */
export class PresentationRequestError extends MedusaError {
  override name = 'PresentationRequestError'
  readonly exchangeId: string | undefined
  readonly response: unknown
  readonly sentErrorResponse: SentErrorResponse | undefined

  constructor(
    message: string,
    readonly errorCode: PresentationErrorCode,
    options: PresentationFailureOptions & { response?: unknown } = {},
  ) {
    const { exchangeId, response, sentErrorResponse, ...errorOptions } = options
    super(message, errorOptions)
    this.exchangeId = exchangeId
    this.response = response
    this.sentErrorResponse = sentErrorResponse
  }
}

/**
 * Presenting or declining failed: the verifier refused the Authorization Response or Error Response (`response` holds
 * its HTTP status and body), it could not be built or sent, or the choice is not one the request accepts (`response`
 * undefined). `errorCode` is the OpenID4VP 1.0 §8.5 code a failure before anything was sent maps to (e.g.
 * `invalid_transaction_data`); undefined for a refusal by the verifier, a failure to send, or a choice the caller got
 * wrong.
 */
export class PresentationError extends MedusaError {
  override name = 'PresentationError'
  readonly exchangeId: string | undefined
  readonly errorCode: PresentationErrorCode | undefined
  readonly sentErrorResponse: SentErrorResponse | undefined

  constructor(
    message: string,
    readonly response: VerifierResponse | undefined,
    options: PresentationFailureOptions & { errorCode?: PresentationErrorCode | undefined } = {},
  ) {
    const { exchangeId, errorCode, sentErrorResponse, ...errorOptions } = options
    super(message, errorOptions)
    this.exchangeId = exchangeId
    this.errorCode = errorCode
    this.sentErrorResponse = sentErrorResponse
  }
}

/**
 * No credential in the wallet satisfies a query the request needs: `queryIds` lists them. `errorCode` is
 * `access_denied`, or `vp_formats_not_supported` when the request asks for no format medusa presents.
 */
export class NoMatchingCredentialError extends MedusaError {
  override name = 'NoMatchingCredentialError'
  readonly exchangeId: string | undefined
  readonly errorCode: PresentationErrorCode
  readonly sentErrorResponse: SentErrorResponse | undefined

  constructor(
    readonly queryIds: string[],
    options: PresentationFailureOptions & { errorCode?: PresentationErrorCode | undefined } = {},
  ) {
    const { exchangeId, errorCode = 'access_denied', sentErrorResponse, ...errorOptions } = options
    super(
      `No credential in the wallet satisfies the ${queryIds.length === 1 ? 'query' : 'queries'} ${queryIds.join(', ')}`,
      errorOptions,
    )
    this.exchangeId = exchangeId
    this.errorCode = errorCode
    this.sentErrorResponse = sentErrorResponse
  }
}

export interface TxCodeSpec {
  inputMode?: 'numeric' | 'text'
  length?: number
  description?: string
}
