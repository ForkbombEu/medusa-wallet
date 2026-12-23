import type { CredentialStatus } from './credentials/status.js'
import type { Finding } from './findings.js'
import type { ExchangeProfiles } from './presentation/haip.js'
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

/**
 * The input is not a credential format medusa can parse (SD-JWT VC or mdoc). `findings` are the rules it breaks, when
 * medusa could tell: an imported SD-JWT VC with a Disclosure no digest references.
 */
export class UnsupportedCredentialError extends MedusaError {
  override name = 'UnsupportedCredentialError'
  findings: Finding[] = []
}

/**
 * The credential offer could not be parsed, fetched, or its issuer metadata resolved. `findings` are what the issuer
 * assessment found before the resolution failed (see `STANDARDS.md`, Findings and strict mode), and `exchangeId` names
 * the issuance exchange that logged it.
 */
export class OfferResolutionError extends MedusaError {
  override name = 'OfferResolutionError'
  exchangeId: string | undefined = undefined
  findings: Finding[] = []
}

/** The offer requires a transaction code (tx_code) and none was given. */
export class TxCodeRequiredError extends MedusaError {
  override name = 'TxCodeRequiredError'

  constructor(readonly txCode: TxCodeSpec) {
    super(`The offer requires a transaction code${txCode.description ? `: ${txCode.description}` : ''}`)
  }
}

/**
 * A token or credential request was rejected, or the wallet provider gave no usable key attestation for it; `response`
 * holds what the issuer, or the provider, sent, when known. Once the flow call fails, `exchangeId` names the issuance
 * exchange that logged it and `findings` are every finding of that exchange, the issuer assessment's included.
 */
export class IssuanceError extends MedusaError {
  override name = 'IssuanceError'
  exchangeId: string | undefined = undefined
  findings: Finding[] = []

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
 * A credential's status could not be established: it carries no status list reference medusa can follow, or the
 * Status List Token could not be fetched or verified. The status is unknown, not invalid, whether strict mode is on or
 * not. `credentials.checkStatus` does not throw it: it returns `established: false` with the reason, and logs this
 * error as its `status` exchange's. `exchangeId` names that exchange; `response` holds the body of an error answer.
 */
export class StatusCheckError extends MedusaError {
  override name = 'StatusCheckError'
  readonly exchangeId: string | undefined
  readonly response: unknown
  /** The code of the finding it is reported as on receipt, e.g. `status.unreachable` (see `STANDARDS.md`). */
  readonly code: string

  constructor(
    message: string,
    options: ErrorOptions & { exchangeId?: string | undefined; response?: unknown; code?: string } = {},
  ) {
    const { exchangeId, response, code = 'status.unverifiable', ...errorOptions } = options
    super(message, errorOptions)
    this.exchangeId = exchangeId
    this.response = response
    this.code = code
  }
}

/**
 * Strict mode (`WalletOptions.strict`) is on for the area of at least one `error` finding, so the flow is refused, on
 * the protocol's failure path: an issuance refused for its issuer assessment (or federation trust) sends no PAR or
 * token request; one refused later stores nothing and tells the issuer `credential_failure`; a status check
 * fails; a presentation request is not answered, and the verifier hears an Error Response only with
 * `notifyVerifier`. `findings` are those it was refused for (every finding stays in the exchange log); `exchangeId`
 * names the exchange that logged it; `status` is the result of a refused on-demand check, established or not;
 * `errorCode` is the OpenID4VP 1.0 §8.5 code a refused presentation request maps to, and `profiles` what that request
 * makes of HAIP 1.0.
 */
export class StrictModeError extends MedusaError {
  override name = 'StrictModeError'
  profiles: ExchangeProfiles | undefined = undefined
  readonly exchangeId: string | undefined
  readonly status: CredentialStatus | undefined
  readonly errorCode: PresentationErrorCode | undefined
  readonly sentErrorResponse: SentErrorResponse | undefined

  constructor(
    readonly findings: Finding[],
    options: PresentationFailureOptions & {
      status?: CredentialStatus | undefined
      errorCode?: PresentationErrorCode | undefined
    } = {},
  ) {
    const { exchangeId, status, errorCode, sentErrorResponse, ...errorOptions } = options
    const areas = [...new Set(findings.map((finding) => finding.area))].join(', ')
    super(
      `Strict mode (${areas}) refuses it: ${findings.map((finding) => `${finding.message} [${finding.code}]`).join('; ')}`,
      errorOptions,
    )
    this.exchangeId = exchangeId
    this.status = status
    this.errorCode = errorCode
    this.sentErrorResponse = sentErrorResponse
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
 * `request_uri` fetch; `sentErrorResponse` says how telling the verifier went, with `notifyVerifier`. Once the
 * resolution fails, `findings` are every finding of that exchange: what the request was found with before it failed
 * (the verifier's trust, the Request Object, the DCQL query), as the exchange log keeps them, and `profiles` what the
 * request, as far as it could be read, makes of HAIP 1.0.
 */
export class PresentationRequestError extends MedusaError {
  override name = 'PresentationRequestError'
  findings: Finding[] = []
  profiles: ExchangeProfiles | undefined = undefined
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
 * What an OpenID4VP request asks for that medusa refuses by design (`STANDARDS.md`, To confirm): `siopv2`, a
 * `response_type` with `id_token` (Self-Issued OpenID Provider v2); `authorization_code`, `response_type` `code`;
 * `multisigned_request`, a Request Object in the JWS JSON Serialization (the Digital Credentials API's
 * `openid4vp-v1-multisigned`), which Credo 0.8.0-alpha cannot parse.
 */
export type UnsupportedPresentationFeature = 'siopv2' | 'authorization_code' | 'multisigned_request'

/**
 * A PresentationRequestError for a request medusa refuses by design, named by `feature`, with the OpenID4VP 1.0 §8.5
 * code it maps to (`unsupported_response_type`, `invalid_request_object`).
 */
export class UnsupportedPresentationRequestError extends PresentationRequestError {
  override name = 'UnsupportedPresentationRequestError'

  constructor(
    readonly feature: UnsupportedPresentationFeature,
    message: string,
    errorCode: PresentationErrorCode,
    options: PresentationFailureOptions & { response?: unknown } = {},
  ) {
    super(message, errorCode, options)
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
