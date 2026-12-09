import type { CredentialStatus } from './credentials/status.js'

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

export interface TxCodeSpec {
  inputMode?: 'numeric' | 'text'
  length?: number
  description?: string
}
