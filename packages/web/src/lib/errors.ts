import {
  type ExchangeError,
  IssuanceError,
  PresentationError,
  PresentationRequestError,
  StatusCheckError,
} from '@medusa-wallet/core'
import { describeSentErrorResponse, presentationFailure } from './presentation.js'

export interface ErrorView {
  /** The error class name, e.g. `IssuanceError`. */
  name: string
  /** The message as thrown: it can span several lines. */
  message: string
  /** What the issuer sent back, pretty-printed, when the error carries it. */
  response: string | undefined
  /** What `response` holds: the issuer's or the verifier's answer, or other detail a stored exchange error kept. */
  responseLabel: string
  /** The OpenID4VP 1.0 §8.5 error code a presentation failure maps to. */
  errorCode?: string | undefined
  /** With `notifyVerifier`: what the wallet sent the verifier about the failure, and how it went. */
  sentErrorResponse?: string | undefined
}

const ISSUER_RESPONSE = 'Issuer response'
const STATUS_LIST_RESPONSE = 'Status list response'
const VERIFIER_RESPONSE = 'Verifier response'
const VERIFIER_ERRORS = ['PresentationRequestError', 'PresentationError', 'NoMatchingCredentialError']

export function describeError(error: unknown): ErrorView {
  const failure = presentationFailure(error)
  if (failure) {
    const view = describeOne(error)
    return {
      ...view,
      errorCode: failure.errorCode,
      sentErrorResponse: failure.sentErrorResponse && describeSentErrorResponse(failure.sentErrorResponse),
    }
  }
  return describeOne(error)
}

function describeOne(error: unknown): ErrorView {
  if (error instanceof StatusCheckError) {
    const response = error.response === undefined ? undefined : toJson(error.response)
    return { name: error.name, message: error.message, response, responseLabel: STATUS_LIST_RESPONSE }
  }
  if (error instanceof PresentationRequestError || error instanceof PresentationError) {
    const response = error.response === undefined ? undefined : toJson(error.response)
    return { name: error.name, message: error.message, response, responseLabel: VERIFIER_RESPONSE }
  }
  if (error instanceof Error) {
    const response = error instanceof IssuanceError && error.response !== undefined ? toJson(error.response) : undefined
    return { name: error.name, message: error.message, response, responseLabel: ISSUER_RESPONSE }
  }
  return { name: 'Error', message: String(error), response: undefined, responseLabel: ISSUER_RESPONSE }
}

/**
 * The error an exchange stored: its `detail` is the counterparty's answer for an `IssuanceError`, a `StatusCheckError`
 * or a presentation error, other detail otherwise; `code` the OpenID4VP 1.0 §8.5 error code of a verification.
 */
export function describeExchangeError(error: ExchangeError): ErrorView {
  return {
    name: error.name,
    message: error.message,
    ...(error.code !== undefined && { errorCode: error.code }),
    response: error.detail === undefined ? undefined : toJson(error.detail),
    responseLabel:
      error.name === 'IssuanceError'
        ? ISSUER_RESPONSE
        : error.name === 'StatusCheckError'
          ? STATUS_LIST_RESPONSE
          : VERIFIER_ERRORS.includes(error.name)
            ? VERIFIER_RESPONSE
            : 'Detail',
  }
}

/** JSON for display: dates as ISO strings, bytes as hex, and no crash on values JSON cannot hold. */
export function toJson(value: unknown): string {
  try {
    return (
      JSON.stringify(
        value,
        (_key, item: unknown) => {
          if (item instanceof Uint8Array)
            return `0x${Array.from(item, (byte) => byte.toString(16).padStart(2, '0')).join('')}`
          if (typeof item === 'bigint') return item.toString()
          return item
        },
        2,
      ) ?? String(value)
    )
  } catch {
    return String(value)
  }
}
