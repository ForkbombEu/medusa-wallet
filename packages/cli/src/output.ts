import {
  describeIssuerTrust,
  type IssuerTrust,
  NoMatchingCredentialError,
  PresentationError,
  PresentationRequestError,
  StatusCheckError,
  StatusNotValidError,
} from '@medusa-wallet/core'

// mdoc claims can hold CBOR bytes, maps and big integers; render them as plain JSON.
function toJsonValue(_key: string, value: unknown): unknown {
  if (value instanceof Uint8Array) return Buffer.from(value).toString('base64url')
  if (value instanceof Map) return Object.fromEntries(value)
  if (typeof value === 'bigint') return value.toString()
  return value
}

export const toJson = (value: unknown): string => `${JSON.stringify(value, toJsonValue, 2)}\n`

/** The stderr line for a notification the issuer did not get; the exchange holds its request and answer. */
export const unnotified = (message: string, exchangeId: string): string =>
  `warning: the issuer was not notified: ${message} (exchanges show ${exchangeId})\n`

/**
 * The stderr line with what the issuer's federation trust chain says of it, report only; the exchange holds the chain
 * and the federation requests. A trusted chain whose metadata differs from what medusa used says which parameters.
 */
export function trustNote(trust: IssuerTrust, exchangeId: string): string {
  const differs =
    trust.status === 'trusted' && !trust.metadata.matches
      ? `; the issuer metadata differs from the federation's in ${trust.metadata.differences.join(', ')}`
      : ''
  return `trust: ${describeIssuerTrust(trust)}${differs} (exchanges show ${exchangeId})\n`
}

/** The exchange that logged a failure, for `exchanges show`: status checks and presentations name it. */
export function loggedExchange(error: Error): string | undefined {
  if (
    error instanceof StatusCheckError ||
    error instanceof StatusNotValidError ||
    error instanceof PresentationRequestError ||
    error instanceof PresentationError ||
    error instanceof NoMatchingCredentialError
  ) {
    return error.exchangeId || undefined
  }
  return undefined
}

/**
 * What a presentation failure carries beyond its message, as JSON for stderr: the OpenID4VP 1.0 §8.5 `errorCode` it
 * maps to, the answer it got (`response`: the verifier's, or the `request_uri` fetch's), and the Error Response sent
 * to the verifier with `--notify-verifier` (`sentErrorResponse`). Empty for any other error, or when there is none.
 */
export function presentationFailureDetail(error: Error): string {
  if (
    !(
      error instanceof PresentationRequestError ||
      error instanceof PresentationError ||
      error instanceof NoMatchingCredentialError
    )
  ) {
    return ''
  }
  const response = error instanceof NoMatchingCredentialError ? undefined : error.response
  const detail = {
    ...(error.errorCode && { errorCode: error.errorCode }),
    ...(response !== undefined && { response }),
    ...(error.sentErrorResponse && { sentErrorResponse: error.sentErrorResponse }),
  }
  return Object.keys(detail).length > 0 ? toJson(detail) : ''
}
