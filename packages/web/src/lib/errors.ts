import { type ExchangeError, IssuanceError, StatusCheckError } from '@medusa-wallet/core'

export interface ErrorView {
  /** The error class name, e.g. `IssuanceError`. */
  name: string
  /** The message as thrown: it can span several lines. */
  message: string
  /** What the issuer sent back, pretty-printed, when the error carries it. */
  response: string | undefined
  /** What `response` holds: the issuer's answer, or other detail a stored exchange error kept. */
  responseLabel: string
}

const ISSUER_RESPONSE = 'Issuer response'
const STATUS_LIST_RESPONSE = 'Status list response'

export function describeError(error: unknown): ErrorView {
  if (error instanceof StatusCheckError) {
    const response = error.response === undefined ? undefined : toJson(error.response)
    return { name: error.name, message: error.message, response, responseLabel: STATUS_LIST_RESPONSE }
  }
  if (error instanceof Error) {
    const response = error instanceof IssuanceError && error.response !== undefined ? toJson(error.response) : undefined
    return { name: error.name, message: error.message, response, responseLabel: ISSUER_RESPONSE }
  }
  return { name: 'Error', message: String(error), response: undefined, responseLabel: ISSUER_RESPONSE }
}

/** The error an exchange stored: its `detail` is the issuer's answer for an `IssuanceError`, other detail otherwise. */
export function describeExchangeError(error: ExchangeError): ErrorView {
  return {
    name: error.name,
    message: error.message,
    response: error.detail === undefined ? undefined : toJson(error.detail),
    responseLabel:
      error.name === 'IssuanceError'
        ? ISSUER_RESPONSE
        : error.name === 'StatusCheckError'
          ? STATUS_LIST_RESPONSE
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
