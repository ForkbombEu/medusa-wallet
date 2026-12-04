import { IssuanceError } from '@medusa-wallet/core'

export interface ErrorView {
  /** The error class name, e.g. `IssuanceError`. */
  name: string
  /** The message as thrown: it can span several lines. */
  message: string
  /** What the issuer sent back, pretty-printed, when the error carries it. */
  response: string | undefined
}

export function describeError(error: unknown): ErrorView {
  if (error instanceof Error) {
    const response = error instanceof IssuanceError && error.response !== undefined ? toJson(error.response) : undefined
    return { name: error.name, message: error.message, response }
  }
  return { name: 'Error', message: String(error), response: undefined }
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
