import { describeIssuerTrust, type IssuerTrust } from '@medusa-wallet/core'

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
