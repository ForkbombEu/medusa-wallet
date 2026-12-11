import type { IssuerTrust } from '@medusa-wallet/core'

export interface TrustView {
  variant: 'success' | 'warning' | 'info'
  title: string
  detail: string
}

const REPORT_ONLY = 'The wallet does not refuse an issuer for it: issuer trust is report only.'

// core's reasons start lowercase, or with a URL, which keeps its case.
const sentence = (text: string) =>
  `${/^https?:/.test(text) ? text : `${text.charAt(0).toUpperCase()}${text.slice(1)}`}${text.endsWith('.') ? '' : '.'}`

/** How an alert shows the issuer's federation trust: trusted with matching metadata is the only success. */
export function trustView(trust: IssuerTrust): TrustView {
  if (trust.status === 'trusted') {
    const title = `Issuer trusted via ${trust.anchor}`
    const policy = trust.metadata.policyIgnored
      ? ' The chain has a metadata policy, which the wallet does not apply.'
      : ''
    if (!trust.metadata.matches) {
      return {
        variant: 'warning',
        title,
        detail: `The metadata the federation gives the issuer differs from the metadata the wallet used, in ${trust.metadata.differences.join(', ')}.${policy}`,
      }
    }
    return {
      variant: 'success',
      title,
      detail: `Every statement from the issuer up to the anchor verifies, and the federation gives the issuer the metadata the wallet used.${policy}`,
    }
  }
  if (trust.status === 'unknown') {
    return {
      variant: 'info',
      title: trust.unreachable ? 'Issuer trust unknown: federation unreachable' : 'Issuer not in a known federation',
      detail: `${sentence(trust.reason)} ${REPORT_ONLY}`,
    }
  }
  return { variant: 'warning', title: 'Issuer trust chain invalid', detail: `${sentence(trust.reason)} ${REPORT_ONLY}` }
}
