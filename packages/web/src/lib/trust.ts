import type { IssuerTrust, VerifierTrust } from '@medusa-wallet/core'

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
    const policy =
      trust.metadata.policy === 'applied'
        ? " The wallet applied the federation's metadata policy before comparing."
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
  const mismatch =
    trust.metadata && !trust.metadata.matches
      ? ` Without the metadata policy, the metadata the federation gives the issuer differs from the metadata the wallet used, in ${trust.metadata.differences.join(', ')}.`
      : ''
  return {
    variant: 'warning',
    title: 'Issuer trust chain invalid',
    detail: `${sentence(trust.reason)}${mismatch} ${REPORT_ONLY}`,
  }
}

const VERIFIER_REPORT_ONLY =
  'The wallet presents to the verifier either way, unless strict mode is on for trust: verifier trust is report only.'

/**
 * How an alert shows whether the wallet trusts whoever signed a presentation request, through its verifier trust
 * anchors or its federation's, or by its client id.
 */
export function verifierTrustView(trust: VerifierTrust): TrustView {
  if (trust.status === 'trusted' && trust.clientId) {
    return {
      variant: 'success',
      title: `Verifier trusted by its client id, ${trust.anchor}`,
      detail:
        "The request is signed by a key bound to its client id, one of the wallet's trusted client identifiers (Settings).",
    }
  }
  if (trust.status === 'trusted') {
    return {
      variant: 'success',
      title: `Verifier trusted via ${trust.anchor}`,
      detail:
        "The request's signer reaches one of the wallet's anchors: a verifier trust anchor (Settings) or a federation trust anchor.",
    }
  }
  if (trust.status === 'unknown') {
    return {
      variant: 'info',
      title: trust.unreachable ? 'Verifier trust unknown: federation unreachable' : 'Verifier not trusted',
      detail: `${sentence(trust.reason)} ${VERIFIER_REPORT_ONLY}`,
    }
  }
  // Invalid: the request does not authenticate its verifier (a signature or a client id that fails), or its chain is
  // broken.
  return {
    variant: 'warning',
    title: 'Verifier invalid',
    detail: `${sentence(trust.reason)} ${VERIFIER_REPORT_ONLY}`,
  }
}
