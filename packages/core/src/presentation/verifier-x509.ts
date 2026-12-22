import { type AgentContext, CredoWebCrypto, X509Certificate } from '@credo-ts/core'
import type { Finding } from '../findings.js'
import type { VerifierTrust } from './types.js'

/**
 * Checks of the X.509 chain a verifier signs with (a Request Object's `x5c`, or its Verifier Attestation's), apart from
 * the chain received credentials are verified with: report only, as findings of area `trust` in the `request` step.
 * The Request Object signature itself is verified with the leaf key wherever the chain leads (`resolve.ts`): a broken,
 * expired or untrusted chain is a finding, not a failed resolution, so a test can see what the verifier sent.
 */

export const HAIP = 'OpenID4VC HAIP 1.0 §5'
const RFC_5280 = 'RFC 5280 §6.1'

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/** A finding of area `trust` in the `request` step, its code under `prefix` (`trust.verifier`, ...). */
export function trustFinding(
  prefix: string,
  code: string,
  severity: Finding['severity'],
  message: string,
  spec?: string,
): Finding {
  return {
    code: `${prefix}.${code}`,
    severity,
    message,
    ...(spec !== undefined && { spec }),
    step: 'request',
    area: 'trust',
  }
}

/**
 * Reads the verifier trust anchors as configured: PEM or base64 DER certificates. Throws, naming the first unreadable
 * one, so a wallet refuses to open with a broken setting.
 */
export function readVerifierTrustAnchors(anchors: readonly string[]): X509Certificate[] {
  return anchors.map((anchor, index) => {
    try {
      return X509Certificate.fromEncodedCertificate(anchor.trim())
    } catch (error) {
      throw new TypeError(
        `Verifier trust anchor ${index + 1} is not a PEM or base64 DER certificate: ${errorMessage(error)}`,
      )
    }
  })
}

/** Why `anchor` cannot be a verifier trust anchor (not a PEM or base64 DER certificate), or undefined when it can. */
export function verifierTrustAnchorProblem(anchor: string): string | undefined {
  try {
    X509Certificate.fromEncodedCertificate(anchor.trim())
    return undefined
  } catch (error) {
    return `not a PEM or base64 DER certificate: ${errorMessage(error)}`
  }
}

/** Whether `issuer` signed `certificate`, its validity dates aside. */
export async function signedBy(
  webCrypto: CredoWebCrypto,
  certificate: X509Certificate,
  issuer: X509Certificate,
): Promise<boolean> {
  if (certificate.issuer !== issuer.subject) return false
  const { notBefore, notAfter } = certificate.data
  // Inside the validity period, so only the signature is checked.
  const verificationDate = new Date((notBefore.getTime() + notAfter.getTime()) / 2)
  try {
    await certificate.verify({ publicJwk: issuer.publicJwk, verificationDate }, webCrypto)
    return true
  } catch {
    return false
  }
}

export interface X509ChainCheck {
  trust: VerifierTrust
  findings: Finding[]
}

export interface X509ChainCheckOptions {
  /** The finding code prefix: `trust.verifier` for a Request Object, `trust.verifier_attestation` for an attestation. */
  prefix: string
  /** What the chain signs, for messages: `the request`, `the Verifier Attestation`. */
  what: string
  /**
   * The verifier trust anchors. None means the chain is not checked against anchors: `anchors_not_configured`, an
   * `error` by default, since OpenID4VP 1.0 §5.9.3 has the wallet validate the trust chain of an `x509_*` request.
   */
  anchors: readonly X509Certificate[]
  /** The severity of `anchors_not_configured`, `error` by default: `info` where another finding carries the error. */
  unanchored?: Finding['severity']
  /**
   * The severity of `untrusted` and `x5c_chain_incomplete`, a chain the configured anchors do not reach: `error` by
   * default, since OpenID4VP 1.0 §5.9.3 has the wallet validate the trust chain of an `x509_*` request; `warning` where
   * another finding carries the error.
   */
  unreached?: Finding['severity']
  now?: Date
}

/**
 * Checks an `x5c` chain, leaf first: every certificate readable and current, each signed by the next, no self-signed
 * leaf and no trust anchor inside it (HAIP), and the last one issued by, or being, a verifier trust anchor. A leaf that
 * is itself an anchor (direct trust, pinning) is medusa policy, not a trust anchor as RFC 5280 describes one (a CA): it
 * is trusted with a warning, since no chain to a CA was checked; a trusted client id (`verifier-client-id.ts`, OpenID4VP
 * 1.0 §5.9.3) is the standard way to trust one verifier.
 */
export async function checkX509Chain(
  agentContext: AgentContext,
  x5c: readonly string[],
  { prefix, what, anchors, unanchored = 'error', unreached = 'error', now = new Date() }: X509ChainCheckOptions,
): Promise<X509ChainCheck> {
  const checkedAt = now.toISOString()
  const findings: Finding[] = []
  const finding = (code: string, severity: Finding['severity'], message: string, spec?: string) =>
    findings.push(trustFinding(prefix, code, severity, message, spec))

  let chain: X509Certificate[]
  try {
    chain = x5c.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
  } catch (error) {
    const reason = `a certificate of the x5c of ${what} cannot be read: ${errorMessage(error)}`
    finding('x5c_chain_broken', 'error', reason, RFC_5280)
    return { trust: { status: 'invalid', reason, checkedAt }, findings }
  }
  const webCrypto = new CredoWebCrypto(agentContext)
  const broken: string[] = []

  for (const certificate of chain) {
    const { notBefore, notAfter } = certificate.data
    if (notBefore.getTime() > now.getTime()) {
      const reason = `${certificate.subject} is not valid before ${notBefore.toISOString()}`
      finding('x5c_not_yet_valid', 'error', `the x5c of ${what}: ${reason}`, RFC_5280)
      broken.push(reason)
    }
    if (notAfter.getTime() < now.getTime()) {
      const reason = `${certificate.subject} expired at ${notAfter.toISOString()}`
      finding('x5c_expired', 'error', `the x5c of ${what}: ${reason}`, RFC_5280)
      broken.push(reason)
    }
  }
  for (let index = 0; index + 1 < chain.length; index++) {
    const certificate = chain[index] as X509Certificate
    const issuer = chain[index + 1] as X509Certificate
    if (!(await signedBy(webCrypto, certificate, issuer))) {
      const reason = `${certificate.subject} is not signed by the next certificate, ${issuer.subject}`
      finding('x5c_chain_broken', 'error', `the x5c of ${what} is broken: ${reason}`, RFC_5280)
      broken.push(reason)
    }
  }

  const leaf = chain[0] as X509Certificate
  const last = chain[chain.length - 1] as X509Certificate
  const lastSelfSigned = await signedBy(webCrypto, last, last)
  if (chain.length === 1 && lastSelfSigned) {
    finding('x5c_self_signed_leaf', 'warning', `${what} is signed by a self-signed certificate, ${leaf.subject}`, HAIP)
  } else if (lastSelfSigned) {
    finding(
      'x5c_includes_anchor',
      'warning',
      `the x5c of ${what} includes its trust anchor, the self-signed ${last.subject}`,
      HAIP,
    )
  } else {
    const isAnchor = (certificate: X509Certificate) => anchors.some((anchor) => anchor.equal(certificate))
    // The leaf is always in x5c: an anchor that is the leaf itself (direct trust, pinning) is medusa policy, reported as
    // a warning; a CA in the x5c that is an anchor breaks HAIP 1.0 §5, a warning too: HAIP binds a verifier that
    // declared it (`haip-vp://`), whose HAIP report makes the same rules errors (`haip.x5c_*`).
    const included = chain.slice(1).find(isAnchor)
    if (included) {
      finding(
        'x5c_includes_anchor',
        'warning',
        `the x5c of ${what} includes the trust anchor ${included.subject}`,
        HAIP,
      )
    } else if (isAnchor(leaf)) {
      finding(
        'x5c_leaf_is_anchor',
        'warning',
        `the verifier trust anchor is the certificate ${what} is signed with, ${leaf.subject} (direct trust, medusa policy): no chain to a CA was checked; a trusted client id is the standard alternative (OpenID4VP 1.0 §5.9.3)`,
        'medusa policy',
      )
    }
  }

  if (anchors.length === 0) {
    finding(
      'anchors_not_configured',
      unanchored,
      `the x5c of ${what} was not checked against verifier trust anchors: none configured, so its trust chain cannot be validated`,
      unanchored === 'error' ? 'OpenID4VP 1.0 §5.9.3' : undefined,
    )
    const reason = 'no verifier trust anchors configured'
    return {
      trust:
        broken.length > 0
          ? { status: 'invalid', reason: broken.join('; '), checkedAt }
          : { status: 'unknown', reason, checkedAt },
      findings,
    }
  }

  let anchor = chain.map((certificate) => anchors.find((candidate) => candidate.equal(certificate))).find(Boolean)
  if (!anchor) {
    for (const candidate of anchors) {
      if (await signedBy(webCrypto, last, candidate)) {
        anchor = candidate
        break
      }
    }
  }
  if (broken.length > 0) return { trust: { status: 'invalid', reason: broken.join('; '), checkedAt }, findings }
  if (anchor) {
    finding('trusted', 'info', `${what} is signed by a chain up to the verifier trust anchor ${anchor.subject}`)
    return { trust: { status: 'trusted', anchor: anchor.subject, checkedAt }, findings }
  }
  // Not trusted, as with no anchors configured: nothing vouches for the verifier, while `invalid` is for a chain that
  // breaks. An error by default (§5.9.3), so strict mode for `trust` refuses the request.
  const unreachedSpec = unreached === 'error' ? 'OpenID4VP 1.0 §5.9.3' : undefined
  if (lastSelfSigned) {
    const reason = `the root ${last.subject} is not a verifier trust anchor`
    finding('untrusted', unreached, `the x5c of ${what}: ${reason}`, unreachedSpec)
    return { trust: { status: 'unknown', reason, checkedAt }, findings }
  }
  const reason = `the chain ends at ${last.subject}, issued by ${last.issuer}, which is neither in the x5c nor a verifier trust anchor`
  finding('x5c_chain_incomplete', unreached, `the x5c of ${what}: ${reason}`, unreachedSpec ?? RFC_5280)
  return { trust: { status: 'unknown', reason, checkedAt }, findings }
}
