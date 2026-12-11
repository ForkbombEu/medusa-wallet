import { type AgentContext, Kms, TypedArrayEncoder, X509Certificate, X509Service } from '@credo-ts/core'
import type { OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import type { TrustPolicy } from '../agent.js'
import type { PresentationRequestSigner, SignerCertificate, VerifierTrust } from './types.js'

type CredoSigner = NonNullable<OpenId4VpResolvedAuthorizationRequest['signedAuthorizationRequest']>['signer']

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

export function signerCertificate(encoded: string): SignerCertificate {
  const certificate = X509Certificate.fromEncodedCertificate(encoded)
  const { notBefore, notAfter } = certificate.data
  return {
    subject: certificate.subject,
    issuer: certificate.issuer,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    sanDnsNames: certificate.sanDnsNames,
    sanUris: certificate.sanUriNames,
    der: certificate.toString('base64'),
  }
}

/** Who signed a Request Object, from what Credo verified it with: the `x5c` chain, a DID URL, or a bare key. */
export function requestSigner(signer: CredoSigner, alg: string): PresentationRequestSigner {
  const thumbprint = TypedArrayEncoder.toBase64Url(
    Kms.PublicJwk.fromUnknown(signer.publicJwk).getJwkThumbprint('sha-256'),
  )
  if (signer.method === 'x5c') return { method: 'x5c', alg, chain: signer.x5c.map(signerCertificate), thumbprint }
  if (signer.method === 'did') return { method: 'did', alg, didUrl: signer.didUrl, thumbprint }
  return { method: 'jwk', alg, thumbprint }
}

/**
 * Whether the trust policy (`WalletOptions.trust`) trusts the request's signer: a chain that verifies up to one of
 * the certificates it pins. Report only, and run apart from the verification of the request, which checks the
 * chain against its own root whatever the policy (`agent.ts`).
 */
export async function verifierTrust(
  agentContext: AgentContext,
  trust: TrustPolicy,
  signer: PresentationRequestSigner | undefined,
  x5c: string[] | undefined,
): Promise<VerifierTrust> {
  const checkedAt = new Date().toISOString()
  if (!signer) return { status: 'unknown', reason: 'the request is not signed', checkedAt }
  if (signer.method === 'did') {
    return {
      status: 'unknown',
      reason: `the request is signed by a DID (${signer.didUrl}), not a certificate`,
      checkedAt,
    }
  }
  if (signer.method === 'jwk' || !x5c) {
    return { status: 'unknown', reason: 'the request is signed by a bare key, not a certificate', checkedAt }
  }
  if (trust === 'presented-chain') {
    return {
      status: 'unknown',
      reason: 'the presented-chain trust policy vouches for no verifier: the chain was checked against its own root',
      checkedAt,
    }
  }
  let pinned: X509Certificate[]
  try {
    pinned = trust.certificates.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
  } catch (error) {
    return { status: 'invalid', reason: `a pinned certificate cannot be read: ${errorMessage(error)}`, checkedAt }
  }
  try {
    const [anchor] = await X509Service.validateCertificateChain(agentContext, {
      certificateChain: x5c,
      trustedCertificates: trust.certificates,
    })
    const pin = pinned.find((certificate) => anchor && certificate.equal(anchor))
    return { status: 'trusted', anchor: (pin ?? anchor)?.subject ?? 'a pinned certificate', checkedAt }
  } catch (error) {
    return {
      status: 'unknown',
      reason: `the chain does not verify up to a pinned certificate: ${errorMessage(error)}`,
      checkedAt,
    }
  }
}
