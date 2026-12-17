import { Kms, TypedArrayEncoder, X509Certificate } from '@credo-ts/core'
import type { OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import type { PresentationRequestSigner, SignerCertificate } from './types.js'

type CredoSigner = NonNullable<OpenId4VpResolvedAuthorizationRequest['signedAuthorizationRequest']>['signer']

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

/**
 * Who signed a DC API Request Object, from what Credo verified it with (`dc-api.ts`): the `x5c` chain, a DID URL, or a
 * bare key. A request to a `response_uri` is verified by medusa (`resolve.ts`).
 */
export function requestSigner(signer: CredoSigner, alg: string): PresentationRequestSigner {
  const thumbprint = TypedArrayEncoder.toBase64Url(
    Kms.PublicJwk.fromUnknown(signer.publicJwk).getJwkThumbprint('sha-256'),
  )
  if (signer.method === 'x5c') return { method: 'x5c', alg, chain: signer.x5c.map(signerCertificate), thumbprint }
  if (signer.method === 'did') return { method: 'did', alg, didUrl: signer.didUrl, thumbprint }
  return { method: 'jwk', alg, thumbprint }
}
