import { type AgentContext, CredoWebCrypto, X509Certificate } from '@credo-ts/core'
import { getOid4vcCallbacks } from '@credo-ts/openid4vc'
import type { Finding, FindingSeverity } from '../findings.js'
import { signedBy } from '../presentation/verifier-x509.js'
import { verifyWithJwk } from '../presentation/verify-jws.js'
import { assessmentFinding, isObject, type SignedMetadataJwt } from './assessment-checks.js'
import { reachedAnchor } from './issuer-x509.js'

/*
 * The signature of signed Credential Issuer Metadata (OpenID4VCI 1.0 §12.2.3), verified by the issuer assessment itself
 * so a bad one is a finding, not the first error Credo throws. §12.2.3 has the wallet establish trust in the signer
 * and reject the signed metadata otherwise, and leaves the mechanism out of scope ("e.g. using JOSE header parameters
 * like x5c, kid or trust_chain"). medusa takes the key the way `@openid4vc/oauth2` 0.6.0 does (`jwtSignerFromJwt`), in
 * the same order, so it rejects what Credo would: `x5c` (its leaf; the chain checked as for a received credential:
 * current, each certificate signed by the next, reported against the issuer trust anchors when there are any), then
 * `trust_chain` (not evaluated), then a DID in `kid` (resolved through Credo), then `jwk` (verifies, but nothing vouches
 * for the key). Any other header names no key medusa can find. Findings of area `issuance`, step `offer`.
 */

const SPEC = 'OpenID4VCI 1.0 §12.2.3'
const POLICY = 'medusa policy'

/** What the signature check of signed metadata found, and whether the signature verifies with a key medusa found. */
export interface SignedMetadataVerification {
  findings: Finding[]
  /** The signature verifies with an established key, and, for `x5c`, the chain holds: Credo would accept it. */
  verified: boolean
}

export type SignedMetadataVerifier = (jwt: SignedMetadataJwt) => Promise<SignedMetadataVerification>

export interface SignedMetadataVerifierOptions {
  /** The issuer trust anchors, read (`readIssuerTrustAnchors`); none skips the anchor check, as on receipt. */
  anchors: readonly X509Certificate[]
  now?: () => Date
}

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const finding = (code: string, severity: FindingSeverity, message: string, spec: string) =>
  assessmentFinding(`vci.issuer_metadata.${code}`, severity, message, spec)

const signatureInvalid = (message: string) =>
  finding('signed_signature_invalid', 'error', message, `${SPEC}, RFC 7515 §5.2`)

const unresolved = (message: string): SignedMetadataVerification => ({
  findings: [
    finding(
      'signed_key_unresolved',
      'warning',
      `the signature of the signed Credential Issuer Metadata was not verified: ${message}`,
      SPEC,
    ),
  ],
  verified: false,
})

/** The DID URL a `kid` names: a DID URL, or a fragment of a DID `iss`, as `@openid4vc/oauth2` reads it. */
function didUrlOf({ header, payload }: SignedMetadataJwt): string | undefined {
  const kid = header.kid
  if (typeof kid === 'string' && kid.startsWith('did:')) return kid
  if (
    typeof kid === 'string' &&
    kid.startsWith('#') &&
    typeof payload.iss === 'string' &&
    payload.iss.startsWith('did:')
  )
    return `${payload.iss}${kid}`
  return undefined
}

export function createSignedMetadataVerifier(
  agentContext: AgentContext,
  { anchors, now = () => new Date() }: SignedMetadataVerifierOptions,
): SignedMetadataVerifier {
  return async (jwt) => {
    const { header } = jwt
    if (header.x5c !== undefined) return x5cSigner(agentContext, jwt, anchors, now())
    if (header.trust_chain !== undefined) {
      return unresolved('its key is named through trust_chain (OpenID Federation), which medusa does not evaluate here')
    }
    const didUrl = didUrlOf(jwt)
    if (didUrl) return didSigner(agentContext, jwt, didUrl)
    if (header.jwk !== undefined) return jwkSigner(agentContext, jwt)
    if (header.kid !== undefined) {
      return unresolved(`its header names kid ${String(header.kid)}, but no x5c, jwk, DID or trust_chain to find it in`)
    }
    return unresolved('its header carries no x5c, jwk, kid or trust_chain, so nothing names the key')
  }
}

async function jwkSigner(agentContext: AgentContext, jwt: SignedMetadataJwt): Promise<SignedMetadataVerification> {
  const jwk = jwt.header.jwk
  if (!isObject(jwk)) return unresolved(`its jwk is not a JSON Web Key (${JSON.stringify(jwk)})`)
  if (!(await verifyWithJwk(agentContext, jwt.compact, jwk))) {
    return {
      findings: [signatureInvalid('the signed Credential Issuer Metadata does not verify with the jwk of its header')],
      verified: false,
    }
  }
  return {
    findings: [
      finding(
        'signed_verified',
        'info',
        'the signed Credential Issuer Metadata verifies with the jwk of its header',
        SPEC,
      ),
      finding(
        'signed_signer_untrusted',
        'warning',
        'the signed Credential Issuer Metadata is signed with the jwk its own header carries: nothing vouches for that key, so the signature does not establish who signed it',
        `${SPEC} (${POLICY})`,
      ),
    ],
    verified: true,
  }
}

async function didSigner(
  agentContext: AgentContext,
  jwt: SignedMetadataJwt,
  didUrl: string,
): Promise<SignedMetadataVerification> {
  const { header, payload, compact } = jwt
  let verified: boolean
  try {
    const result = await getOid4vcCallbacks(agentContext).verifyJwt(
      { method: 'did', didUrl, alg: String(header.alg) },
      { header, payload, compact } as never,
    )
    verified = result.verified
  } catch (error) {
    return unresolved(`the key of ${didUrl} cannot be resolved: ${errorMessage(error)}`)
  }
  if (!verified) {
    return {
      findings: [signatureInvalid(`the signed Credential Issuer Metadata does not verify with the key of ${didUrl}`)],
      verified: false,
    }
  }
  const findings = [
    finding(
      'signed_verified',
      'info',
      `the signed Credential Issuer Metadata verifies with the key of ${didUrl}`,
      SPEC,
    ),
  ]
  // `@openid4vc/oauth2` 0.6.0 refuses a DID kid that is not the DID its iss names: nothing ties that key to the party
  // the metadata says attests to it, so medusa does not take it either.
  if (typeof payload.iss === 'string' && didUrl.startsWith('did:') && !didUrl.startsWith(payload.iss)) {
    findings.push(
      finding(
        'signed_signer_untrusted',
        'warning',
        `the signed Credential Issuer Metadata is signed with the key of ${didUrl}, not a key of its iss ${payload.iss}: nothing ties the key to the party the metadata names`,
        `${SPEC} (${POLICY})`,
      ),
    )
    return { findings, verified: false }
  }
  return { findings, verified: true }
}

/**
 * An `x5c` signer: its leaf key verifies the metadata or not; the chain must be current and each certificate signed by
 * the next (RFC 7515 §4.1.6 has the recipient validate it), as Credo checks it against its own root. Whether it reaches
 * an issuer trust anchor is reported apart, as for a received credential (`issuer-x509.ts`).
 */
async function x5cSigner(
  agentContext: AgentContext,
  jwt: SignedMetadataJwt,
  anchors: readonly X509Certificate[],
  now: Date,
): Promise<SignedMetadataVerification> {
  const x5c = jwt.header.x5c
  const findings: Finding[] = []
  const x5cInvalid = (message: string) =>
    findings.push(
      finding(
        'signed_x5c_invalid',
        'error',
        `the x5c of the signed Credential Issuer Metadata ${message}`,
        'RFC 7515 §4.1.6',
      ),
    )
  if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((item) => typeof item === 'string')) {
    x5cInvalid(`is not a non-empty array of certificates (${JSON.stringify(x5c)})`)
    return { findings, verified: false }
  }
  let chain: X509Certificate[]
  try {
    chain = x5c.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
  } catch (error) {
    x5cInvalid(`holds a certificate that cannot be read: ${errorMessage(error)}`)
    return { findings, verified: false }
  }
  const leaf = chain[0] as X509Certificate
  const signatureOk = await verifyWithJwk(agentContext, jwt.compact, leaf.publicJwk.toJson() as Record<string, unknown>)
  findings.push(
    signatureOk
      ? finding(
          'signed_verified',
          'info',
          `the signed Credential Issuer Metadata verifies with the key of its x5c leaf, ${leaf.subject}`,
          SPEC,
        )
      : signatureInvalid(
          `the signed Credential Issuer Metadata does not verify with the key of its x5c leaf, ${leaf.subject}`,
        ),
  )

  let chainOk = true
  for (const certificate of chain) {
    const { notBefore, notAfter } = certificate.data
    if (notBefore.getTime() > now.getTime()) {
      chainOk = false
      x5cInvalid(`holds ${certificate.subject}, not valid before ${notBefore.toISOString()}`)
    }
    if (notAfter.getTime() < now.getTime()) {
      chainOk = false
      x5cInvalid(`holds ${certificate.subject}, which expired at ${notAfter.toISOString()}`)
    }
  }
  const webCrypto = new CredoWebCrypto(agentContext)
  for (let index = 0; index + 1 < chain.length; index++) {
    const certificate = chain[index] as X509Certificate
    const issuer = chain[index + 1] as X509Certificate
    if (!(await signedBy(webCrypto, certificate, issuer))) {
      chainOk = false
      x5cInvalid(`is broken: ${certificate.subject} is not signed by the next certificate, ${issuer.subject}`)
    }
  }

  if (anchors.length > 0) {
    const anchor = await reachedAnchor(webCrypto, chain, anchors)
    findings.push(
      anchor
        ? finding(
            'signed_signer_trusted',
            'info',
            `the signer of the Credential Issuer Metadata, ${leaf.subject}, is trusted through the issuer trust anchor ${anchor.subject}`,
            POLICY,
          )
        : finding(
            'signed_signer_untrusted',
            'warning',
            `the signer of the Credential Issuer Metadata, ${leaf.subject}, has a certificate chain that reaches none of the issuer trust anchors`,
            POLICY,
          ),
    )
  }
  return { findings, verified: signatureOk && chainOk }
}
