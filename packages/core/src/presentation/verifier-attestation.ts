import { type AgentContext, X509Certificate } from '@credo-ts/core'
import { PresentationRequestError } from '../errors.js'
import { type DecodedJws, decodeJws } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import { signerCertificate } from './trust.js'
import type { VerifierAttestationSummary, VerifierTrust } from './types.js'
import { checkX509Chain, trustFinding } from './verifier-x509.js'
import { verifyWithJwk } from './verify-jws.js'

/**
 * The `verifier_attestation` client identifier prefix (OpenID4VP 1.0 §5.9.3, §12): the Request Object carries a
 * Verifier Attestation JWT in its `jwt` JOSE header, issued by a party the wallet trusts, binding the client id (`sub`)
 * to a key (`cnf.jwk`) the Request Object is signed with. That signature is what authenticates the request, so a
 * request without an attestation, without a `cnf` key, or not signed by it fails to resolve (`invalid_request_object`);
 * everything else about the attestation is a finding of area `trust`, code `trust.verifier_attestation.*`.
 */

export const VERIFIER_ATTESTATION_TYPE = 'verifier-attestation+jwt'
const PREFIX = 'trust.verifier_attestation'
const SPEC = 'OpenID4VP 1.0 §12'
const BINDING_SPEC = 'OpenID4VP 1.0 §5.9.3'
const POLICY = 'medusa policy'
// Tolerated clock difference, in seconds, as for the Request Object's `iat`.
const CLOCK_SKEW = 60

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

export interface AttestedRequestCheck {
  /** The `cnf` key that verified the Request Object. */
  publicJwk: Record<string, unknown>
  attestation: VerifierAttestationSummary
  trust: VerifierTrust
  findings: Finding[]
}

export interface AttestedRequestOptions {
  /** The Request Object, compact. */
  compact: string
  header: Record<string, unknown>
  payload: Record<string, unknown>
  /** The client id without its prefix. */
  clientIdentifier: string
  anchors: readonly X509Certificate[]
  now?: Date
}

const refuse = (message: string) => new PresentationRequestError(message, 'invalid_request_object')

/** The attestation's own signature and its issuer's chain: what makes `iss` someone the wallet trusts. */
async function attestationSignature(
  agentContext: AgentContext,
  attestation: DecodedJws,
  compact: string,
  anchors: readonly X509Certificate[],
  now: Date,
  findings: Finding[],
): Promise<{ trust: VerifierTrust; chain?: VerifierAttestationSummary['chain'] }> {
  const checkedAt = now.toISOString()
  const { header } = attestation
  const x5c = Array.isArray(header.x5c) ? header.x5c.filter((item): item is string => typeof item === 'string') : []
  if (x5c.length > 0) {
    let chain: VerifierAttestationSummary['chain']
    let leafJwk: Record<string, unknown>
    try {
      chain = x5c.map(signerCertificate)
      leafJwk = X509Certificate.fromEncodedCertificate(x5c[0] as string).publicJwk.toJson() as Record<string, unknown>
    } catch (error) {
      const reason = `the x5c of the Verifier Attestation cannot be read: ${errorMessage(error)}`
      findings.push(trustFinding(PREFIX, 'signature_invalid', 'error', reason, SPEC))
      return { trust: { status: 'invalid', reason, checkedAt } }
    }
    if (!(await verifyWithJwk(agentContext, compact, leafJwk))) {
      const reason = 'the Verifier Attestation signature does not verify with its x5c leaf key'
      findings.push(trustFinding(PREFIX, 'signature_invalid', 'error', reason, BINDING_SPEC))
      return { trust: { status: 'invalid', reason, checkedAt }, chain }
    }
    const checked = await checkX509Chain(agentContext, x5c, {
      prefix: PREFIX,
      what: 'the Verifier Attestation',
      anchors,
      now,
    })
    findings.push(...checked.findings)
    if (anchors.length === 0) {
      // §5.9.3: a wallet that cannot establish trust in the issuer MUST refuse the request; medusa reports it.
      findings.push(
        trustFinding(
          PREFIX,
          'issuer_not_checked',
          'error',
          `the Verifier Attestation issuer ${String(attestation.payload.iss)} was not checked: no verifier trust anchors configured, so trust in it cannot be established`,
          BINDING_SPEC,
        ),
      )
    } else if (checked.trust.status !== 'trusted') {
      findings.push(
        trustFinding(
          PREFIX,
          'issuer_untrusted',
          'error',
          `the Verifier Attestation issuer ${String(attestation.payload.iss)} is not trusted: ${checked.trust.reason}`,
          BINDING_SPEC,
        ),
      )
    }
    return { trust: checked.trust, chain }
  }
  if (isObject(header.jwk)) {
    const verified = await verifyWithJwk(agentContext, compact, header.jwk)
    const reason = verified
      ? 'the Verifier Attestation is signed by a bare key in its header, which nothing vouches for'
      : 'the Verifier Attestation signature does not verify with the key in its header'
    findings.push(
      trustFinding(PREFIX, verified ? 'issuer_untrusted' : 'signature_invalid', 'error', reason, BINDING_SPEC),
    )
    return { trust: verified ? { status: 'unknown', reason, checkedAt } : { status: 'invalid', reason, checkedAt } }
  }
  const reason = 'the Verifier Attestation header carries no x5c or jwk to verify it with'
  findings.push(trustFinding(PREFIX, 'unverifiable', 'error', reason, BINDING_SPEC))
  return { trust: { status: 'unknown', reason, checkedAt } }
}

/**
 * Checks a `verifier_attestation` Request Object: verifies it with the attestation's `cnf` key (or throws
 * PresentationRequestError), and reports the attestation: `typ`, signature and issuer trust, `sub`, `exp`, `nbf`,
 * `iat`, and `redirect_uris`.
 */
export async function checkAttestedRequest(
  agentContext: AgentContext,
  { compact, header, payload, clientIdentifier, anchors, now = new Date() }: AttestedRequestOptions,
): Promise<AttestedRequestCheck> {
  const jwt = header.jwt
  if (typeof jwt !== 'string') {
    throw refuse('A verifier_attestation request carries no Verifier Attestation JWT in its jwt header')
  }
  let attestation: DecodedJws
  try {
    attestation = decodeJws(jwt)
  } catch (error) {
    throw refuse(`The Verifier Attestation in the jwt header is not a JWT: ${errorMessage(error)}`)
  }
  const cnf = attestation.payload.cnf
  const publicJwk = isObject(cnf) && isObject(cnf.jwk) ? cnf.jwk : undefined
  if (!publicJwk) throw refuse('The Verifier Attestation has no cnf.jwk to verify the Request Object with')
  if (!(await verifyWithJwk(agentContext, compact, publicJwk))) {
    throw refuse('The Request Object is not signed by the cnf key of its Verifier Attestation')
  }

  const findings: Finding[] = []
  const finding = (code: string, severity: Finding['severity'], message: string, spec = SPEC) =>
    findings.push(trustFinding(PREFIX, code, severity, message, spec))
  const claims = attestation.payload
  if (attestation.header.typ !== VERIFIER_ATTESTATION_TYPE) {
    finding(
      'typ',
      'error',
      `the Verifier Attestation typ is ${String(attestation.header.typ)}, not ${VERIFIER_ATTESTATION_TYPE}`,
    )
  }
  if (typeof claims.iss !== 'string') finding('iss_missing', 'error', 'the Verifier Attestation has no iss')
  if (claims.sub !== clientIdentifier) {
    finding(
      'sub_mismatch',
      'error',
      `the Verifier Attestation is about ${String(claims.sub)}, not the client id ${clientIdentifier}`,
      BINDING_SPEC,
    )
  }
  const seconds = Math.floor(now.getTime() / 1000)
  if (typeof claims.exp !== 'number') finding('exp_missing', 'error', 'the Verifier Attestation has no exp')
  else if (claims.exp + CLOCK_SKEW <= seconds) {
    finding('expired', 'error', `the Verifier Attestation expired at ${new Date(claims.exp * 1000).toISOString()}`)
  }
  if (typeof claims.nbf === 'number' && claims.nbf > seconds + CLOCK_SKEW) {
    finding(
      'not_yet_valid',
      'error',
      `the Verifier Attestation is not valid before ${new Date(claims.nbf * 1000).toISOString()}`,
    )
  }
  if (typeof claims.iat === 'number' && claims.iat > seconds + CLOCK_SKEW) {
    // §12 makes `iat` optional and sets no rule on it.
    finding('iat_future', 'warning', 'the Verifier Attestation is issued in the future', POLICY)
  }
  const redirectUris = Array.isArray(claims.redirect_uris)
    ? claims.redirect_uris.filter((item): item is string => typeof item === 'string')
    : undefined
  if (redirectUris) {
    // §5.9.3 requires the redirect_uri to be listed. It names no rule for the response_uri of `direct_post`, where the
    // response goes instead: medusa reports one that is not listed as a warning.
    if (typeof payload.redirect_uri === 'string' && !redirectUris.includes(payload.redirect_uri)) {
      finding(
        'redirect_uri_not_listed',
        'error',
        `the redirect_uri ${payload.redirect_uri} is not among the Verifier Attestation's redirect_uris`,
        BINDING_SPEC,
      )
    }
    if (typeof payload.response_uri === 'string' && !redirectUris.includes(payload.response_uri)) {
      finding(
        'response_uri_not_listed',
        'warning',
        `the response_uri ${payload.response_uri} is not among the Verifier Attestation's redirect_uris`,
        POLICY,
      )
    }
  }

  const signature = await attestationSignature(agentContext, attestation, jwt, anchors, now, findings)
  return {
    publicJwk,
    attestation: {
      ...(typeof claims.iss === 'string' && { iss: claims.iss }),
      ...(typeof claims.sub === 'string' && { sub: claims.sub }),
      ...(typeof claims.exp === 'number' && { expiresAt: new Date(claims.exp * 1000).toISOString() }),
      ...(redirectUris && { redirectUris }),
      ...(signature.chain && { chain: signature.chain }),
      jwt,
    },
    trust: signature.trust,
    findings,
  }
}
