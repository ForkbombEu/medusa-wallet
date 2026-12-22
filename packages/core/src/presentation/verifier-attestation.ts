import { type AgentContext, Kms, TypedArrayEncoder, X509Certificate } from '@credo-ts/core'
import { type DecodedJws, decodeJws } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import { signerCertificate } from './trust.js'
import type { AttesterKeySummary, VerifierAttestationSummary, VerifierTrust } from './types.js'
import {
  type AttesterKeyFetchOptions,
  attesterKeys,
  fetchAttesterKeys,
  type VerifierAttesterJwk,
} from './verifier-attesters.js'
import { signatureInvalid } from './verifier-binding.js'
import { checkX509Chain, trustFinding } from './verifier-x509.js'
import { verifyWithJwk } from './verify-jws.js'

/**
 * The `verifier_attestation` client identifier prefix (OpenID4VP 1.0 §5.9.3, §12): the Request Object carries a
 * Verifier Attestation JWT in its `jwt` JOSE header, issued by a party the wallet trusts, binding the client id (`sub`)
 * to a key (`cnf.jwk`) the Request Object is signed with. That signature is what authenticates the request: a request
 * without an attestation (`trust.verifier_attestation.missing`), with one that is not a JWT (`.malformed`) or has no
 * `cnf` key (`.cnf_missing`), or not signed by that key (`trust.verifier.signature_invalid`) is unauthenticated, an
 * error. Everything else about the attestation is a finding of area `trust`, code `trust.verifier_attestation.*`.
 *
 * Trust in the attestation's issuer comes from a key configured for its `iss` (`verifier-attesters.ts`), else from its
 * `x5c` chain reaching a verifier trust anchor. With keys configured, an `x5c` or `jwk` the header carries as well is
 * checked all the same, and reported beside them. §12 leaves how the issuer's key is obtained out of scope, so a
 * header that names its key by `kid` alone is allowed (`trust.verifier_attestation.key_not_in_header`, info); without
 * a key configured for its issuer medusa fetches the keys the attester publishes (`<iss>/jwks.json`), which can verify
 * the signature but never make the attester trusted; when none can be had the attestation cannot be verified, and
 * §5.9.3 has the wallet validate its signature (`trust.verifier_attestation.unverifiable`, an error).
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
  /** The attestation's `cnf` key, the Request Object verified with it or not; absent without one. */
  publicJwk?: Record<string, unknown>
  /** Absent without an attestation that reads as a JWT. */
  attestation?: VerifierAttestationSummary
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
  /** The Verifier Attestation issuers configured by their keys, by `iss` (`readVerifierAttesters`). */
  attesters: ReadonlyMap<string, readonly VerifierAttesterJwk[]>
  /** How to fetch an attester's own keys, when none are configured for it and its header carries none; none: not fetched. */
  fetchKeys?: AttesterKeyFetchOptions
  now?: Date
}

const thumbprint = (jwk: Record<string, unknown>) =>
  TypedArrayEncoder.toBase64Url(Kms.PublicJwk.fromUnknown(jwk).getJwkThumbprint('sha-256'))

const attesterKeySummary = (
  source: AttesterKeySummary['source'],
  key: VerifierAttesterJwk,
  url?: string,
): AttesterKeySummary => ({
  source,
  ...(typeof key.kid === 'string' && { kid: key.kid }),
  thumbprint: thumbprint(key),
  ...(url !== undefined && { url }),
})

/** The first of `keys` (the one `kid` names, else each) the attestation verifies with. */
async function verifyingKey(
  agentContext: AgentContext,
  compact: string,
  keys: readonly VerifierAttesterJwk[],
  kid: unknown,
): Promise<VerifierAttesterJwk | undefined> {
  for (const key of attesterKeys(keys, kid)) {
    if (await verifyWithJwk(agentContext, compact, key)) return key
  }
  return undefined
}

/**
 * For an attestation whose issuer has keys configured, the key material its header carries as well: its `x5c` chain,
 * checked as any (validity, anchors; `anchors_not_configured` is an info, and a chain the anchors do not reach a
 * warning, since the configured keys establish trust), and whether the header's key, the `x5c` leaf or the `jwk`, is
 * the configured key that verifies it. RFC 7515 has the header's key be the one the JWS is signed with, so one that
 * does not verify the attestation is an error. The findings add to what the configured keys decide; they never change
 * the trust. Returns the chain, when it reads.
 */
async function checkHeaderKey(
  agentContext: AgentContext,
  attestation: DecodedJws,
  compact: string,
  {
    x5c,
    anchors,
    now,
    configuredVerified,
  }: {
    x5c: readonly string[]
    anchors: readonly X509Certificate[]
    now: Date
    configuredVerified: boolean
  },
  findings: Finding[],
): Promise<VerifierAttestationSummary['chain']> {
  const { header } = attestation
  const iss = String(attestation.payload.iss)
  let headerJwk: Record<string, unknown> | undefined
  let chain: VerifierAttestationSummary['chain']
  let which: string
  let spec: string
  if (x5c.length > 0) {
    const checked = await checkX509Chain(agentContext, x5c, {
      prefix: PREFIX,
      what: 'the Verifier Attestation',
      anchors,
      now,
      // The keys configured for its issuer establish trust: a chain no anchor checks is a fact, not an error.
      unanchored: 'info',
      unreached: 'warning',
    })
    findings.push(...checked.findings)
    try {
      chain = x5c.map(signerCertificate)
      headerJwk = X509Certificate.fromEncodedCertificate(x5c[0] as string).publicJwk.toJson() as Record<string, unknown>
    } catch {
      // checkX509Chain reported the certificate it cannot read.
      return undefined
    }
    which = 'its x5c leaf key'
    spec = 'RFC 7515 §4.1.6'
  } else if (isObject(header.jwk)) {
    headerJwk = header.jwk
    which = 'the jwk in its header'
    spec = 'RFC 7515 §4.1.3'
  } else {
    return undefined
  }
  const headerVerifies = await verifyWithJwk(agentContext, compact, headerJwk)
  if (!headerVerifies) {
    findings.push(
      trustFinding(
        PREFIX,
        'header_key_mismatch',
        'error',
        `the Verifier Attestation signature does not verify with ${which}, so its header names another key than the one it is signed with${configuredVerified ? `, a key configured for its issuer ${iss}` : ''}`,
        spec,
      ),
    )
  } else if (configuredVerified) {
    findings.push(
      trustFinding(
        PREFIX,
        'header_key_configured',
        'info',
        `${which} is the key configured for its issuer ${iss} that verifies the Verifier Attestation`,
        SPEC,
      ),
    )
  } else {
    // signature_invalid carries the error: the attestation is signed by a key not configured for its issuer.
    findings.push(
      trustFinding(
        PREFIX,
        'header_key_not_configured',
        'info',
        `the Verifier Attestation verifies with ${which}, which is not a key configured for its issuer ${iss}`,
        SPEC,
      ),
    )
  }
  return chain
}

/**
 * Without keys configured for its issuer and without a key in its header: the keys the attester itself publishes
 * (`fetchAttesterKeys`), as a best effort. One that verifies the attestation shows who signed it, never that the
 * attester is trusted: trust stays `unknown`, with `issuer_untrusted` (error) as for a bare `jwk`, and the warning
 * `key_from_attester`. None that verifies is `signature_invalid`; a fetch that fails is `key_fetch_failed` (info,
 * since nothing has the attester publish its keys there) and leaves the attestation `unverifiable`, as without it.
 */
async function fetchedKeySignature(
  agentContext: AgentContext,
  attestation: DecodedJws,
  compact: string,
  iss: string,
  fetchKeys: AttesterKeyFetchOptions,
  checkedAt: string,
  findings: Finding[],
): Promise<{ trust: VerifierTrust; attesterKey?: AttesterKeySummary } | undefined> {
  const fetched = await fetchAttesterKeys(iss, fetchKeys)
  if ('failure' in fetched) {
    const from = fetched.url === undefined ? '' : ` from ${fetched.url}`
    findings.push(
      trustFinding(
        PREFIX,
        'key_fetch_failed',
        'info',
        `the keys of the Verifier Attestation issuer ${iss} could not be fetched${from}: ${fetched.failure}`,
        POLICY,
      ),
    )
    return undefined
  }
  const key = await verifyingKey(agentContext, compact, fetched.keys, attestation.header.kid)
  if (!key) {
    const reason = `the Verifier Attestation signature does not verify with any key its issuer ${iss} publishes at ${fetched.url}`
    findings.push(trustFinding(PREFIX, 'signature_invalid', 'error', reason, BINDING_SPEC))
    return { trust: { status: 'invalid', reason, checkedAt } }
  }
  const which = typeof key.kid === 'string' ? `the key ${key.kid}` : 'a key'
  findings.push(
    trustFinding(
      PREFIX,
      'key_from_attester',
      'warning',
      `the Verifier Attestation is signed by ${which} its issuer publishes at ${fetched.url}: the attester's own key, not one configured as trusted`,
      POLICY,
    ),
  )
  const reason = `the Verifier Attestation is signed by a key its issuer ${iss} publishes itself, which nothing vouches for: no keys are configured for it`
  findings.push(trustFinding(PREFIX, 'issuer_untrusted', 'error', reason, BINDING_SPEC))
  return {
    trust: { status: 'unknown', reason, checkedAt },
    attesterKey: attesterKeySummary('fetched', key, fetched.url),
  }
}

interface AttestationSignature {
  trust: VerifierTrust
  chain?: VerifierAttestationSummary['chain']
  attesterKey?: AttesterKeySummary
}

/**
 * The attestation's own signature and what makes `iss` someone the wallet trusts: a key configured for that issuer
 * (its header's key material checked as well), else its `x5c` chain; without either, a key the attester publishes.
 */
async function attestationSignature(
  agentContext: AgentContext,
  attestation: DecodedJws,
  compact: string,
  trusted: {
    anchors: readonly X509Certificate[]
    attesters: ReadonlyMap<string, readonly VerifierAttesterJwk[]>
    fetchKeys?: AttesterKeyFetchOptions
  },
  now: Date,
  findings: Finding[],
): Promise<AttestationSignature> {
  const checkedAt = now.toISOString()
  const { anchors } = trusted
  const { header } = attestation
  const iss = typeof attestation.payload.iss === 'string' ? attestation.payload.iss : undefined
  const x5c = Array.isArray(header.x5c) ? header.x5c.filter((item): item is string => typeof item === 'string') : []
  if (x5c.length === 0 && !isObject(header.jwk)) {
    const named = typeof header.kid === 'string' ? `names its key by kid ${header.kid} alone` : 'names no key'
    findings.push(
      trustFinding(
        PREFIX,
        'key_not_in_header',
        'info',
        `the Verifier Attestation header carries no x5c or jwk and ${named}: OpenID4VP leaves how the issuer's key is obtained out of scope`,
        SPEC,
      ),
    )
  }
  const configured = iss === undefined ? undefined : trusted.attesters.get(iss)
  if (configured) {
    const key = await verifyingKey(agentContext, compact, configured, header.kid)
    let signature: AttestationSignature
    if (key) {
      const which = typeof key.kid === 'string' ? `the key ${key.kid}` : 'a key'
      findings.push(
        trustFinding(
          PREFIX,
          'trusted',
          'info',
          `the Verifier Attestation is signed by ${which} configured for its issuer ${iss}`,
          BINDING_SPEC,
        ),
      )
      signature = {
        trust: { status: 'trusted', anchor: iss as string, checkedAt },
        attesterKey: attesterKeySummary('configured', key),
      }
    } else {
      const reason = `the Verifier Attestation signature does not verify with any key configured for its issuer ${iss}`
      findings.push(trustFinding(PREFIX, 'signature_invalid', 'error', reason, BINDING_SPEC))
      signature = { trust: { status: 'invalid', reason, checkedAt } }
    }
    const chain = await checkHeaderKey(
      agentContext,
      attestation,
      compact,
      { x5c, anchors, now, configuredVerified: key !== undefined },
      findings,
    )
    return { ...signature, ...(chain && { chain }) }
  }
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
      // The error is issuer_not_checked or issuer_untrusted, below.
      unanchored: 'info',
      unreached: 'warning',
    })
    findings.push(...checked.findings)
    if (anchors.length === 0) {
      // §5.9.3: a wallet that cannot establish trust in the issuer MUST refuse the request; medusa reports it.
      findings.push(
        trustFinding(
          PREFIX,
          'issuer_not_checked',
          'error',
          `the Verifier Attestation issuer ${String(attestation.payload.iss)} was not checked: no verifier trust anchors configured and no keys configured for it, so trust in it cannot be established`,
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
  if (iss !== undefined && trusted.fetchKeys) {
    const fetched = await fetchedKeySignature(
      agentContext,
      attestation,
      compact,
      iss,
      trusted.fetchKeys,
      checkedAt,
      findings,
    )
    if (fetched) return fetched
  }
  const reason = `the Verifier Attestation header carries no x5c or jwk to verify it with, and no keys are configured for its issuer ${String(iss)}`
  findings.push(trustFinding(PREFIX, 'unverifiable', 'error', reason, BINDING_SPEC))
  return { trust: { status: 'unknown', reason, checkedAt } }
}

/**
 * Checks a `verifier_attestation` Request Object: verifies it with the attestation's `cnf` key, and reports the
 * attestation: `typ`, signature and issuer trust, `sub`, `exp`, `nbf`, `iat`, and `redirect_uris`. Throws nothing: a
 * request it cannot authenticate is reported, with `trust` `invalid`.
 */
export async function checkAttestedRequest(
  agentContext: AgentContext,
  {
    compact,
    header,
    payload,
    clientIdentifier,
    anchors,
    attesters,
    fetchKeys,
    now = new Date(),
  }: AttestedRequestOptions,
): Promise<AttestedRequestCheck> {
  const findings: Finding[] = []
  const finding = (code: string, severity: Finding['severity'], message: string, spec = SPEC) =>
    findings.push(trustFinding(PREFIX, code, severity, message, spec))
  const unauthenticated = (reason: string): AttestedRequestCheck => ({
    trust: { status: 'invalid', reason, checkedAt: now.toISOString() },
    findings,
  })

  const jwt = header.jwt
  if (typeof jwt !== 'string') {
    const reason = 'the verifier_attestation request carries no Verifier Attestation JWT in its jwt header'
    finding('missing', 'error', reason, BINDING_SPEC)
    return unauthenticated(reason)
  }
  let attestation: DecodedJws
  try {
    attestation = decodeJws(jwt)
  } catch (error) {
    const reason = `the Verifier Attestation in the jwt header is not a JWT: ${errorMessage(error)}`
    finding('malformed', 'error', reason)
    return unauthenticated(reason)
  }
  const cnf = attestation.payload.cnf
  const publicJwk = isObject(cnf) && isObject(cnf.jwk) ? cnf.jwk : undefined
  // Without its key, or not signed by it, the request is unauthenticated: the attestation is reported all the same.
  let failure: string | undefined
  if (!publicJwk) {
    failure = 'the Verifier Attestation has no cnf.jwk to verify the Request Object with'
    finding('cnf_missing', 'error', failure)
  } else if (!(await verifyWithJwk(agentContext, compact, publicJwk))) {
    failure = 'the Request Object is not signed by the cnf key of its Verifier Attestation'
    findings.push(signatureInvalid(failure))
  }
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

  const signature = await attestationSignature(
    agentContext,
    attestation,
    jwt,
    { anchors, attesters, ...(fetchKeys && { fetchKeys }) },
    now,
    findings,
  )
  return {
    ...(publicJwk && { publicJwk }),
    attestation: {
      ...(typeof claims.iss === 'string' && { iss: claims.iss }),
      ...(typeof claims.sub === 'string' && { sub: claims.sub }),
      ...(typeof claims.exp === 'number' && { expiresAt: new Date(claims.exp * 1000).toISOString() }),
      ...(redirectUris && { redirectUris }),
      ...(signature.chain && { chain: signature.chain }),
      ...(signature.attesterKey && { attesterKey: signature.attesterKey }),
      jwt,
    },
    trust: failure ? { status: 'invalid', reason: failure, checkedAt: now.toISOString() } : signature.trust,
    findings,
  }
}
