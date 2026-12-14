import type { AgentContext } from '@credo-ts/core'
import { PresentationRequestError } from '../errors.js'
import {
  type ChainResolution,
  type ChainResolutionOptions,
  chainMetadata,
  type EntityStatement,
  fetchSelfSignedEntityConfiguration,
  resolveTrustChain,
} from '../federation/chain.js'
import type { Finding } from '../findings.js'
import type { VerifierTrust } from './types.js'
import { trustFinding } from './verifier-x509.js'
import { verifyWithJwk } from './verify-jws.js'

/**
 * OpenID Federation for verifiers: the `openid_federation` client identifier prefix (OpenID4VP 1.0 §5.9.3), whose
 * client id is the verifier's Entity Identifier and whose metadata comes from its trust chain, and DCQL
 * `trusted_authorities` of type `openid_federation` (§6.1.1). Both go through the issuer trust resolver
 * (`federation/chain.ts`) to the wallet's federation trust anchors and are reported as issuer trust is: trusted, not in
 * a known federation, unreachable, or chain invalid.
 */

export const VERIFIER_METADATA = 'openid_credential_verifier'
const FEDERATION = 'OpenID Federation 1.0'
const PREFIX = 'trust.verifier'
const AUTHORITY_PREFIX = 'trust.authority'

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** What federation resolution needs; `anchors` empty means no federation is known. */
export type VerifierFederationOptions = ChainResolutionOptions

/** The findings and trust a chain resolution gives, under `prefix`, `subject` naming what was resolved. */
function resolutionReport(
  prefix: string,
  subject: string,
  resolution: ChainResolution,
  checkedAt: string,
): { trust: VerifierTrust; findings: Finding[] } {
  if (resolution.status === 'trusted') {
    return {
      trust: { status: 'trusted', anchor: resolution.anchor, checkedAt },
      findings: [
        trustFinding(prefix, 'trusted', 'info', `${subject} is trusted via ${resolution.anchor}`, `${FEDERATION} §10`),
      ],
    }
  }
  if (resolution.status === 'invalid') {
    return {
      trust: { status: 'invalid', reason: resolution.reason, checkedAt },
      findings: [
        trustFinding(
          prefix,
          'chain_invalid',
          'error',
          `${subject}: chain invalid: ${resolution.reason}`,
          `${FEDERATION} §10.2`,
        ),
      ],
    }
  }
  if (resolution.unreachable) {
    return {
      trust: { status: 'unknown', reason: resolution.reason, unreachable: true, checkedAt },
      findings: [
        trustFinding(
          prefix,
          'unreachable',
          'warning',
          `${subject}: federation unreachable: ${resolution.reason}`,
          `${FEDERATION} §8.9`,
        ),
      ],
    }
  }
  return {
    trust: { status: 'unknown', reason: resolution.reason, checkedAt },
    findings: [
      trustFinding(
        prefix,
        'not_in_federation',
        'warning',
        `${subject} is not in a known federation: ${resolution.reason}`,
        `${FEDERATION} §10`,
      ),
    ],
  }
}

export interface FederatedRequestCheck {
  /** The key that verified the Request Object. */
  publicJwk: Record<string, unknown>
  entityId: string
  kid: string
  /** The `openid_credential_verifier` metadata the federation gives the verifier, used instead of `client_metadata`. */
  clientMetadata: Record<string, unknown>
  trust: VerifierTrust
  findings: Finding[]
}

const refuse = (message: string, code: 'invalid_request' | 'invalid_request_object' = 'invalid_request_object') =>
  new PresentationRequestError(message, code)

/**
 * Checks an `openid_federation` Request Object: resolves the verifier's trust chain, takes its
 * `openid_credential_verifier` metadata from the chain (from its own Entity Configuration when no chain reaches an
 * anchor, reported as such), and verifies the Request Object with the key of that metadata's `jwks` its `kid` names
 * (or throws PresentationRequestError).
 */
export async function checkFederatedRequest(
  agentContext: AgentContext,
  options: {
    compact: string
    header: Record<string, unknown>
    payload: Record<string, unknown>
    entityId: string
    federation: VerifierFederationOptions
  },
): Promise<FederatedRequestCheck> {
  const { compact, header, payload, entityId, federation } = options
  const now = federation.now ?? Date.now
  const checkedAt = new Date(now()).toISOString()
  const kid = header.kid
  if (typeof kid !== 'string') throw refuse('An openid_federation Request Object names no kid')

  const findings: Finding[] = []
  let trust: VerifierTrust
  let statements: EntityStatement[]
  if (federation.anchors.size === 0) {
    const reason = 'no OpenID Federation trust anchors configured'
    findings.push(
      trustFinding(PREFIX, 'anchors_not_configured', 'info', `the verifier's federation was not checked: ${reason}`),
    )
    trust = { status: 'unknown', reason, checkedAt }
    statements = []
  } else {
    const resolution = await resolveTrustChain(entityId, federation)
    const report = resolutionReport(PREFIX, `the verifier ${entityId}`, resolution, checkedAt)
    findings.push(...report.findings)
    trust = report.trust
    statements = resolution.status === 'trusted' ? resolution.statements : []
  }
  if (statements.length === 0) {
    // Nothing vouches for it, but its own Entity Configuration still says which key signs its requests.
    try {
      statements = [await fetchSelfSignedEntityConfiguration(entityId, federation)]
    } catch (error) {
      throw refuse(
        `Cannot verify the openid_federation request: no metadata for ${entityId}: ${errorMessage(error)}`,
        'invalid_request',
      )
    }
  }
  const { metadata, policyIgnored } = chainMetadata(statements, VERIFIER_METADATA)
  if (policyIgnored) {
    findings.push(
      trustFinding(
        PREFIX,
        'metadata_policy_ignored',
        'info',
        'the chain carries a metadata_policy, which medusa does not apply',
        `${FEDERATION} §6.1`,
      ),
    )
  }
  if (!metadata) {
    throw refuse(`${entityId} publishes no ${VERIFIER_METADATA} metadata in its federation`, 'invalid_request')
  }
  const keys = isObject(metadata.jwks) && Array.isArray(metadata.jwks.keys) ? metadata.jwks.keys : []
  const publicJwk = keys.find((key): key is Record<string, unknown> => isObject(key) && key.kid === kid)
  if (!publicJwk) throw refuse(`The ${VERIFIER_METADATA} metadata of ${entityId} has no key with kid ${kid}`)
  if (!(await verifyWithJwk(agentContext, compact, publicJwk))) {
    throw refuse(`The Request Object is not signed by the key ${kid} of ${entityId}`)
  }
  if (payload.client_metadata !== undefined) {
    findings.push(
      trustFinding(
        PREFIX,
        'client_metadata_ignored',
        'info',
        `the request's client_metadata is ignored: the verifier's metadata comes from its federation`,
        'OpenID4VP 1.0 §5.9.3',
      ),
    )
  }
  return { publicJwk, entityId, kid, clientMetadata: metadata, trust, findings }
}

/** The Entity Identifiers of DCQL `trusted_authorities` of type `openid_federation`, with the queries naming each. */
export function federationAuthorities(dcqlQuery: unknown): Map<string, string[]> {
  const authorities = new Map<string, string[]>()
  const credentials = isObject(dcqlQuery) && Array.isArray(dcqlQuery.credentials) ? dcqlQuery.credentials : []
  for (const query of credentials) {
    if (!isObject(query) || !Array.isArray(query.trusted_authorities)) continue
    for (const authority of query.trusted_authorities) {
      if (!isObject(authority) || authority.type !== 'openid_federation' || !Array.isArray(authority.values)) continue
      for (const value of authority.values) {
        if (typeof value !== 'string') continue
        authorities.set(value, [...(authorities.get(value) ?? []), String(query.id)])
      }
    }
  }
  return authorities
}

/**
 * Resolves each `openid_federation` trusted authority a DCQL query names to the wallet's federation trust anchors,
 * reported as findings `trust.authority.*`: whether medusa can tell what the verifier means by it.
 */
export async function trustedAuthorityFindings(
  dcqlQuery: unknown,
  federation: VerifierFederationOptions,
): Promise<Finding[]> {
  const authorities = federationAuthorities(dcqlQuery)
  if (authorities.size === 0) return []
  if (federation.anchors.size === 0) {
    return [
      trustFinding(
        AUTHORITY_PREFIX,
        'anchors_not_configured',
        'info',
        `trusted authorities ${[...authorities.keys()].join(', ')} were not resolved: no OpenID Federation trust anchors configured`,
      ),
    ]
  }
  const checkedAt = new Date((federation.now ?? Date.now)()).toISOString()
  const findings: Finding[] = []
  for (const [entityId, queryIds] of authorities) {
    const resolution = await resolveTrustChain(entityId, federation)
    const subject = `the trusted authority ${entityId} of ${queryIds.map((id) => `query ${id}`).join(', ')}`
    findings.push(...resolutionReport(AUTHORITY_PREFIX, subject, resolution, checkedAt).findings)
  }
  return findings
}
