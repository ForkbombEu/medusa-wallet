import type { AgentContext } from '@credo-ts/core'
import {
  type ChainResolution,
  type ChainResolutionOptions,
  chainMetadata,
  type EntityStatement,
  fetchSelfSignedEntityConfiguration,
  resolveTrustChain,
} from '../federation/chain.js'
import { MetadataPolicyError, resolvedMetadata } from '../federation/policy.js'
import type { Finding } from '../findings.js'
import type { VerifierTrust } from './types.js'
import { signatureInvalid } from './verifier-binding.js'
import { trustFinding } from './verifier-x509.js'
import { verifyWithJwk } from './verify-jws.js'

/**
 * OpenID Federation for verifiers: the `openid_federation` client identifier prefix (OpenID4VP 1.0 §5.9.3), whose
 * client id is the verifier's Entity Identifier and whose metadata comes from its trust chain. It goes through the
 * issuer trust resolver (`federation/chain.ts`) to the wallet's federation trust anchors and is reported as issuer
 * trust is: trusted, not in a known federation, unreachable, or chain invalid.
 */

export const VERIFIER_METADATA = 'openid_credential_verifier'
const FEDERATION = 'OpenID Federation 1.0'
const PREFIX = 'trust.verifier'
const SPEC = 'OpenID4VP 1.0 §5.9.3'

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
  /** The key `kid` names, the Request Object verified with it or not; absent when there is none. */
  publicJwk?: Record<string, unknown>
  entityId: string
  kid?: string
  /**
   * The `openid_credential_verifier` metadata the federation gives the verifier, used instead of `client_metadata`;
   * absent when it gives none.
   */
  clientMetadata?: Record<string, unknown>
  trust: VerifierTrust
  findings: Finding[]
}

/**
 * Checks an `openid_federation` Request Object: resolves the verifier's trust chain, takes its
 * `openid_credential_verifier` metadata from the chain with the federation's metadata policy applied (from its own
 * Entity Configuration when no chain reaches an anchor, reported as such), and verifies the Request Object with the
 * key of that metadata's `jwks` its `kid` names. A metadata policy that cannot be resolved or applied makes the chain
 * invalid (OpenID Federation 1.0 §6.1.4): that is an `error` finding, and medusa goes on with the metadata the policy
 * was not applied to, so the request can still be reported on. Throws nothing: no `kid`
 * (`trust.verifier.federation_kid_missing`), no metadata (`.federation_metadata_missing`), no key with that `kid`
 * (`.federation_key_missing`) or a signature that does not verify with it (`.signature_invalid`) are errors, and
 * leave the request unauthenticated.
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
  const findings: Finding[] = []
  const clientMetadataIgnored = () => {
    if (payload.client_metadata === undefined) return
    findings.push(
      trustFinding(
        PREFIX,
        'client_metadata_ignored',
        'info',
        `the request's client_metadata is ignored: the verifier's metadata comes from its federation`,
        SPEC,
      ),
    )
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined
  if (kid === undefined) {
    // Nothing names the key to verify it with: the federation is not even asked.
    const reason = 'the openid_federation Request Object names no kid'
    findings.push(trustFinding(PREFIX, 'federation_kid_missing', 'error', reason, SPEC))
    clientMetadataIgnored()
    return { entityId, trust: { status: 'invalid', reason, checkedAt }, findings }
  }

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
  // Without metadata, nothing says which key signs its requests: the request cannot be authenticated.
  const noMetadata = (reason: string): FederatedRequestCheck => {
    findings.push(trustFinding(PREFIX, 'federation_metadata_missing', 'error', reason, SPEC))
    clientMetadataIgnored()
    const unreachable = trust.status === 'unknown' && trust.unreachable
    return {
      entityId,
      kid,
      trust: { status: 'unknown', reason, ...(unreachable && { unreachable: true }), checkedAt },
      findings,
    }
  }
  if (statements.length === 0) {
    // Nothing vouches for it, but its own Entity Configuration still says which key signs its requests.
    try {
      statements = [await fetchSelfSignedEntityConfiguration(entityId, federation)]
    } catch (error) {
      return noMetadata(`the request cannot be verified: no metadata for ${entityId}: ${errorMessage(error)}`)
    }
  }
  let metadata: Record<string, unknown> | undefined
  try {
    const resolved = resolvedMetadata(statements, VERIFIER_METADATA)
    metadata = resolved.metadata
    if (resolved.policy === 'applied') {
      findings.push(
        trustFinding(
          PREFIX,
          'metadata_policy_applied',
          'info',
          `the federation's metadata_policy for ${VERIFIER_METADATA} was applied to the verifier's metadata`,
          `${FEDERATION} §6.1.4.2`,
        ),
      )
    }
  } catch (error) {
    if (!(error instanceof MetadataPolicyError)) throw error
    const reason = `the federation's metadata policy fails: ${error.message}`
    // The chain reached an anchor, but a chain whose policy fails is invalid: it is not reported as trusted.
    const trusted = findings.findIndex(({ code }) => code === `${PREFIX}.trusted`)
    if (trusted >= 0) findings.splice(trusted, 1)
    findings.push(
      trustFinding(
        PREFIX,
        'chain_invalid',
        'error',
        `the verifier ${entityId}: chain invalid: ${reason}; medusa goes on with the metadata the policy was not applied to`,
        `${FEDERATION} §6.1.4`,
      ),
    )
    trust = { status: 'invalid', reason, checkedAt }
    metadata = chainMetadata(statements, VERIFIER_METADATA).metadata
  }
  if (!metadata) {
    return noMetadata(`${entityId} publishes no ${VERIFIER_METADATA} metadata in its federation`)
  }
  const keys = isObject(metadata.jwks) && Array.isArray(metadata.jwks.keys) ? metadata.jwks.keys : []
  const publicJwk = keys.find((key): key is Record<string, unknown> => isObject(key) && key.kid === kid)
  let failure: string | undefined
  if (!publicJwk) {
    failure = `the ${VERIFIER_METADATA} metadata of ${entityId} has no key with kid ${kid}`
    findings.push(trustFinding(PREFIX, 'federation_key_missing', 'error', failure, SPEC))
  } else if (!(await verifyWithJwk(agentContext, compact, publicJwk))) {
    failure = `the Request Object is not signed by the key ${kid} of ${entityId}`
    findings.push(signatureInvalid(failure))
  }
  clientMetadataIgnored()
  return {
    ...(publicJwk && { publicJwk }),
    entityId,
    kid,
    clientMetadata: metadata,
    trust: failure ? { status: 'invalid', reason: failure, checkedAt } : trust,
    findings,
  }
}
