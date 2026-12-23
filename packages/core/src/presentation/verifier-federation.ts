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

/**
 * A Request Object under `openid_federation` that names no `kid`. OpenID4VP 1.0 §5.9.3 has OpenID Federation's
 * processing rules followed, and OpenID Federation 1.0 §12.1.1 passes a Request Object as OpenID Connect Core 1.0 does,
 * whose §10.1 requires a `kid` when the signer's JWK Set lists several keys: an `error` then. With one key, or when the
 * federation gives no metadata to count them in, no text requires it: a `warning`, since `@openid4vc/openid4vp` 0.11.0
 * (`verifyJarRequestObject`), and so the wallets built on it, refuse it all the same.
 */
function federationKidMissing(entityId: string, keys: number | undefined): Finding {
  const refused = '@openid4vc/openid4vp and the wallets built on it refuse it all the same'
  const why =
    keys === undefined
      ? `its federation gives no keys to tell whether one is required; ${refused}`
      : keys > 1
        ? `the metadata of ${entityId} lists ${keys} keys, so it must name the one that signs; medusa tries each`
        : `the metadata of ${entityId} lists ${keys === 1 ? 'one key' : 'no key'}, so none is required; ${refused}`
  return trustFinding(
    PREFIX,
    'federation_kid_missing',
    keys !== undefined && keys > 1 ? 'error' : 'warning',
    `the openid_federation Request Object names no kid: ${why}`,
    `OpenID Connect Core 1.0 §10.1, ${FEDERATION} §12.1.1, ${SPEC}`,
  )
}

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
  /**
   * The key `kid` names, the Request Object verified with it or not; without a `kid`, the key of the metadata that
   * verifies it. Absent when there is none.
   */
  publicJwk?: Record<string, unknown>
  entityId: string
  /** The header's `kid`; without one, the `kid` of the key that verifies the Request Object, when it has one. */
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
 * was not applied to, so the request can still be reported on. A Request Object that names no `kid` is reported
 * (`trust.verifier.federation_kid_missing`, see federationKidMissing) and verified with each key of that metadata.
 * Throws nothing: no metadata (`.federation_metadata_missing`), no key with that `kid` or no key at all
 * (`.federation_key_missing`) or a signature that verifies with no key it may be signed by (`.signature_invalid`) are
 * errors, and leave the request unauthenticated.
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
    if (kid === undefined) findings.push(federationKidMissing(entityId, undefined))
    findings.push(trustFinding(PREFIX, 'federation_metadata_missing', 'error', reason, SPEC))
    clientMetadataIgnored()
    const unreachable = trust.status === 'unknown' && trust.unreachable
    return {
      entityId,
      ...(kid !== undefined && { kid }),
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
  const keys = (isObject(metadata.jwks) && Array.isArray(metadata.jwks.keys) ? metadata.jwks.keys : []).filter(isObject)
  let publicJwk: Record<string, unknown> | undefined
  let failure: string | undefined
  if (kid === undefined) {
    findings.push(federationKidMissing(entityId, keys.length))
    // OpenID Federation 1.0 §12.1.1.1.2: the key material the verifier published in its metadata.
    for (const key of keys) {
      if (await verifyWithJwk(agentContext, compact, key)) {
        publicJwk = key
        break
      }
    }
    if (keys.length === 0) {
      failure = `the ${VERIFIER_METADATA} metadata of ${entityId} lists no key to verify the Request Object with`
      findings.push(trustFinding(PREFIX, 'federation_key_missing', 'error', failure, SPEC))
    } else if (!publicJwk) {
      failure = `the Request Object is signed by none of the ${keys.length} key${keys.length === 1 ? '' : 's'} of ${entityId}'s ${VERIFIER_METADATA} metadata`
      findings.push(signatureInvalid(failure))
    }
  } else {
    publicJwk = keys.find((key) => key.kid === kid)
    if (!publicJwk) {
      failure = `the ${VERIFIER_METADATA} metadata of ${entityId} has no key with kid ${kid}`
      findings.push(trustFinding(PREFIX, 'federation_key_missing', 'error', failure, SPEC))
    } else if (!(await verifyWithJwk(agentContext, compact, publicJwk))) {
      failure = `the Request Object is not signed by the key ${kid} of ${entityId}`
      findings.push(signatureInvalid(failure))
    }
  }
  clientMetadataIgnored()
  // Without a kid, the kid of the key that verified it, if it has one.
  const signedBy = kid ?? (typeof publicJwk?.kid === 'string' ? publicJwk.kid : undefined)
  return {
    ...(publicJwk && { publicJwk }),
    entityId,
    ...(signedBy !== undefined && { kid: signedBy }),
    clientMetadata: metadata,
    trust: failure ? { status: 'invalid', reason: failure, checkedAt } : trust,
    findings,
  }
}
