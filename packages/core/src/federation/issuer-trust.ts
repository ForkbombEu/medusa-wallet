import type { OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import type { ExchangeRecorder } from '../exchanges/recorder.js'
import type { Exchange } from '../exchanges/types.js'
import { trustAnchors } from './anchors.js'
import { type ChainResolutionOptions, chainMetadata, type EntityStatement, resolveTrustChain } from './chain.js'
import { MetadataPolicyError, resolvedMetadata } from './policy.js'
import type { FederationMetadataCheck, FederationTrustAnchor, IssuerTrust } from './types.js'

/**
 * Resolves the issuer's trust chain in the `federation` step of `exchange` and leaves the result on
 * `exchange.issuerTrust`. Report only: it never throws, so it never stops an issuance.
 */
export type IssuerTrustCheck = (exchange: Exchange, offer: OpenId4VciResolvedCredentialOffer) => Promise<void>

export interface IssuerTrustOptions {
  recorder: ExchangeRecorder
  /** The wallet's fetch, which the recorder sees. */
  fetch: typeof globalThis.fetch
  /** The trust anchors chains must reach. */
  anchors: readonly FederationTrustAnchor[]
  allowInsecureHttp?: boolean
  /** For tests: the clock, in milliseconds since the epoch. */
  now?: () => number
}

const CREDENTIAL_ISSUER = 'openid_credential_issuer'

// Key order does not matter for JSON equality.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined)
    entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`
  }
  return JSON.stringify(value) ?? 'null'
}

/**
 * The claims of signed Credential Issuer Metadata (OpenID4VCI 1.0 §12.2.3) beside its parameters: Credo keeps them in
 * the metadata it resolves, and no Entity Configuration repeats them, so they are not compared.
 */
const SIGNED_METADATA_CLAIMS = ['iss', 'sub', 'iat', 'exp']

/**
 * Compares the issuer metadata medusa used with what the chain gives for the issuer, its `metadata_policy` applied
 * (OpenID Federation 1.0 §6.1.4.2). A policy that cannot be resolved, or that the chain's metadata breaks, makes the
 * chain invalid (§6.1.4): `policyError` says why, and the comparison is with the metadata the policy was not applied to.
 */
export function compareMetadata(
  used: Record<string, unknown>,
  statements: readonly EntityStatement[],
): { metadata: FederationMetadataCheck; policyError?: MetadataPolicyError } {
  const check = (
    metadata: Record<string, unknown> | undefined,
    policy: FederationMetadataCheck['policy'],
  ): FederationMetadataCheck => {
    const differences = Object.keys(used)
      .filter((key) => used[key] !== undefined && !SIGNED_METADATA_CLAIMS.includes(key))
      .filter((key) => metadata === undefined || canonical(used[key]) !== canonical(metadata[key]))
      .sort()
    return { matches: differences.length === 0, differences, policy }
  }
  try {
    const resolved = resolvedMetadata(statements, CREDENTIAL_ISSUER)
    return { metadata: check(resolved.metadata, resolved.policy) }
  } catch (error) {
    if (!(error instanceof MetadataPolicyError)) throw error
    return { metadata: check(chainMetadata(statements, CREDENTIAL_ISSUER).metadata, 'failed'), policyError: error }
  }
}

export function createIssuerTrustCheck(options: IssuerTrustOptions): IssuerTrustCheck {
  const resolution: ChainResolutionOptions = {
    fetch: options.fetch,
    anchors: trustAnchors(options.anchors),
    allowInsecureHttp: options.allowInsecureHttp ?? false,
    ...(options.now && { now: options.now }),
  }
  const now = options.now ?? Date.now

  async function evaluate(offer: OpenId4VciResolvedCredentialOffer): Promise<IssuerTrust> {
    const used = offer.metadata.credentialIssuer as unknown as Record<string, unknown>
    const issuer = offer.metadata.credentialIssuer.credential_issuer
    const result = await resolveTrustChain(issuer, resolution)
    const checkedAt = new Date(now()).toISOString()
    if (result.status !== 'trusted') return { ...result, checkedAt }
    const { metadata, policyError } = compareMetadata(used, result.statements)
    if (policyError) {
      // The chain reached an anchor, but a chain whose policy fails is invalid (§6.1.4).
      return {
        status: 'invalid',
        reason: `the federation's metadata policy fails: ${policyError.message}`,
        metadata,
        checkedAt,
      }
    }
    return {
      status: 'trusted',
      anchor: result.anchor,
      chain: result.statements.map(({ iss, sub, exp }) => ({
        iss,
        sub,
        expiresAt: new Date(exp * 1000).toISOString(),
      })),
      metadata,
      checkedAt,
    }
  }

  return async (exchange, offer) => {
    try {
      exchange.issuerTrust = await options.recorder.step('federation', () => evaluate(offer))
    } catch (error) {
      // A bug, not a verdict on the issuer: report it as unknown.
      exchange.issuerTrust = {
        status: 'unknown',
        reason: `trust resolution failed: ${error instanceof Error ? error.message : String(error)}`,
        checkedAt: new Date(now()).toISOString(),
      }
    }
  }
}
