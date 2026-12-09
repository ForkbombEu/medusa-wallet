import { TrustAnchorError } from '../errors.js'
import { fetchSelfSignedEntityConfiguration, type StatementOptions } from './chain.js'
import { base64UrlEncode } from './jws.js'
import type { FederationJwk, FederationTrustAnchor } from './types.js'

// Private or symmetric key material: an anchor is pinned by its public keys only.
const SECRET_PARAMETERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']

function keyProblem(key: unknown, index: number): string | undefined {
  if (typeof key !== 'object' || key === null || Array.isArray(key)) return `key ${index} is not a JSON object`
  const jwk = key as Record<string, unknown>
  if (jwk.kty !== 'EC' && jwk.kty !== 'RSA') return `key ${index} has kty ${String(jwk.kty)}; use EC or RSA`
  if (typeof jwk.kid !== 'string' || jwk.kid === '') return `key ${index} has no kid`
  if (SECRET_PARAMETERS.some((parameter) => parameter in jwk)) return `key ${jwk.kid} holds private key material`
  return undefined
}

/** Why `entityId` cannot identify a trust anchor: not an https URL (http too with `allowInsecureHttp`), or one with a query or fragment. */
function entityIdProblem(entityId: string, allowInsecureHttp: boolean): string | undefined {
  let url: URL
  try {
    url = new URL(entityId)
  } catch {
    return `${entityId} is not a URL`
  }
  if (url.protocol !== 'https:' && !(allowInsecureHttp && url.protocol === 'http:')) {
    return `${entityId} is not an https URL`
  }
  if (url.search !== '' || url.hash !== '') return `${entityId} has a query or fragment`
  return undefined
}

/**
 * Why `anchor` cannot be a trust anchor, or undefined when it can: an https Entity Identifier (http too with
 * `allowInsecureHttp`) and a JWKS of public EC or RSA keys, each with a `kid`.
 */
export function trustAnchorProblem(anchor: unknown, { allowInsecureHttp = false } = {}): string | undefined {
  if (typeof anchor !== 'object' || anchor === null) return 'a trust anchor is { entityId, jwks }'
  const { entityId, jwks } = anchor as Record<string, unknown>
  if (typeof entityId !== 'string') return 'the trust anchor has no entityId'
  const urlProblem = entityIdProblem(entityId, allowInsecureHttp)
  if (urlProblem) return urlProblem
  const keys = (jwks as { keys?: unknown } | null | undefined)?.keys
  if (!Array.isArray(keys) || keys.length === 0) return `the JWKS of ${entityId} has no keys`
  for (const [index, key] of keys.entries()) {
    const problem = keyProblem(key, index)
    if (problem) return `the JWKS of ${entityId}: ${problem}`
  }
  return undefined
}

/** The anchors a wallet trusts, by Entity Identifier: exactly `anchors`; a later one with the same entityId wins. */
export function trustAnchors(anchors: readonly FederationTrustAnchor[]): Map<string, readonly FederationJwk[]> {
  return new Map(anchors.map((anchor) => [anchor.entityId, anchor.jwks.keys]))
}

// The members of each key type a JWK Thumbprint covers (RFC 7638 §3.2), in lexicographic order.
const THUMBPRINT_MEMBERS: Record<string, string[]> = { EC: ['crv', 'kty', 'x', 'y'], RSA: ['e', 'kty', 'n'] }

/**
 * The key's RFC 7638 JWK Thumbprint, SHA-256, base64url: what to compare with the thumbprint a federation's operator
 * publishes before pinning its keys. Throws for a key type other than EC or RSA.
 */
export async function jwkThumbprint(jwk: FederationJwk): Promise<string> {
  const members = THUMBPRINT_MEMBERS[jwk.kty]
  if (!members) throw new TrustAnchorError(`no thumbprint for a key of kty ${jwk.kty}`)
  const canonical = JSON.stringify(Object.fromEntries(members.map((member) => [member, jwk[member]])))
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))))
}

/** An anchor's keys as its Entity Configuration lists them, to show the user before they pin them. */
export interface FetchedTrustAnchor {
  anchor: FederationTrustAnchor
  /** ISO 8601 times of the Entity Configuration the keys come from. */
  issuedAt: string
  expiresAt: string
}

/**
 * Fetches the Entity Configuration of `entityId` and returns the keys it lists, once it verifies as signed by one of
 * them. Whoever answered could be anyone: the keys are for the user to check (their thumbprints, with the
 * federation's operator) before pinning them as a trust anchor. Throws TrustAnchorError with the reason.
 */
export async function fetchTrustAnchor(entityId: string, options: StatementOptions): Promise<FetchedTrustAnchor> {
  const allowInsecureHttp = options.allowInsecureHttp ?? false
  const urlProblem = entityIdProblem(entityId, allowInsecureHttp)
  if (urlProblem) throw new TrustAnchorError(urlProblem)
  let statement: Awaited<ReturnType<typeof fetchSelfSignedEntityConfiguration>>
  try {
    statement = await fetchSelfSignedEntityConfiguration(entityId, options)
  } catch (cause) {
    throw new TrustAnchorError(cause instanceof Error ? cause.message : String(cause), { cause })
  }
  const anchor = { entityId, jwks: statement.payload.jwks as FederationTrustAnchor['jwks'] }
  const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
  if (problem) throw new TrustAnchorError(problem)
  return {
    anchor,
    issuedAt: new Date((statement.payload.iat as number) * 1000).toISOString(),
    expiresAt: new Date(statement.exp * 1000).toISOString(),
  }
}
