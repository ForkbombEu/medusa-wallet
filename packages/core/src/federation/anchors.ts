import type { FederationJwk, FederationTrustAnchor } from './types.js'

/**
 * The built-in trust anchor, the Credimi test federation capture-wallet's issuers belong to.
 *
 * Its keys are pinned, never fetched: this JWKS is the `jwks` of the Entity Configuration served at
 * https://federation.credimi.io/.well-known/openid-federation on 2026-12-09 (statement `iat` 1796822306,
 * 2026-12-09T13:18:26Z), which verified as self-signed (ES256) by this very key. The `kid` is the key's RFC 7638 JWK
 * thumbprint. When the anchor rotates its key, chains through it report `invalid` until this pin is updated.
 */
export const CREDIMI_TRUST_ANCHOR: FederationTrustAnchor = {
  entityId: 'https://federation.credimi.io',
  jwks: {
    keys: [
      {
        kty: 'EC',
        kid: '95J7AyYs3Z8iG76fb5SWoBAKxlMckr6QV_fJ_Qnx9bo',
        use: 'sig',
        alg: 'ES256',
        crv: 'P-256',
        x: '2sasAI_nURiuRXeDn6KWiddbw51FP9P4jvo64K8ehak',
        y: 'D0QN3AQ9RNC1kv2n6ZPEODKchfUdxRx7lQT6799EUDk',
      },
    ],
  },
}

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

/**
 * Why `anchor` cannot be a trust anchor, or undefined when it can: an https Entity Identifier (http too with
 * `allowInsecureHttp`) and a JWKS of public EC or RSA keys, each with a `kid`.
 */
export function trustAnchorProblem(anchor: unknown, { allowInsecureHttp = false } = {}): string | undefined {
  if (typeof anchor !== 'object' || anchor === null) return 'a trust anchor is { entityId, jwks }'
  const { entityId, jwks } = anchor as Record<string, unknown>
  if (typeof entityId !== 'string') return 'the trust anchor has no entityId'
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
  const keys = (jwks as { keys?: unknown } | null | undefined)?.keys
  if (!Array.isArray(keys) || keys.length === 0) return `the JWKS of ${entityId} has no keys`
  for (const [index, key] of keys.entries()) {
    const problem = keyProblem(key, index)
    if (problem) return `the JWKS of ${entityId}: ${problem}`
  }
  return undefined
}

/** The anchors a wallet trusts: the built-in one, then `extra`; a later anchor with the same entityId replaces it. */
export function trustAnchors(extra: readonly FederationTrustAnchor[] = []): Map<string, readonly FederationJwk[]> {
  return new Map([CREDIMI_TRUST_ANCHOR, ...extra].map((anchor) => [anchor.entityId, anchor.jwks.keys]))
}
