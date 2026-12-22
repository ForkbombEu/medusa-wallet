import type { FederationJwk } from './types.js'

/**
 * Compact JWS (RFC 7515) decoding and signature verification for federation entity statements, on WebCrypto, which
 * Node.js and browsers both provide. Only public keys from a statement's `jwks` or a pinned anchor are used: no KMS.
 */

export interface DecodedJws {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  /** `<header>.<payload>` as sent, the bytes the signature covers. */
  signingInput: Uint8Array<ArrayBuffer>
  signature: Uint8Array<ArrayBuffer>
}

// Structural WebCrypto shapes, so the module compiles with or without the DOM library.
type PublicKeyJwk = { kty: string; crv?: string; x?: string; y?: string; n?: string; e?: string }
type Verifier = {
  importParams: { name: string; namedCurve?: string; hash?: string }
  verifyParams: { name: string; hash?: string; saltLength?: number }
  kty: 'EC' | 'RSA'
  crv?: string
}

// Asymmetric JWS algorithms (RFC 7518 §3) WebCrypto verifies everywhere. EdDSA is left out: not every browser has it.
const VERIFIERS: Record<string, Verifier> = {
  ES256: ecdsa('P-256', 'SHA-256'),
  ES384: ecdsa('P-384', 'SHA-384'),
  ES512: ecdsa('P-521', 'SHA-512'),
  RS256: rsa('RSASSA-PKCS1-v1_5', 'SHA-256'),
  RS384: rsa('RSASSA-PKCS1-v1_5', 'SHA-384'),
  RS512: rsa('RSASSA-PKCS1-v1_5', 'SHA-512'),
  PS256: rsa('RSA-PSS', 'SHA-256', 32),
  PS384: rsa('RSA-PSS', 'SHA-384', 48),
  PS512: rsa('RSA-PSS', 'SHA-512', 64),
}

function ecdsa(namedCurve: string, hash: string): Verifier {
  return {
    importParams: { name: 'ECDSA', namedCurve },
    verifyParams: { name: 'ECDSA', hash },
    kty: 'EC',
    crv: namedCurve,
  }
}

function rsa(name: 'RSASSA-PKCS1-v1_5' | 'RSA-PSS', hash: string, saltLength?: number): Verifier {
  return {
    importParams: { name, hash },
    verifyParams: saltLength === undefined ? { name } : { name, saltLength },
    kty: 'RSA',
  }
}

/** The JWS `alg` values medusa verifies entity statements with. */
export const SUPPORTED_ALGORITHMS = Object.keys(VERIFIERS)

/** base64url without padding (RFC 7515 §2); throws on any other alphabet. */
export function base64UrlDecode(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('not base64url')
  const binary = atob(
    text
      .replace(/-/g, '+')
      .replace(/_/g, '/')
      .padEnd(Math.ceil(text.length / 4) * 4, '='),
  )
  return Uint8Array.from(binary, (character) => character.charCodeAt(0))
}

/** base64url without padding (RFC 7515 §2). */
export function base64UrlEncode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

function jsonObject(bytes: Uint8Array): Record<string, unknown> {
  const value: unknown = JSON.parse(new TextDecoder().decode(bytes))
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('not a JSON object')
  return value as Record<string, unknown>
}

/** Splits a compact JWS; throws when it is not three base64url parts with JSON object header and payload. */
export function decodeJws(compact: string): DecodedJws {
  const parts = compact.trim().split('.')
  if (parts.length !== 3) throw new Error('not a compact JWS')
  const [header = '', payload = '', signature = ''] = parts
  return {
    header: jsonObject(base64UrlDecode(header)),
    payload: jsonObject(base64UrlDecode(payload)),
    signingInput: new TextEncoder().encode(`${header}.${payload}`),
    signature: base64UrlDecode(signature),
  }
}

/** The public parameters WebCrypto needs; a private `d` or symmetric `k` is never imported. */
function publicJwk(jwk: FederationJwk, verifier: Verifier): PublicKeyJwk {
  if (jwk.kty !== verifier.kty) throw new Error(`key ${jwk.kid ?? ''} is ${jwk.kty}, not ${verifier.kty}`)
  if (verifier.kty === 'EC') {
    if (jwk.crv !== verifier.crv) throw new Error(`key ${jwk.kid ?? ''} is on ${String(jwk.crv)}, not ${verifier.crv}`)
    return { kty: 'EC', crv: String(jwk.crv), x: String(jwk.x), y: String(jwk.y) }
  }
  return { kty: 'RSA', n: String(jwk.n), e: String(jwk.e) }
}

function verifierOf({ header: { alg } }: DecodedJws): Verifier {
  const verifier = typeof alg === 'string' ? VERIFIERS[alg] : undefined
  if (!verifier) throw new Error(`unsupported signature algorithm ${String(alg)}`)
  return verifier
}

/**
 * Whether the signature of `jws` verifies with `jwk`. Throws, with the reason, when that cannot be told: an algorithm
 * medusa does not support, or a key that does not fit it or cannot be read.
 */
export async function verifyWithKey(jws: DecodedJws, jwk: Record<string, unknown>): Promise<boolean> {
  const verifier = verifierOf(jws)
  const imported = publicJwk(jwk as FederationJwk, verifier)
  const key = await crypto.subtle.importKey('jwk', imported, verifier.importParams, false, ['verify'])
  return crypto.subtle.verify(verifier.verifyParams, key, jws.signature, jws.signingInput)
}

/**
 * Verifies `jws` with the key of `keys` its header names by `kid`. Throws, with the reason, when the algorithm is not
 * supported, no key has that `kid`, the key does not fit the algorithm, or the signature does not verify.
 */
export async function verifyJws(jws: DecodedJws, keys: readonly FederationJwk[]): Promise<void> {
  const { alg, kid } = jws.header
  verifierOf(jws)
  if (typeof kid !== 'string') throw new Error('the statement names no kid')
  const jwk = keys.find((candidate) => candidate.kid === kid)
  if (!jwk) throw new Error(`no key with kid ${kid}`)
  if (typeof jwk.alg === 'string' && jwk.alg !== alg) throw new Error(`key ${kid} is for ${jwk.alg}, not ${alg}`)
  if (!(await verifyWithKey(jws, jwk))) {
    throw new Error(`the signature by key ${kid} does not verify`)
  }
}
