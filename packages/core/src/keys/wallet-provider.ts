import type { Kms } from '@credo-ts/core'
import { IssuanceError } from '../errors.js'
import { fetchErrorMessage } from '../exchanges/http.js'
import { type DecodedJws, decodeJws } from '../federation/jws.js'

/**
 * A wallet provider as key attester: the endpoint `https://wallet-provider.eudiw.dev/key-attestation/jwk-set` answers,
 * and any other with the same interface. medusa POSTs `{ "jwkSet": { "keys": [<public JWK>] }, "nonce"?: "…" }` and
 * gets `{ "keyAttestation": "<key-attestation+jwt>" }` (OpenID4VCI 1.0 Appendix D.1). No specification defines the
 * endpoint. The provider learns the holder's public key, and the issuer's `c_nonce` for an `attestation` proof; nothing
 * else is sent.
 */

const TIMEOUT_MS = 10_000
const CONTENT_TYPE = 'application/json'

/**
 * Why `url` cannot be a wallet provider's key attestation endpoint, or undefined when it can: an https URL (http too
 * with `allowInsecureHttp`) without credentials or a fragment.
 */
export function walletProviderUrlProblem(url: string, { allowInsecureHttp = false } = {}): string | undefined {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return `${url} is not a URL`
  }
  if (parsed.protocol !== 'https:' && !(allowInsecureHttp && parsed.protocol === 'http:')) {
    return `${url} is not an https URL`
  }
  if (parsed.username !== '' || parsed.password !== '') return 'the wallet provider URL holds credentials'
  if (parsed.hash !== '') return `${url} has a fragment`
  return undefined
}

export interface WalletProviderOptions {
  /** The provider's key attestation endpoint, checked with `walletProviderUrlProblem` when the wallet opens. */
  url: string
  /** The wallet's fetch, through the exchange recorder, so the log keeps the request. */
  fetch: typeof globalThis.fetch
  /** Defaults to 10 s. */
  timeoutMs?: number
}

export interface WalletProviderRequest {
  /** The holder key, with its KMS key id as `kid`, which the attestation must list it under. */
  holderKey: Kms.PublicJwk
  /** The `c_nonce`, for an `attestation` proof only. */
  nonce?: string | undefined
  /** Hears of any answer that reads as a JWT before it is judged, so what is wrong with a refused one is known too. */
  inspect?: (attestation: DecodedJws) => Promise<void>
}

// Named one by one: whatever a key carries, only its public parameters and its kid leave the wallet.
function publicParameters(key: Kms.PublicJwk): Record<string, unknown> {
  const { kty, crv, x, y, kid } = key.toJson({ includeKid: true }) as Record<string, unknown>
  return { kty, crv, x, y, kid }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function json(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

/** Whether `value` is standard base64 of one DER SEQUENCE: all the library asks of a certificate, which may be unreadable. */
function isDerSequence(value: string): boolean {
  let bytes: Uint8Array
  try {
    bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0))
  } catch {
    return false
  }
  const [tag, length] = bytes
  if (tag !== 0x30 || length === undefined) return false
  if (length < 0x80) return bytes.length === 2 + length
  const size = length & 0x7f
  return bytes.length === 2 + size + bytes.slice(2, 2 + size).reduce((total, byte) => total * 256 + byte, 0)
}

/**
 * What `@openid4vc/openid4vci` 0.11.0 refuses to put in a credential request, said here so the failure names the
 * provider; `attestation-findings.ts` reports the rules it breaks.
 */
function unsendable({ header, payload }: DecodedJws): string[] {
  const problems: string[] = []
  const strings = (value: unknown) => Array.isArray(value) && value.every((entry) => typeof entry === 'string')
  if (typeof header.alg !== 'string' || header.alg === 'none') problems.push('it is not signed')
  if (header.x5c !== undefined && !strings(header.x5c)) problems.push('its x5c is not an array of strings')
  else if (Array.isArray(header.x5c) && !(header.x5c.length > 0 && header.x5c.every(isDerSequence))) {
    problems.push('its x5c is not a chain of base64 DER certificates')
  }
  if (header.jwk !== undefined && header.kid !== undefined) problems.push('its header has both jwk and kid')
  for (const claim of ['key_storage', 'user_authentication']) {
    const value = payload[claim]
    if (value !== undefined && !(strings(value) && (value as unknown[]).length > 0)) {
      problems.push(`its ${claim} is not a non-empty array of strings`)
    }
  }
  const { certification, status } = payload
  if (certification !== undefined && !(typeof certification === 'string' && URL.canParse(certification))) {
    problems.push('its certification is not a URL')
  }
  if (status !== undefined && !isObject(status)) problems.push('its status is not an object')
  return problems
}

/** Everything that keeps `attestation` from being the key attestation asked for; empty when nothing does. */
function attestationProblems(decoded: DecodedJws, asked: Record<string, unknown>, nonce: string | undefined): string[] {
  const { header, payload } = decoded
  const problems: string[] = []
  if (header.typ !== 'key-attestation+jwt') problems.push(`its typ is ${String(header.typ)}, not key-attestation+jwt`)
  if (typeof payload.iat !== 'number') problems.push('it has no iat')
  problems.push(...unsendable(decoded))
  // Appendix D.1: exp is optional, unless the attestation goes in a jwt proof.
  if (typeof payload.exp === 'number') {
    if (payload.exp * 1000 <= Date.now()) problems.push('it is expired')
  } else if (payload.exp !== undefined || nonce === undefined) {
    problems.push('it has no exp')
  }
  const keys = Array.isArray(payload.attested_keys) ? payload.attested_keys : []
  if (keys.length !== 1) problems.push(`it attests ${keys.length} keys, not the one sent`)
  else if (!isObject(keys[0]) || Object.entries(asked).some(([name, value]) => keys[0][name] !== value)) {
    problems.push('it attests another key, or the key under another kid')
  }
  // A nonce medusa did not ask for matters too: Credo would send an attestation proof instead of the jwt one.
  if (payload.nonce !== nonce) {
    problems.push(nonce === undefined ? 'it carries a nonce, though none was sent' : 'it does not carry the nonce sent')
  }
  return problems
}

/**
 * Asks the wallet provider to attest `holderKey` and returns its `key-attestation+jwt`, once it is the one asked for:
 * it parses, attests that key alone, carries the nonce exactly when one was sent, and is not expired. Its
 * signature and everything else about it go to `inspect`, which reports. Throws IssuanceError naming the provider, with
 * its answer as `response`, on any failure; there is no other attester to fall back to.
 */
export async function requestKeyAttestation(
  { url, fetch, timeoutMs = TIMEOUT_MS }: WalletProviderOptions,
  { holderKey, nonce, inspect }: WalletProviderRequest,
): Promise<string> {
  const fail = (reason: string, response?: unknown, cause?: unknown) =>
    new IssuanceError(
      `The wallet provider ${url} gave no usable key attestation: ${reason}`,
      response,
      cause === undefined ? undefined : { cause },
    )
  const key = publicParameters(holderKey)
  let response: Response
  let text: string
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { accept: CONTENT_TYPE, 'content-type': CONTENT_TYPE },
      body: JSON.stringify({ jwkSet: { keys: [key] }, ...(nonce !== undefined && { nonce }) }),
      signal: AbortSignal.timeout(timeoutMs),
    })
    text = await response.text()
  } catch (cause) {
    const timedOut = cause instanceof Error && cause.name === 'TimeoutError'
    throw fail(timedOut ? `no answer within ${timeoutMs} ms` : fetchErrorMessage(cause), undefined, cause)
  }
  const body = json(text)
  const answer = body ?? (text === '' ? undefined : text)
  if (!response.ok) {
    const statusText = response.statusText === '' ? '' : ` ${response.statusText}`
    throw fail(`HTTP ${response.status}${statusText}`, answer)
  }
  if (!isObject(body) || typeof body.keyAttestation !== 'string') {
    throw fail('its answer is not JSON with a keyAttestation', answer)
  }
  let decoded: DecodedJws
  try {
    decoded = decodeJws(body.keyAttestation)
  } catch (cause) {
    throw fail(`it is not a JWT: ${fetchErrorMessage(cause)}`, answer)
  }
  await inspect?.(decoded)
  const problems = attestationProblems(decoded, key, nonce)
  if (problems.length > 0) throw fail(problems.join('; '), answer)
  return body.keyAttestation
}
