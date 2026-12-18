import { fetchErrorMessage } from '../exchanges/http.js'

/**
 * Verifier Attestation issuers the wallet trusts by their keys, beside the verifier trust anchors. OpenID4VP 1.0 §12
 * leaves "how the trust is established between Wallet and Issuer and how the public key is obtained for validating the
 * attestation's signature" out of scope, and says the attestation's `iss` "MAY be used to retrieve the issuer's public
 * key". An attestation whose `iss` is configured here is verified with that issuer's keys, whatever its header carries
 * (`x5c`, `jwk`, or a bare `kid`, which picks the key).
 *
 * Without keys configured for its `iss`, an attestation whose header carries no key medusa can verify it with is
 * checked, as a best effort, with the keys its issuer publishes (`fetchAttesterKeys`). §12 names no place for them, nor
 * does any metadata of capture-wallet: `<iss>/jwks.json` is where capture-wallet serves its attester's. A key fetched
 * from the attester proves only that the attester holds it, so it never makes the attester trusted.
 */

/** A public JWK of a Verifier Attestation issuer. */
export interface VerifierAttesterJwk {
  kty: string
  kid?: string
  [parameter: string]: unknown
}

/** A Verifier Attestation issuer, by its `iss`, and the public keys its attestations are signed with. */
export interface VerifierAttester {
  /** The attestation's `iss`, compared as is. */
  issuer: string
  jwks: { keys: VerifierAttesterJwk[] }
}

// Private or symmetric key material: an attester is configured by its public keys only.
const SECRET_PARAMETERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']
const KEY_TYPES = ['EC', 'RSA', 'OKP']

/** Why `key` cannot be an attester key (not a public EC, RSA or OKP JWK), or undefined when it can. */
function keyProblem(key: unknown, index: number): string | undefined {
  if (typeof key !== 'object' || key === null || Array.isArray(key)) return `key ${index} is not a JSON object`
  const jwk = key as Record<string, unknown>
  if (typeof jwk.kty !== 'string' || !KEY_TYPES.includes(jwk.kty)) {
    return `key ${index} has kty ${String(jwk.kty)}; use ${KEY_TYPES.join(', ')}`
  }
  if (jwk.kid !== undefined && typeof jwk.kid !== 'string') return `key ${index} has a kid that is not a string`
  if (SECRET_PARAMETERS.some((parameter) => parameter in jwk)) return `key ${index} holds private key material`
  return undefined
}

/**
 * Why `attester` cannot be a Verifier Attestation issuer, or undefined when it can: a non-empty `issuer` without
 * whitespace and a JWKS of public EC, RSA or OKP keys.
 */
export function verifierAttesterProblem(attester: unknown): string | undefined {
  if (typeof attester !== 'object' || attester === null || Array.isArray(attester)) {
    return 'an attester is { issuer, jwks }'
  }
  const { issuer, jwks } = attester as Record<string, unknown>
  if (typeof issuer !== 'string' || issuer === '') return 'the attester has no issuer'
  if (/\s/.test(issuer)) return `the attester issuer ${JSON.stringify(issuer)} contains whitespace`
  const keys = (jwks as { keys?: unknown } | null | undefined)?.keys
  if (!Array.isArray(keys) || keys.length === 0) return `the JWKS of ${issuer} has no keys`
  for (const [index, key] of keys.entries()) {
    const problem = keyProblem(key, index)
    if (problem) return `the JWKS of ${issuer}: ${problem}`
  }
  return undefined
}

/**
 * Reads the Verifier Attestation issuers as configured, by `issuer`. Throws a TypeError naming the first one that
 * cannot be used, or an issuer listed twice, so a wallet refuses to open with a broken setting.
 */
export function readVerifierAttesters(
  attesters: readonly VerifierAttester[],
): ReadonlyMap<string, readonly VerifierAttesterJwk[]> {
  const read = new Map<string, readonly VerifierAttesterJwk[]>()
  attesters.forEach((attester, index) => {
    const problem = verifierAttesterProblem(attester)
    if (problem) throw new TypeError(`Invalid verifier attester ${index}: ${problem}`)
    if (read.has(attester.issuer)) {
      throw new TypeError(`Invalid verifier attester ${index}: ${attester.issuer} is listed twice`)
    }
    read.set(attester.issuer, attester.jwks.keys)
  })
  return read
}

/** The keys to try for an attestation naming `kid`: the one with that `kid`, or every key when none has it. */
export function attesterKeys(keys: readonly VerifierAttesterJwk[], kid: unknown): readonly VerifierAttesterJwk[] {
  const named = typeof kid === 'string' ? keys.filter((key) => key.kid === kid) : []
  return named.length > 0 ? named : keys
}

// Per request, as for federation statements.
const FETCH_TIMEOUT_MS = 10_000

export interface AttesterKeyFetchOptions {
  /** The wallet's fetch, through the exchange recorder, so the log keeps the request. */
  fetch: typeof globalThis.fetch
  /** Whether an `iss` with a plain-http URL is fetched. */
  allowInsecureHttp?: boolean
  /** Per request; defaults to 10 s. */
  timeoutMs?: number
}

/** The attester's public keys as fetched from `url`, or why none could be had. */
export type FetchedAttesterKeys =
  | { url: string; keys: readonly VerifierAttesterJwk[] }
  | { url?: string; failure: string }

/** Where medusa fetches the keys of the attester `iss` names: `<iss>/jwks.json`, as capture-wallet serves them. */
export function attesterJwksUrl(iss: string): string {
  return `${iss.replace(/\/+$/, '')}/jwks.json`
}

/**
 * Fetches the public keys the attester `iss` names publishes at `<iss>/jwks.json`: a JWKS whose public EC, RSA and OKP
 * keys are kept, any other left out. Throws nothing: an `iss` that is no https URL (http with `allowInsecureHttp`), no
 * answer, an HTTP error or a body with no usable key is a `failure`.
 */
export async function fetchAttesterKeys(
  iss: string,
  { fetch, allowInsecureHttp = false, timeoutMs = FETCH_TIMEOUT_MS }: AttesterKeyFetchOptions,
): Promise<FetchedAttesterKeys> {
  let url: URL
  try {
    url = new URL(attesterJwksUrl(iss))
  } catch {
    return { failure: `its issuer ${iss} is not a URL` }
  }
  if (url.protocol === 'http:' && !allowInsecureHttp) {
    return { url: url.toString(), failure: 'it is plain http, which medusa fetches only when insecure http is allowed' }
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { url: url.toString(), failure: `its issuer ${iss} is not an https URL` }
  }
  const at = url.toString()
  let response: Response
  try {
    response = await fetch(at, {
      headers: { accept: 'application/jwk-set+json, application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (cause) {
    const reason =
      cause instanceof Error && cause.name === 'TimeoutError'
        ? `no answer within ${timeoutMs} ms`
        : fetchErrorMessage(cause)
    return { url: at, failure: reason }
  }
  if (!response.ok) {
    const statusText = response.statusText === '' ? '' : ` ${response.statusText}`
    return { url: at, failure: `HTTP ${response.status}${statusText}` }
  }
  let body: unknown
  try {
    body = await response.json()
  } catch (cause) {
    return { url: at, failure: `the answer is not JSON: ${fetchErrorMessage(cause)}` }
  }
  const listed = (body as { keys?: unknown } | null)?.keys
  if (!Array.isArray(listed)) return { url: at, failure: 'the answer is not a JWKS: it has no keys array' }
  const keys = listed.filter((key, index) => keyProblem(key, index) === undefined) as VerifierAttesterJwk[]
  if (keys.length === 0) {
    const problem = listed.length === 0 ? 'it lists no key' : keyProblem(listed[0], 0)
    return { url: at, failure: `the JWKS holds no usable public key: ${problem}` }
  }
  return { url: at, keys }
}
