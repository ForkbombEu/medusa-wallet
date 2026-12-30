import type { FindingSeverity } from '../findings.js'

/*
 * The form `@owf/jose` 0.9, under the `@openid4vc` 0.11 libraries, asks of a JWK and of an `x5c`, said here so medusa
 * can hand them a document they refuse for one key without the member at fault, and report that member.
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** Standard base64 with its padding (RFC 4648 §4), not base64url. */
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

/** Whether `value` is standard base64 of exactly one DER SEQUENCE, with a minimal length: a certificate, readable or not. */
export function isDerSequence(value: unknown): value is string {
  if (typeof value !== 'string' || value === '' || !BASE64.test(value)) return false
  const bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0))
  const [tag, first] = bytes
  if (tag !== 0x30 || first === undefined) return false
  if (first < 0x80) return bytes.length === 2 + first
  const size = first & 0x7f
  if (size === 0 || size > 4 || bytes.length < 2 + size || bytes[2] === 0) return false
  const length = bytes.slice(2, 2 + size).reduce((total, byte) => total * 256 + byte, 0)
  return length >= 0x80 && bytes.length === 2 + size + length
}

/** The string parameters of any JWK (RFC 7517 §4), `kty` aside, and of its key (RFC 7518 §6): the libraries want none empty. */
const COMMON_PARAMETERS = ['use', 'alg', 'kid', 'x5u', 'x5t', 'x5t#S256']
const KEY_PARAMETERS = ['crv', 'x', 'y', 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'k']

/** Parameters that must be present, each with the text that says so: an empty one is an `error`, as a missing one is. */
export type RequiredParameters = Readonly<Record<string, string>>

/**
 * The parameters every public key of a `kty` must have. An EC coordinate MUST also be the full size of one (RFC 7518
 * §6.2.1.2, §6.2.1.3), and an RSA integer has at least one octet (§2, Base64urlUInt).
 */
const REQUIRED_OF_KEY: Record<string, RequiredParameters> = {
  EC: { crv: 'RFC 7518 §6.2.1', x: 'RFC 7518 §6.2.1', y: 'RFC 7518 §6.2.1' },
  RSA: { n: 'RFC 7518 §2, §6.3.1', e: 'RFC 7518 §2, §6.3.1' },
}

export interface JwkProblem {
  parameter: string
  severity: FindingSeverity
  message: string
  spec: string
}

/**
 * `jwk` without the parameters the libraries refuse it for, and what is wrong with each: an empty string (a `warning`,
 * since no MUST of RFC 7517 rules it out, but an `error` for a parameter of `REQUIRED_OF_KEY`, or of `required`, what
 * the document the key is in requires of it), and an `x5c` that is no chain of
 * certificates (an `error`: the first "MUST" be the certificate of the key, RFC 7517 §4.7). The key itself is as before.
 * A value of another type is left for the library to refuse.
 */
export function acceptedJwk(
  jwk: Record<string, unknown>,
  required: RequiredParameters = {},
): { jwk: Record<string, unknown>; problems: JwkProblem[] } {
  const accepted = { ...jwk }
  const problems: JwkProblem[] = []
  const drop = (parameter: string, severity: FindingSeverity, message: string, spec: string) => {
    delete accepted[parameter]
    problems.push({ parameter, severity, message, spec })
  }
  const mustHave: RequiredParameters = { ...REQUIRED_OF_KEY[String(jwk.kty)], ...required }
  for (const parameter of [...COMMON_PARAMETERS, ...KEY_PARAMETERS]) {
    if (jwk[parameter] !== '') continue
    const spec = mustHave[parameter]
    const definition = COMMON_PARAMETERS.includes(parameter) ? 'RFC 7517 §4' : 'RFC 7518 §6'
    drop(parameter, spec ? 'error' : 'warning', `an empty ${parameter}`, spec ?? definition)
  }
  if (Array.isArray(jwk.key_ops) && jwk.key_ops.includes('')) {
    drop('key_ops', 'warning', 'an empty value in key_ops', 'RFC 7517 §4.3')
  }
  const { x5c } = jwk
  if (Array.isArray(x5c) && !(x5c.length > 0 && x5c.every(isDerSequence))) {
    drop('x5c', 'error', 'an x5c that is not a chain of base64 DER certificates', 'RFC 7517 §4.7')
  }
  return { jwk: accepted, problems }
}

/**
 * A JWK Set to encrypt to: `acceptedJwks`, with an empty `kid` put back, since the JWE must name the key by the `kid` it
 * has, and nothing checks the form of one once the request is read.
 */
export function encryptionJwks(jwks: unknown): unknown {
  const { jwks: accepted, problems } = acceptedJwks(jwks)
  if (problems.length === 0) return jwks
  const sent = (jwks as { keys: unknown[] }).keys
  const keys = (accepted as { keys: unknown[] }).keys.map((key, index) => {
    const original = sent[index]
    return isObject(key) && isObject(original) && original.kid === '' ? { ...key, kid: '' } : key
  })
  return { ...(accepted as object), keys }
}

/**
 * A JWK Set whose keys are each as `acceptedJwk` gives them, with what `requiredOf` says of each; anything that is no
 * JWK Set is given back as it is.
 */
export function acceptedJwks(
  jwks: unknown,
  requiredOf: (key: Record<string, unknown>) => RequiredParameters = () => ({}),
): { jwks: unknown; problems: (JwkProblem & { key: string })[] } {
  if (!isObject(jwks) || !Array.isArray(jwks.keys)) return { jwks, problems: [] }
  const problems: (JwkProblem & { key: string })[] = []
  const keys = jwks.keys.map((key: unknown, index) => {
    if (!isObject(key)) return key
    const accepted = acceptedJwk(key, requiredOf(key))
    const name = typeof key.kid === 'string' && key.kid !== '' ? `key ${key.kid}` : `key ${index + 1}`
    problems.push(...accepted.problems.map((problem) => ({ ...problem, key: name })))
    return accepted.jwk
  })
  return { jwks: problems.length > 0 ? { ...jwks, keys } : jwks, problems }
}
