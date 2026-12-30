import type { Finding, FindingSeverity } from '../findings.js'
import { acceptedJwks, encryptionJwks } from '../keys/jwk-form.js'
import { requestFinding } from './request.js'
import { requestUriParameters } from './request-errors.js'

/*
 * What `@openid4vc/openid4vp` 0.11.0 refuses a whole request for although the rest of it can be read and answered: an
 * empty string, a key of `client_metadata.jwks` with a malformed member, a `transaction_data` entry that is not
 * strictly base64url. 0.6.0, under Credo 0.7.5, took them. The library is handed the request without the member at
 * fault, or with a stand-in for a required one; medusa reports it, keeps the original in the log and in the resolved
 * request, and signs over the original: its nonce, and the hash of each `transaction_data` entry as received.
 */

const VP = 'OpenID4VP 1.0'
const EMPTY = ''
/** Stands in for a required value that is empty. It never leaves the wallet. */
const STAND_IN = 'medusa-stand-in'

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

export interface AcceptedRequest {
  /** The request as the library takes it: the same object when it takes it as it is. */
  request: Record<string, unknown>
  findings: Finding[]
}

/** Optional parameters read as absent when they are empty, as RFC 6749 §3.1 has it. */
const OPTIONAL_PARAMETERS = ['scope', 'wallet_nonce']

/** The parameters medusa looks at in a request by value or by reference (RFC 9101 §5). */
const OUTER_PARAMETERS = ['client_id', 'scope']

/** An `error` for the `client_id` beside a Request Object, which RFC 9101 §5 requires; the others are optional. */
const emptyParameter = (name: string) =>
  requestFinding(
    'request.empty_parameter',
    name === 'client_id' ? 'error' : 'warning',
    `the request has an empty ${name}: medusa reads it as absent`,
    name === 'client_id' ? 'RFC 6749 §3.1, RFC 9101 §5' : 'RFC 6749 §3.1',
  )

/** The URI of a request by value or by reference without its empty parameters. */
export function acceptedRequestUri(uri: string): { uri: string; findings: Finding[] } {
  const parameters = requestUriParameters(uri)
  const empty = OUTER_PARAMETERS.filter((name) => parameters[name] === EMPTY)
  if (empty.length === 0) return { uri, findings: [] }
  const [start = '', query = ''] = [uri.slice(0, uri.indexOf('?')), uri.slice(uri.indexOf('?') + 1)]
  const kept = query.split('&').filter((pair) => !empty.includes(pair.split('=')[0] ?? '') || !/^[^=]*=?$/.test(pair))
  return { uri: `${start}?${kept.join('&')}`, findings: empty.map(emptyParameter) }
}

/** The request parameters, or the claims of a Request Object, as the library takes them, and what is wrong with them. */
export function acceptedRequest(request: Record<string, unknown>): AcceptedRequest {
  const accepted = { ...request }
  const findings: Finding[] = []
  for (const name of OPTIONAL_PARAMETERS) {
    if (request[name] !== EMPTY) continue
    delete accepted[name]
    findings.push(emptyParameter(name))
  }
  if (request.nonce === EMPTY) {
    accepted.nonce = STAND_IN
    findings.push(
      requestFinding(
        'request.nonce_empty',
        'error',
        'the nonce is empty: nothing ties the presentation to this request, so it can be replayed',
        `${VP} §5.2, RFC 6749 §3.1`,
      ),
    )
  }
  for (const name of ['verifier_info', 'verifier_attestations']) {
    const entries = request[name]
    if (!Array.isArray(entries)) continue
    const kept = entries.filter((entry) => !(isObject(entry) && entry.format === EMPTY))
    if (kept.length === entries.length) continue
    if (kept.length > 0) accepted[name] = kept
    else delete accepted[name]
    // `verifier_attestations` is the drafts' name: OpenID4VP 1.0 has the wallet ignore a parameter it does not define.
    const final = name === 'verifier_info'
    findings.push(
      requestFinding(
        'request.verifier_info_invalid',
        final ? 'error' : 'warning',
        `an entry of ${name} has an empty format: medusa leaves it out`,
        final ? `${VP} §5.1` : `${VP} §5`,
      ),
    )
  }
  if (isObject(request.client_metadata)) {
    const metadata = acceptedClientMetadata(request.client_metadata, request.response_mode)
    accepted.client_metadata = metadata.clientMetadata
    findings.push(...metadata.findings)
  }
  if (Array.isArray(request.transaction_data)) {
    const entries = request.transaction_data.map(acceptedTransactionData)
    accepted.transaction_data = entries.map(({ entry }) => entry)
    entries.forEach(({ problem }, index) => {
      if (problem === undefined) return
      const message = `transaction_data ${index + 1} ${problem}`
      findings.push(requestFinding('transaction_data.malformed', 'error', message, `${VP} §2, §5.1`))
    })
  }
  return findings.length > 0 ? { request: accepted, findings } : { request, findings }
}

/** `request` for the library to answer: as it takes it, but with the nonce the verifier sent, which is signed over. */
export function answerableRequest<T extends Record<string, unknown>>(request: T): T {
  const accepted = acceptedRequest(request).request
  if (accepted === request) return request
  const { client_metadata: metadata } = accepted
  return {
    ...accepted,
    nonce: request.nonce,
    ...(isObject(metadata) &&
      isObject(request.client_metadata) &&
      metadata.jwks !== undefined && {
        client_metadata: { ...metadata, jwks: encryptionJwks(request.client_metadata.jwks) },
      }),
  } as unknown as T
}

/** `read`, what the library made of `accepted`, with every parameter `accepted` changes as it is in `sent`. */
export function asSent(
  read: Record<string, unknown>,
  sent: Record<string, unknown>,
  accepted: Record<string, unknown>,
): Record<string, unknown> {
  const changed = Object.entries(sent).filter(([name, value]) => accepted[name] !== value)
  return { ...read, ...Object.fromEntries(changed) }
}

/** The algorithm parameters of JARM, which OpenID4VP 1.0 no longer has: an empty one, or `none` miscased, says nothing. */
const JARM_ALGORITHMS = [
  'authorization_signed_response_alg',
  'authorization_encrypted_response_alg',
  'authorization_encrypted_response_enc',
]

/**
 * What OpenID4VP 1.0 requires of a key of `client_metadata.jwks`: a `kid` of each (§5.1), and an `alg` of one the
 * response may be encrypted to (§8.3), so not of a key for signatures, nor when the response goes in clear.
 */
const requiredOf = (responseMode: unknown) => (key: Record<string, unknown>) => ({
  kid: `${VP} §5.1`,
  ...(['direct_post.jwt', 'dc_api.jwt'].includes(String(responseMode)) && key.use !== 'sig' && { alg: `${VP} §8.3` }),
})

/** `client_metadata` as the library takes it, for a response encrypted to one of its keys too. */
export function acceptedClientMetadata(
  metadata: Record<string, unknown>,
  responseMode: unknown,
): {
  clientMetadata: Record<string, unknown>
  findings: Finding[]
} {
  const accepted = { ...metadata }
  const findings: Finding[] = []
  const found = (code: string, severity: FindingSeverity, message: string, spec: string) =>
    findings.push(requestFinding(`client_metadata.${code}`, severity, message, spec))
  const { jwks, problems } = acceptedJwks(metadata.jwks, requiredOf(responseMode))
  if (problems.length > 0) accepted.jwks = jwks
  for (const { key, severity, message, spec } of problems) {
    found('jwk_malformed', severity, `${key} of client_metadata.jwks has ${message}: medusa leaves it out`, spec)
  }
  const { jwks_uri: uri } = metadata
  if (typeof uri === 'string' && URL.canParse(uri) && !/^https:/i.test(uri)) {
    delete accepted.jwks_uri
    // Not a parameter of OpenID4VP 1.0, which has the wallet ignore it (§5.1); RFC 7591 §2 defines it, without asking https.
    found(
      'jwks_uri_not_https',
      'warning',
      `client_metadata.jwks_uri ${uri} is not https, and medusa ignores it`,
      `${VP} §5.1`,
    )
  }
  for (const name of JARM_ALGORITHMS) {
    const value = metadata[name]
    if (typeof value !== 'string' || !(value === EMPTY || (value !== 'none' && value.toLowerCase() === 'none')))
      continue
    delete accepted[name]
    const message = `client_metadata.${name} is ${JSON.stringify(value)}, which names no algorithm: medusa ignores it`
    found('alg_invalid', 'warning', message, 'JARM §3')
  }
  return findings.length > 0 ? { clientMetadata: accepted, findings } : { clientMetadata: metadata, findings }
}

const BASE64_URL = /^[A-Za-z0-9_-]+$/

const base64Url = (bytes: Uint8Array) =>
  btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')

/** The JSON object a `transaction_data` entry holds, read leniently; undefined when there is none. */
function readTransactionData(entry: string): { bytes: Uint8Array; decoded: Record<string, unknown> } | undefined {
  try {
    // Padding or not: `atob` takes none, and refuses too much of it.
    const base64 = entry
      .replace(/\s|=+\s*$/g, '')
      .replace(/-/g, '+')
      .replace(/_/g, '/')
    const bytes = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0))
    const decoded: unknown = JSON.parse(new TextDecoder().decode(bytes))
    return isObject(decoded) ? { bytes, decoded } : undefined
  } catch {
    return undefined
  }
}

const isUtf8 = (bytes: Uint8Array): boolean => {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    return true
  } catch {
    return false
  }
}

/** One entry as the library takes it, and what is wrong with it. One that holds no JSON object is left to fail there. */
function acceptedTransactionData(entry: unknown): { entry: unknown; problem?: string } {
  if (typeof entry !== 'string') return { entry }
  const read = readTransactionData(entry)
  if (!read) {
    if (BASE64_URL.test(entry)) return { entry }
    // Encoded once more, so that this entry fails as transaction data, once the verifier is checked.
    return { entry: base64Url(new TextEncoder().encode(entry)), problem: 'is not a base64url JSON object' }
  }
  const { bytes, decoded } = read
  const problems = [
    ...(BASE64_URL.test(entry) ? [] : ['is not base64url without padding']),
    ...(isUtf8(bytes) ? [] : ['is not UTF-8']),
    ...(decoded.type === EMPTY ? ['has an empty type'] : []),
  ]
  if (problems.length === 0) return { entry }
  const readable = decoded.type === EMPTY ? { ...decoded, type: STAND_IN } : decoded
  return { entry: base64Url(new TextEncoder().encode(JSON.stringify(readable))), problem: problems.join(' and ') }
}

/** A parsed `transaction_data` entry as received: its encoding, which its hash is made of, and an empty `type`. */
export function transactionDataAsSent<T extends { encoded: string; transactionData: { type: string } }>(
  parsed: T,
  sent: unknown,
): T {
  if (typeof sent !== 'string' || parsed.encoded === sent) return parsed
  const type = readTransactionData(sent)?.decoded.type === EMPTY ? EMPTY : parsed.transactionData.type
  return { ...parsed, encoded: sent, transactionData: { ...parsed.transactionData, type } }
}

/** A Request Object that marks an extension as critical: medusa supports none, so it is invalid, whoever signed it. */
export function criticalHeaderFindings(header: Record<string, unknown>): Finding[] {
  if (header.crit === undefined && header.b64 === undefined) return []
  const what = header.crit === undefined ? 'b64' : `crit ${JSON.stringify(header.crit)}`
  return [
    requestFinding(
      'request_object.crit_unsupported',
      'error',
      `the Request Object header has ${what}: medusa supports no such extension, so the signature counts as invalid`,
      `RFC 7515 §4.1.11${header.b64 === undefined ? '' : ', RFC 7797 §6'}`,
    ),
  ]
}
