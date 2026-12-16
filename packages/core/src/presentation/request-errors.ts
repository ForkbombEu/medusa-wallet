import type { Exchange } from '../exchanges/types.js'
import { PRESENTATION_ERROR_CODES, type PresentationErrorCode } from './types.js'

/*
 * What a request that failed to resolve said, and the OpenID4VP 1.0 §8.5 code its failure maps to
 * (`docs/architecture.md`, Presentation). Credo and the `@openid4vc` libraries throw an
 * `Oauth2ServerErrorResponseError` carrying an OAuth error code for most failures, and generic errors (zod, JWT,
 * `CredoError`, `TypeError`) for the rest; the request itself, decoded without verifying it, settles what they leave
 * open.
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** The query parameters of an authorization request URI, whatever its scheme. */
export function requestParameters(uri: string): URLSearchParams {
  const query = uri.indexOf('?')
  return new URLSearchParams(query === -1 ? '' : uri.slice(query + 1).split('#')[0])
}

function base64UrlJson(segment: string | undefined): unknown {
  if (segment === undefined) return undefined
  try {
    const base64 = segment.replace(/-/g, '+').replace(/_/g, '/')
    const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0))
    return JSON.parse(new TextDecoder().decode(bytes))
  } catch {
    return undefined
  }
}

/** The payload of a compact JWS, unverified; undefined for anything else (a JWE included). */
export function jwtPayload(jwt: string): Record<string, unknown> | undefined {
  const parts = jwt.trim().split('.')
  if (parts.length !== 3) return undefined
  const payload = base64UrlJson(parts[1])
  return isObject(payload) ? payload : undefined
}

function parseJsonParameter(value: string): unknown {
  if (!value.startsWith('{') && !value.startsWith('[')) return value
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

// What `request_uri` answered, as the exchange recorded it.
function fetchedRequestObject(exchange: Exchange, requestUri: string): string | undefined {
  for (const step of exchange.steps) {
    for (const message of step.messages) {
      if (message.request.url === requestUri && message.response && message.response.encoding === undefined) {
        // A Request Object that came encrypted, as medusa decrypted it.
        return message.response.plaintext ?? message.response.body
      }
    }
  }
  return undefined
}

/**
 * The Request Object as the wallet received it, without verifying it: the `request` parameter, or what `request_uri`
 * answered as the exchange recorded it. Undefined for a plain request, or one whose `request_uri` answered nothing.
 */
export function requestObjectJwt(uri: string, exchange: Exchange): string | undefined {
  const parameters = requestParameters(uri)
  const request = parameters.get('request')
  if (request !== null) return request.trim()
  const requestUri = parameters.get('request_uri')
  if (requestUri === null) return undefined
  return fetchedRequestObject(exchange, requestUri)?.trim()
}

/** The JOSE header of a compact JWS or JWE, unverified. */
export function joseHeader(jwt: string): Record<string, unknown> | undefined {
  const header = base64UrlJson(jwt.split('.')[0])
  return isObject(header) ? header : undefined
}

/** The parameters of an authorization request URI, JSON ones parsed. */
export function requestUriParameters(uri: string): Record<string, unknown> {
  return Object.fromEntries(
    [...requestParameters(uri).entries()].map(([key, value]) => [key, parseJsonParameter(value)]),
  )
}

/**
 * The request's parameters, without verifying anything: the Request Object's claims for a signed request (fetched
 * from `request_uri` as the exchange recorded it), the URI's parameters for a plain one. Undefined when there is
 * nothing to read, e.g. a request_uri that answered no JWS.
 */
export function decodeRequestUnverified(uri: string, exchange: Exchange): Record<string, unknown> | undefined {
  const parameters = requestParameters(uri)
  if (parameters.has('request') || parameters.has('request_uri')) {
    const jwt = requestObjectJwt(uri, exchange)
    return jwt === undefined ? undefined : jwtPayload(jwt)
  }
  if ([...parameters.keys()].length === 0) return undefined
  return requestUriParameters(uri)
}

/** The body of an error answer to the `request_uri` fetch, as the exchange recorded it. */
export function requestUriErrorBody(uri: string, exchange: Exchange): unknown {
  const requestUri = requestParameters(uri).get('request_uri')
  if (requestUri === null) return undefined
  for (const step of exchange.steps) {
    for (const message of step.messages) {
      const { response } = message
      if (message.request.url !== requestUri || !response || response.status < 400) continue
      if (response.body === undefined) return undefined
      try {
        return JSON.parse(response.body)
      } catch {
        return response.body
      }
    }
  }
  return undefined
}

type OauthErrorResponse = { error?: unknown; error_description?: unknown }

function oauthErrorResponse(error: unknown): OauthErrorResponse | undefined {
  if (!isObject(error)) return undefined
  const response = (error as { errorResponse?: unknown }).errorResponse
  return isObject(response) ? response : undefined
}

// The error and its causes, outermost first.
function causes(error: unknown): unknown[] {
  const chain: unknown[] = []
  let current = error
  while (current !== undefined && chain.length < 10) {
    chain.push(current)
    current = current instanceof Error ? current.cause : undefined
  }
  return chain
}

const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error))

/** What went wrong, in one line: the OAuth `error_description` when the library gave one, else the message. */
export function describeRequestFailure(error: unknown): string {
  const response = oauthErrorResponse(error)
  if (typeof response?.error_description === 'string') return response.error_description
  return errorText(error).split('\n')[0] ?? ''
}

const isCode = (code: unknown): code is PresentationErrorCode =>
  typeof code === 'string' && (PRESENTATION_ERROR_CODES as readonly string[]).includes(code)

// The `credential_ids` of `transaction_data` that name no query, or a malformed entry.
function transactionDataProblem(request: Record<string, unknown>): boolean {
  const entries = request.transaction_data
  if (entries === undefined) return false
  if (!Array.isArray(entries)) return true
  const dcql = request.dcql_query
  const queryIds = new Set(
    isObject(dcql) && Array.isArray(dcql.credentials)
      ? dcql.credentials.flatMap((query) => (isObject(query) && typeof query.id === 'string' ? [query.id] : []))
      : [],
  )
  return entries.some((entry) => {
    const decoded = typeof entry === 'string' ? base64UrlJson(entry) : undefined
    if (!isObject(decoded) || typeof decoded.type !== 'string' || !Array.isArray(decoded.credential_ids)) return true
    return decoded.credential_ids.some((id) => typeof id !== 'string' || !queryIds.has(id))
  })
}

/**
 * Whether a client id has a prefix medusa does not answer: `verifier_attestation`, `openid_federation` (or an
 * `https:` URL), or none at all (a pre-registered verifier). Its failure is `invalid_request`, whatever else breaks.
 */
function unsupportedPrefix(clientId: unknown): boolean {
  if (typeof clientId !== 'string') return false
  if (!clientId.includes(':')) return true
  return /^(verifier_attestation|openid_federation|https?):/.test(clientId)
}

const isCertificateFailure = (error: unknown) =>
  error instanceof Error && /X509|certificate/i.test(`${error.name} ${error.constructor.name} ${error.message}`)

/**
 * The OpenID4VP 1.0 §8.5 code a failure to resolve maps to, from the error thrown and the request as decoded
 * without verifying it (`decodeRequestUnverified`), when there is one. A client id its signer does not match, or a
 * certificate that fails the Request Object, is `invalid_request`: "the Client Identifier passed in the request did not
 * belong to its Client Identifier Prefix, or requirements of a certain prefix were violated". §8.5 gives
 * `invalid_client` only to `client_metadata` sent for a client whose metadata the wallet knows, which medusa, without
 * pre-registration, never sees.
 */
export function requestErrorCode(error: unknown, request: Record<string, unknown> | undefined): PresentationErrorCode {
  if (request) {
    if (unsupportedPrefix(request.client_id)) return 'invalid_request'
    if (typeof request.response_type === 'string' && request.response_type !== 'vp_token') {
      return 'unsupported_response_type'
    }
    if (request.dcql_query === undefined && request.presentation_definition === undefined && request.scope) {
      return 'invalid_scope'
    }
    if (transactionDataProblem(request)) return 'invalid_transaction_data'
  }
  const oauth = oauthErrorResponse(error)
  if (oauth) {
    // The libraries answer `invalid_client` for a client id that fails its prefix, which §8.5 calls `invalid_request`.
    if (oauth.error === 'invalid_client') return 'invalid_request'
    if (isCode(oauth.error)) return oauth.error
    // `invalid_request_uri` (RFC 9101), `server_error` and the like are no §8.5 code.
    return 'invalid_request'
  }
  const chain = causes(error)
  if (chain.some((link) => link instanceof Error && link.constructor.name === 'Oauth2JwtVerificationError')) {
    return chain.slice(1).some(isCertificateFailure) ? 'invalid_request' : 'invalid_request_object'
  }
  return 'invalid_request'
}
