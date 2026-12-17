import { PresentationRequestError } from '../errors.js'
import { decodeJws } from '../federation/jws.js'

/**
 * The Request Object (RFC 9101) of a request by value or by reference, read by medusa as `@openid4vc/openid4vp` 0.6.0's
 * `verifyJarRequest` reads it: fetched from `request_uri` with GET (medusa POSTs `request_uri_method=post` itself,
 * `request-uri-post.ts`), decoded, then checked for what makes it unusable: an `exp` past or `nbf` ahead, a `typ`
 * other than `oauth-authz-req+jwt`, a `client_id` other than the request's. Each fails the resolution
 * (PresentationRequestError). Its signature is not checked here: `resolve.ts` checks it, and reports one that does not
 * verify as a finding.
 */

export interface RequestObject {
  /** The compact JWS, as received. */
  compact: string
  header: Record<string, unknown>
  payload: Record<string, unknown>
}

const SIGNED_REQUEST_TYPE = 'oauth-authz-req+jwt'
// The `typ` drops `application/` (RFC 7515 §4.1.9); the media type keeps it (RFC 9101 §10.2).
const ACCEPT = `application/${SIGNED_REQUEST_TYPE}, application/jwt;q=0.9, text/plain`

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

async function fetchRequestObject(fetch: typeof globalThis.fetch, requestUri: string): Promise<string> {
  let response: Response
  try {
    response = await fetch(requestUri, { method: 'GET', headers: { Accept: ACCEPT } })
  } catch (cause) {
    throw new PresentationRequestError(
      `Could not fetch the Request Object from request_uri ${requestUri}: ${errorMessage(cause)}`,
      'invalid_request',
      { cause },
    )
  }
  const body = (await response.text()).trim()
  if (!response.ok) {
    let detail: unknown = body
    try {
      detail = JSON.parse(body)
    } catch {
      // Not JSON: the text as answered.
    }
    throw new PresentationRequestError(
      `The request_uri ${requestUri} answered HTTP ${response.status}`,
      'invalid_request',
      { response: detail },
    )
  }
  return body
}

/**
 * The Request Object of a request by value (`request`) or by reference (`request_uri`, fetched through the wallet's
 * recorded `fetch`), decoded. Fails with PresentationRequestError when it cannot be had or read: both parameters,
 * a `request_uri` that answers no 2xx (`invalid_request`), an encrypted answer medusa gave no key for, anything but a
 * compact JWS, or no `client_id` (`invalid_request_object`).
 */
export async function readRequestObject(
  fetch: typeof globalThis.fetch,
  parameters: Record<string, unknown>,
): Promise<RequestObject> {
  if (parameters.request !== undefined && parameters.request_uri !== undefined) {
    throw new PresentationRequestError('request and request_uri cannot both be present', 'invalid_request_object')
  }
  const compact =
    typeof parameters.request === 'string'
      ? parameters.request.trim()
      : await fetchRequestObject(fetch, String(parameters.request_uri))
  if (compact.split('.').length === 5) {
    throw new PresentationRequestError(
      'The request_uri answered with an encrypted Request Object, but medusa offered no key to encrypt it to',
      'invalid_request_object',
    )
  }
  let decoded: ReturnType<typeof decodeJws>
  try {
    decoded = decodeJws(compact)
  } catch (error) {
    throw new PresentationRequestError(
      `The Request Object is not a JWS: ${errorMessage(error)}`,
      'invalid_request_object',
    )
  }
  if (typeof decoded.payload.client_id !== 'string') {
    throw new PresentationRequestError('The Request Object has no client_id', 'invalid_request_object')
  }
  return { compact, header: decoded.header, payload: decoded.payload }
}

/**
 * Checks what makes a Request Object unusable, whoever signed it: an `exp` past or an `nbf` ahead (no clock skew, as
 * `@openid4vc/oauth2` checks them), a `typ` other than `oauth-authz-req+jwt` from OpenID4VP draft 24 on
 * (`invalid_request_object`, RFC 9101 §4), and a `client_id` or `client_id_scheme` other than the request's
 * (`invalid_request`, RFC 9101 §5). `version` is the OpenID4VP draft the request reads as
 * (`parseAuthorizationRequestVersion`).
 */
export function checkRequestObject(
  { header, payload }: RequestObject,
  parameters: Record<string, unknown>,
  version: number,
  now = Date.now(),
): void {
  const seconds = Math.floor(now / 1000)
  if (typeof payload.exp === 'number' && seconds > payload.exp) {
    throw new PresentationRequestError(
      `The Request Object expired at ${new Date(payload.exp * 1000).toISOString()}`,
      'invalid_request_object',
    )
  }
  if (typeof payload.nbf === 'number' && seconds < payload.nbf) {
    throw new PresentationRequestError(
      `The Request Object is not valid before ${new Date(payload.nbf * 1000).toISOString()}`,
      'invalid_request_object',
    )
  }
  if (version >= 24 && header.typ !== SIGNED_REQUEST_TYPE) {
    throw new PresentationRequestError(
      `The Request Object typ is ${String(header.typ)}, not ${SIGNED_REQUEST_TYPE}`,
      'invalid_request_object',
    )
  }
  if (parameters.client_id !== payload.client_id) {
    throw new PresentationRequestError(
      `The request's client_id ${String(parameters.client_id)} is not the Request Object's ${String(payload.client_id)}`,
      'invalid_request',
    )
  }
  if (parameters.client_id_scheme !== undefined && parameters.client_id_scheme !== payload.client_id_scheme) {
    throw new PresentationRequestError(
      `The request's client_id_scheme ${String(parameters.client_id_scheme)} is not the Request Object's`,
      'invalid_request',
    )
  }
}
