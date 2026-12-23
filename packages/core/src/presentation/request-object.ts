import { PresentationRequestError } from '../errors.js'
import { decodeJws } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import { requestFinding } from './request.js'
import { criticalHeaderFindings } from './tolerance.js'

/**
 * The Request Object (RFC 9101) of a request by value or by reference, read by medusa as `@openid4vc/openid4vp` 0.11.0's
 * `verifyJarRequest` reads it: fetched from `request_uri` with GET (medusa POSTs `request_uri_method=post` itself,
 * `request-uri-post.ts`), decoded, then checked: an `exp` past or `nbf` ahead, a `typ` other than
 * `oauth-authz-req+jwt`, a `client_id` other than the request's. The library refuses each; medusa reports each as an
 * `error` finding of area `presentation` and resolves the request all the same, under the Request Object's own
 * `client_id`, the one its signature covers. Only what leaves nothing to resolve fails it (PresentationRequestError):
 * both `request` and `request_uri`, a `request_uri` that answers no 2xx, an encrypted answer medusa gave no key for,
 * anything but a compact JWS, no `client_id`. Its signature is not checked here: `resolve.ts` checks it, and reports one
 * that does not verify as a finding.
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

const VP = 'OpenID4VP 1.0'

/**
 * Checks a Request Object whoever signed it, as `@openid4vc/openid4vp` 0.11.0 would before refusing it: an `exp` past
 * or an `nbf` ahead (no clock skew, where the library allows 30 seconds), a `typ` other than `oauth-authz-req+jwt` from
 * OpenID4VP draft 24 on, a `client_id` or `client_id_scheme` other than the request's (RFC 9101 §5: the request's own
 * parameters are not integrity protected). Each is an `error` finding: strict mode for `presentation` refuses it
 * (`invalid_request_object` for the Request Object's own claims, `invalid_request` for the client id). `version` is the
 * OpenID4VP draft the request reads as (`parseAuthorizationRequestVersion`).
 */
export function checkRequestObject(
  { header, payload }: RequestObject,
  parameters: Record<string, unknown>,
  version: number,
  now = Date.now(),
): Finding[] {
  const findings: Finding[] = criticalHeaderFindings(header)
  const seconds = Math.floor(now / 1000)
  if (typeof payload.exp === 'number' && seconds > payload.exp) {
    findings.push(
      requestFinding(
        'request_object.expired',
        'error',
        `the Request Object expired at ${new Date(payload.exp * 1000).toISOString()}`,
        'RFC 7519 §4.1.4',
      ),
    )
  }
  if (typeof payload.nbf === 'number' && seconds < payload.nbf) {
    findings.push(
      requestFinding(
        'request_object.not_yet_valid',
        'error',
        `the Request Object is not valid before ${new Date(payload.nbf * 1000).toISOString()}`,
        'RFC 7519 §4.1.5',
      ),
    )
  }
  if (version >= 24 && header.typ !== SIGNED_REQUEST_TYPE) {
    findings.push(
      requestFinding(
        'request_object.typ',
        'error',
        `the Request Object typ is ${JSON.stringify(header.typ)}, not ${SIGNED_REQUEST_TYPE}`,
        `${VP} §5, RFC 9101 §4`,
      ),
    )
  }
  if (parameters.client_id !== payload.client_id) {
    findings.push(
      requestFinding(
        'request.client_id_mismatch',
        'error',
        `the request's client_id ${JSON.stringify(parameters.client_id)} is not the Request Object's ${JSON.stringify(payload.client_id)}`,
        `${VP} §5, RFC 9101 §5`,
      ),
    )
  }
  if (parameters.client_id_scheme !== undefined && parameters.client_id_scheme !== payload.client_id_scheme) {
    findings.push(
      requestFinding(
        'request.client_id_mismatch',
        'error',
        `the request's client_id_scheme ${JSON.stringify(parameters.client_id_scheme)} is not the Request Object's ${JSON.stringify(payload.client_id_scheme)}`,
        'RFC 9101 §5',
      ),
    )
  }
  return findings
}
