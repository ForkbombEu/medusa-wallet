import { PresentationRequestError, UnsupportedPresentationRequestError } from '../errors.js'
import type { Finding } from '../findings.js'

/*
 * OpenID4VP requests medusa refuses by design, each with a named error (UnsupportedPresentationRequestError) and the
 * OpenID4VP 1.0 §8.5 code its Authorization Error Response carries: `STANDARDS.md`, To confirm, lists them.
 */

/**
 * The registered `response_type` values (IANA OAuth Authorization Endpoint Response Types), each as its space-separated
 * values sorted, since their order does not matter (RFC 6749 §3.1.1).
 */
const REGISTERED_RESPONSE_TYPES = new Set([
  'code',
  'code id_token',
  'code id_token token',
  'code token',
  'id_token',
  'id_token token',
  'id_token vp_token',
  'none',
  'token',
  'vp_token',
])

/** A `response_type` other than `vp_token`, the only one medusa answers. */
const isUnsupported = (responseType: unknown): responseType is string =>
  typeof responseType === 'string' && responseType !== 'vp_token'

/**
 * What medusa finds in a `response_type` other than `vp_token`, before it refuses the request (`responseTypeRefusal`):
 * a `warning` for a registered value, which breaks no rule of OpenID4VP 1.0 (§5.6 and §8 define `vp_token`,
 * `vp_token id_token` and `code`, and leave the VP Token unspecified for any other), an `error` for one that is not
 * registered, which RFC 6749 §3.1.1 forbids.
 */
export function responseTypeFindings(responseType: unknown): Finding[] {
  if (!isUnsupported(responseType)) return []
  const values = responseType.split(' ').filter((value) => value !== '')
  const registered = REGISTERED_RESPONSE_TYPES.has([...values].sort().join(' '))
  const defined = values.includes('vp_token') || responseType === 'code'
  const why = !registered
    ? 'it is no registered response type'
    : defined
      ? 'OpenID4VP defines it, but medusa does not implement it'
      : 'OpenID4VP says nothing of a VP Token for it'
  return [
    {
      code: 'vp.request.response_type_unsupported',
      severity: registered ? 'warning' : 'error',
      message: `the request has response_type ${JSON.stringify(responseType)}, not vp_token: ${why}, so medusa checks the request but does not answer it`,
      spec: `${registered ? '' : 'RFC 6749 §3.1.1, '}OpenID4VP 1.0 §5.6, §8`,
      step: 'request',
      area: 'presentation',
    },
  ]
}

/**
 * The parameters with `response_type` `vp_token` in place of one medusa does not answer, for the libraries, which refuse
 * the whole request for it: the rest of it is then checked, and the request refused afterwards.
 */
export function readableParameters(parameters: Record<string, unknown>): Record<string, unknown> {
  return isUnsupported(parameters.response_type) ? { ...parameters, response_type: 'vp_token' } : parameters
}

/** An authorization request URI, as `readableParameters`. */
export function readableUri(uri: string): string {
  return uri.replace(/([?&]response_type=)[^&#]*/, '$1vp_token')
}

/**
 * The refusal of a `response_type` other than `vp_token`: `id_token` in it (`vp_token id_token`, `id_token`) asks for a
 * Self-Issued OpenID Provider v2 ID Token, `code` for an authorization code, both named; any other is refused
 * unnamed. Undefined for `vp_token`, and for a request with no `response_type`, which the libraries refuse.
 */
export function responseTypeRefusal(responseType: unknown): PresentationRequestError | undefined {
  if (!isUnsupported(responseType)) return undefined
  const values = responseType.split(' ').filter((value) => value !== '')
  if (values.includes('id_token')) {
    return new UnsupportedPresentationRequestError(
      'siopv2',
      `response_type ${JSON.stringify(responseType)} asks for a Self-Issued ID Token (SIOPv2) beside the presentation: medusa does not implement SIOPv2 and answers response_type vp_token only`,
      'unsupported_response_type',
    )
  }
  if (values.includes('code')) {
    return new UnsupportedPresentationRequestError(
      'authorization_code',
      `response_type ${JSON.stringify(responseType)} asks for an authorization code, to fetch the presentation from a token endpoint: medusa answers response_type vp_token only`,
      'unsupported_response_type',
    )
  }
  return new PresentationRequestError(
    `medusa answers response_type vp_token only, not ${JSON.stringify(responseType)}`,
    'unsupported_response_type',
  )
}

/**
 * The refusal of a Request Object in the JWS JSON Serialization (RFC 7515 §7.2), as the Digital Credentials API's
 * `openid4vp-v1-multisigned` protocol sends it (OpenID4VP 1.0 Appendix A): Credo 0.8.0-alpha reads compact JWS only.
 */
export function multisignedRefusal(): UnsupportedPresentationRequestError {
  return new UnsupportedPresentationRequestError(
    'multisigned_request',
    'The request is a multi-signed Request Object (JWS JSON Serialization, openid4vp-v1-multisigned): medusa reads compact JWS Request Objects only, as Credo 0.8.0-alpha does',
    'invalid_request_object',
  )
}

/**
 * The same refusal, now naming the exchange that logged it (and how telling the verifier went): a named one stays
 * named.
 */
export function withExchange(
  failure: PresentationRequestError,
  options: ConstructorParameters<typeof PresentationRequestError>[2],
): PresentationRequestError {
  if (failure instanceof UnsupportedPresentationRequestError) {
    return new UnsupportedPresentationRequestError(failure.feature, failure.message, failure.errorCode, options)
  }
  return new PresentationRequestError(failure.message, failure.errorCode, options)
}
