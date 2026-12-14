import { PresentationRequestError, UnsupportedPresentationRequestError } from '../errors.js'

/*
 * OpenID4VP requests medusa refuses by design, each with a named error (UnsupportedPresentationRequestError) and the
 * OpenID4VP 1.0 §8.5 code its Authorization Error Response carries: `STANDARDS.md`, To confirm, lists them.
 */

/**
 * The refusal of a `response_type` other than `vp_token`: `id_token` in it (`vp_token id_token`, `id_token`) asks for a
 * Self-Issued OpenID Provider v2 ID Token, `code` for an authorization code, both named; any other is refused
 * unnamed. Undefined for `vp_token`, and for a request with no `response_type`, which the libraries refuse.
 */
export function responseTypeRefusal(responseType: unknown): PresentationRequestError | undefined {
  if (typeof responseType !== 'string' || responseType === 'vp_token') return undefined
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
    `medusa answers response_type vp_token only, not ${responseType}`,
    'unsupported_response_type',
  )
}

/**
 * The refusal of a Request Object in the JWS JSON Serialization (RFC 7515 §7.2), as the Digital Credentials API's
 * `openid4vp-v1-multisigned` protocol sends it (OpenID4VP 1.0 Appendix A): Credo 0.7.5 reads compact JWS only.
 */
export function multisignedRefusal(): UnsupportedPresentationRequestError {
  return new UnsupportedPresentationRequestError(
    'multisigned_request',
    'The request is a multi-signed Request Object (JWS JSON Serialization, openid4vp-v1-multisigned): medusa reads compact JWS Request Objects only, as Credo 0.7.5 does',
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
