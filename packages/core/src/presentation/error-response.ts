import { Kms, TypedArrayEncoder } from '@credo-ts/core'
import { OpenId4VpHolderService } from '@credo-ts/openid4vc'
import type { MedusaAgent } from '../agent.js'
import type { Exchange } from '../exchanges/types.js'
import { revealResponsePlaintext, verifierResponse } from './response.js'
import type { PresentationErrorCode, SentErrorResponse } from './types.js'

/*
 * Authorization Error Responses (OpenID4VP 1.0 §8.5): Credo 0.7.5 only accepts a request, so core builds and sends
 * them with the same `Openid4vpClient` Credo answers with (`@openid4vc/openid4vp`), POSTed to `response_uri` as a
 * form, in clear for `direct_post` and encrypted to the verifier's key inside `response` for `direct_post.jwt`.
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

// What medusa encrypts `direct_post.jwt` responses with, as Credo's holder does.
const JARM_SERVER_METADATA = {
  authorization_signing_alg_values_supported: [],
  authorization_encryption_alg_values_supported: ['ECDH-ES'],
  authorization_encryption_enc_values_supported: ['A128GCM', 'A256GCM', 'A128CBC-HS256'],
}

/** The two calls of `Openid4vpClient` (`@openid4vc/openid4vp` 0.6.0) core uses, loosely typed: the library's own
 * types refuse an `error` in `authorizationResponsePayload`, which its code sends as given. */
interface Openid4vpClient {
  createOpenid4vpAuthorizationResponse(options: Record<string, unknown>): Promise<{
    authorizationResponsePayload: Record<string, unknown>
    jarm?: { responseJwt: string }
  }>
  submitOpenid4vpAuthorizationResponse(options: Record<string, unknown>): Promise<{ response: Response }>
}

/**
 * The `Openid4vpClient` Credo's OpenID4VP holder answers with, its callbacks wired to the agent (KMS, the wallet's
 * fetch). Credo keeps its factory private and `@openid4vc/openid4vp` is not a dependency of core, so it is reached
 * through the service.
 */
function openid4vpClient(agent: MedusaAgent): Openid4vpClient {
  const service = agent.dependencyManager.resolve(OpenId4VpHolderService) as unknown as {
    getOpenid4vpClient(agentContext: MedusaAgent['context']): Openid4vpClient
  }
  return service.getOpenid4vpClient(agent.context)
}

/**
 * The verifier's key to encrypt a `direct_post.jwt` response to: an ECDH-ES key of `client_metadata.jwks` the
 * wallet's KMS can agree a key with, preferring one that says `alg: ECDH-ES`, then `use: enc`, as Credo picks it.
 */
export function responseEncryptionJwk(
  agent: MedusaAgent,
  clientMetadata: unknown,
): Record<string, unknown> | undefined {
  const jwks = isObject(clientMetadata) ? clientMetadata.jwks : undefined
  const keys = isObject(jwks) && Array.isArray(jwks.keys) ? jwks.keys.filter(isObject) : []
  const usable = keys.filter((jwk) => {
    try {
      const publicJwk = Kms.PublicJwk.fromUnknown(jwk)
      if (publicJwk.kty !== 'EC' && !publicJwk.is(Kms.X25519PublicJwk)) return false
      return JARM_SERVER_METADATA.authorization_encryption_enc_values_supported.some(
        (algorithm) =>
          agent.kms.supportedBackendsForOperation({
            operation: 'encrypt',
            encryption: { algorithm: algorithm as Kms.KnownJwaContentEncryptionAlgorithm },
            keyAgreement: { algorithm: 'ECDH-ES', externalPublicJwk: publicJwk.toJson() as never },
          }).length > 0,
      )
    } catch {
      return false
    }
  })
  const byAlg = usable.filter((jwk) => jwk.alg === 'ECDH-ES')
  const candidates = byAlg.length > 0 ? byAlg : usable
  return candidates.find((jwk) => jwk.use === 'enc') ?? candidates[0]
}

// RFC 6749 §5.2: `error_description` is printable ASCII without `"` and `\`.
export function asErrorDescription(text: string): string {
  return text
    .replace(/"/g, "'")
    .replace(/\\/g, '/')
    .replace(/[^\x20-\x7e]/g, '?')
}

export interface ErrorResponseOptions {
  /** The authorization request, verified or not: `response_uri`, `response_mode`, `state`, `client_metadata`. */
  request: Record<string, unknown>
  error: PresentationErrorCode
  errorDescription?: string | undefined
  exchange: Exchange
}

/**
 * Sends an Authorization Error Response to the request's `response_uri`. Never throws: what went wrong is the
 * `failure` of the result, as is an answer that is not 2xx.
 */
export async function sendErrorResponse(
  agent: MedusaAgent,
  { request, error, errorDescription, exchange }: ErrorResponseOptions,
): Promise<SentErrorResponse> {
  const sent: SentErrorResponse = { error, ...(errorDescription !== undefined && { errorDescription }) }
  const responseUri = request.response_uri
  if (typeof responseUri !== 'string') return { ...sent, failure: 'the request names no response_uri' }
  const encrypted = request.response_mode === 'direct_post.jwt'
  const jwk = encrypted ? responseEncryptionJwk(agent, request.client_metadata) : undefined
  if (encrypted && !jwk) {
    return { ...sent, failure: 'the request gives no key to encrypt a direct_post.jwt response to' }
  }

  try {
    const client = openid4vpClient(agent)
    const nonce = TypedArrayEncoder.toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
    const response = await client.createOpenid4vpAuthorizationResponse({
      authorizationRequestPayload: request,
      authorizationResponsePayload: {
        error,
        ...(errorDescription !== undefined && { error_description: errorDescription }),
      },
      ...(jwk && { jarm: { encryption: { nonce, jwk }, serverMetadata: JARM_SERVER_METADATA } }),
    })
    const { response: answer } = await client.submitOpenid4vpAuthorizationResponse({
      authorizationRequestPayload: request,
      authorizationResponsePayload: response.authorizationResponsePayload,
      ...(response.jarm && { jarm: { responseJwt: response.jarm.responseJwt } }),
    })
    if (response.jarm) {
      revealResponsePlaintext(exchange, responseUri, JSON.stringify(response.authorizationResponsePayload))
    }
    const answered = await verifierResponse(answer)
    if (answered.status >= 200 && answered.status < 300) return { ...sent, verifierResponse: answered }
    return { ...sent, verifierResponse: answered, failure: `the verifier answered HTTP ${answered.status}` }
  } catch (cause) {
    return { ...sent, failure: `could not send it: ${errorMessage(cause)}` }
  }
}
