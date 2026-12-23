import { Kms, TypedArrayEncoder } from '@credo-ts/core'
import { getOid4vcCallbacks } from '@credo-ts/openid4vc'
import { Openid4vpClient } from '@openid4vc/openid4vp'
import type { MedusaAgent } from '../agent.js'
import type { Exchange } from '../exchanges/types.js'
import { encryptionJwks } from '../keys/jwk-form.js'
import { encryptionLog, verificationOf } from './log.js'
import { withStandInClientId } from './resolve.js'
import { revealResponsePlaintext, verifierResponse } from './response.js'
import { answerableRequest } from './tolerance.js'
import type { PresentationErrorCode, SentErrorResponse, VerificationErrorResponseLog } from './types.js'

/*
 * Authorization Error Responses (OpenID4VP 1.0 §8.5): core builds and sends them with `Openid4vpClient` from
 * `@openid4vc/openid4vp`, the library and version Credo answers with, its callbacks (KMS, the wallet's fetch) from
 * Credo's public `getOid4vcCallbacks`. Credo 0.7.5 had no API for them; 0.8 declines a request, but sends an error in
 * clear when it cannot encrypt it, where medusa sends nothing and says why. POSTed to `response_uri` as a form, in clear
 * for `direct_post` and encrypted to the verifier's key inside `response` for `direct_post.jwt`.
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

type CreateResponseOptions = Parameters<Openid4vpClient['createOpenid4vpAuthorizationResponse']>[0]
type ResponseEncryptionJwk = NonNullable<NonNullable<NonNullable<CreateResponseOptions['jarm']>['encryption']>['jwk']>

/**
 * The verifier's key to encrypt a `direct_post.jwt` response to: an ECDH-ES key of `client_metadata.jwks` the
 * wallet's KMS can agree a key with, preferring one that says `alg: ECDH-ES`, then `use: enc`, as Credo picks it.
 */
export function responseEncryptionJwk(
  agent: MedusaAgent,
  clientMetadata: unknown,
): Record<string, unknown> | undefined {
  // Without what the library refuses a key for, which says nothing of the key (`tolerance.ts`).
  const jwks = isObject(clientMetadata) ? encryptionJwks(clientMetadata.jwks) : undefined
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
 * Sends an Authorization Error Response to the request's `response_uri`, and records it in the exchange's
 * `verification` log (`errorResponse`, the verifier's answer). Never throws: what went wrong is the `failure` of the
 * result, as is an answer that is not 2xx.
 */
export async function sendErrorResponse(agent: MedusaAgent, options: ErrorResponseOptions): Promise<SentErrorResponse> {
  const log = verificationOf(options.exchange)
  const { sent, payload, encryption } = await send(agent, options)
  log.errorResponse = { ...sent, ...(payload && { payload }), ...(encryption && { encryption }) }
  if (sent.verifierResponse) {
    log.verifierResponse = sent.verifierResponse
    const body = sent.verifierResponse.body
    const redirectUri = typeof body === 'object' ? body?.redirect_uri : undefined
    if (typeof redirectUri === 'string') log.redirectUri = redirectUri
  }
  return sent
}

interface SendResult {
  sent: SentErrorResponse
  payload?: Record<string, unknown>
  encryption?: VerificationErrorResponseLog['encryption']
}

async function send(
  agent: MedusaAgent,
  { request, error, errorDescription, exchange }: ErrorResponseOptions,
): Promise<SendResult> {
  const sent: SentErrorResponse = { error, ...(errorDescription !== undefined && { errorDescription }) }
  const responseUri = request.response_uri
  if (typeof responseUri !== 'string') return { sent: { ...sent, failure: 'the request names no response_uri' } }
  const encrypted = request.response_mode === 'direct_post.jwt'
  const jwk = encrypted ? responseEncryptionJwk(agent, request.client_metadata) : undefined
  if (encrypted && !jwk) {
    return { sent: { ...sent, failure: 'the request gives no key to encrypt a direct_post.jwt response to' } }
  }

  let payload: Record<string, unknown> | undefined
  let encryption: SendResult['encryption']
  try {
    const client = new Openid4vpClient({ callbacks: getOid4vcCallbacks(agent.context) })
    const nonce = TypedArrayEncoder.toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
    const response = await client.createOpenid4vpAuthorizationResponse({
      // The request as received, verified or not: the library reads `response_mode`, `state` and `client_metadata`.
      authorizationRequestPayload: withStandInClientId(
        answerableRequest(request),
      ) as CreateResponseOptions['authorizationRequestPayload'],
      // The library types an Authorization Response only, `error` excluded; its code sends an Error Response as given.
      authorizationResponsePayload: {
        error,
        ...(errorDescription !== undefined && { error_description: errorDescription }),
      } as unknown as CreateResponseOptions['authorizationResponsePayload'],
      ...(jwk && {
        jarm: { encryption: { nonce, jwk: jwk as ResponseEncryptionJwk }, serverMetadata: JARM_SERVER_METADATA },
      }),
    })
    payload = { ...response.authorizationResponsePayload }
    if (response.jarm) encryption = encryptionLog(response.jarm.responseJwt, request.client_metadata, jwk)
    const { response: answer } = await client.submitOpenid4vpAuthorizationResponse({
      authorizationRequestPayload: { response_uri: responseUri },
      authorizationResponsePayload: response.authorizationResponsePayload,
      ...(response.jarm && { jarm: { responseJwt: response.jarm.responseJwt } }),
    })
    if (response.jarm) revealResponsePlaintext(exchange, responseUri, JSON.stringify(payload))
    const answered = await verifierResponse(answer)
    const failure =
      answered.status >= 200 && answered.status < 300 ? undefined : `the verifier answered HTTP ${answered.status}`
    return {
      sent: { ...sent, verifierResponse: answered, ...(failure && { failure }) },
      payload,
      ...(encryption && { encryption }),
    }
  } catch (cause) {
    return {
      sent: { ...sent, failure: `could not send it: ${errorMessage(cause)}` },
      ...(payload && { payload }),
      ...(encryption && { encryption }),
    }
  }
}
