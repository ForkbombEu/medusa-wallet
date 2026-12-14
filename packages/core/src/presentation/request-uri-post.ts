import { TypedArrayEncoder } from '@credo-ts/core'
import { OpenId4VpHolderService } from '@credo-ts/openid4vc'
import type { MedusaAgent } from '../agent.js'
import { PresentationRequestError } from '../errors.js'
import type { Exchange } from '../exchanges/types.js'
import type { Finding } from '../findings.js'
import { CONTENT_ENCRYPTIONS, decryptJwe, generateEncryptionKey } from '../issuance/jwe.js'
import { REQUEST_OBJECT_TYPE } from './checks.js'
import { requestFinding } from './request.js'
import { joseHeader, jwtPayload, requestParameters } from './request-errors.js'

/*
 * OpenID4VP 1.0 §5.10 `request_uri_method=post`, done by medusa itself: Credo 0.7.5 POSTs an empty body. medusa POSTs
 * `wallet_metadata` and a fresh `wallet_nonce` as a form, offers an ephemeral key to encrypt the Request Object to,
 * decrypts it when it comes as a JWE, checks the nonce came back and the client ids agree, and hands the Request
 * Object to Credo by value. What it finds are findings of area `presentation`, step `request`: reported, never a reason
 * to stop unless strict mode is on for `presentation`.
 */

const VP = 'OpenID4VP 1.0'

/** What medusa sends a `request_uri` with `request_uri_method=post`; everything on by default. */
export interface RequestUriPostOptions {
  /** Send `wallet_metadata` (§5.10.1). Default true. */
  walletMetadata?: boolean
  /** Send a fresh `wallet_nonce` and check the Request Object carries it back (§5.10.1). Default true. */
  walletNonce?: boolean
  /**
   * Offer an ephemeral ECDH-ES P-256 key in `wallet_metadata.jwks`, for the verifier to encrypt the Request Object to.
   * Default true; nothing is offered without `walletMetadata`.
   */
  encryption?: boolean
}

/**
 * What came of the `wallet_nonce` medusa sent: carried back (`match`), absent from the Request Object (`missing`),
 * another value (`mismatch`), or no nonce sent (`not_sent`, the setting is off).
 */
export type WalletNonceCheck = 'match' | 'missing' | 'mismatch' | 'not_sent'

/** What medusa sent the `request_uri` and what it made of the answer, decoded; the HTTP message is in the step. */
export interface RequestUriPostLog {
  /** The form parameters as sent: `wallet_metadata` (as JSON) and `wallet_nonce`, each absent when not sent. */
  sent: { walletMetadata?: Record<string, unknown>; walletNonce?: string }
  /**
   * The Request Object as answered: a JWE (with its protected header) decrypted with the key medusa offered, or a
   * JWS. Absent when nothing usable came back.
   */
  answer?: { encrypted: boolean; jweHeader?: Record<string, unknown> }
  /** The `wallet_nonce` check, with the value the Request Object carries when it carries one. */
  walletNonce: { check: WalletNonceCheck; received?: unknown }
  /** The `client_id` of the authorization request URI and of the Request Object, and whether they are the same. */
  clientId?: { request: string | undefined; requestObject: unknown; match: boolean }
}

/** The client identifier prefixes medusa answers (§5.9). */
const CLIENT_ID_PREFIXES = ['x509_san_dns', 'x509_hash', 'decentralized_identifier', 'redirect_uri']

/**
 * The `wallet_metadata` medusa sends (§10): what it presents and answers, and, when it offers encryption, the key and
 * algorithms for the Request Object (`authorization_encryption_*`).
 */
export function walletMetadata(encryptionJwk?: Record<string, unknown>): Record<string, unknown> {
  return {
    vp_formats_supported: {
      'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256', 'ES384', 'ES512'], 'kb-jwt_alg_values': ['ES256'] },
      mso_mdoc: { issuerauth_alg_values: [-7, -35, -36], deviceauth_alg_values: [-7] },
    },
    client_id_prefixes_supported: CLIENT_ID_PREFIXES,
    request_object_signing_alg_values_supported: ['ES256', 'ES384', 'ES512'],
    ...(encryptionJwk && {
      jwks: { keys: [encryptionJwk] },
      authorization_encryption_alg_values_supported: ['ECDH-ES'],
      authorization_encryption_enc_values_supported: [...CONTENT_ENCRYPTIONS],
    }),
  }
}

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/**
 * The `request_uri_method` of an authorization request URI: `get` when absent. Anything but `get` or `post` (§5.10,
 * case-sensitive) fails with PresentationRequestError `invalid_request_uri_method`.
 */
export function requestUriMethod(uri: string): 'get' | 'post' | undefined {
  const parameters = requestParameters(uri)
  if (!parameters.has('request_uri')) return undefined
  const method = parameters.get('request_uri_method') ?? 'get'
  if (method !== 'get' && method !== 'post') {
    throw new PresentationRequestError(
      `request_uri_method must be get or post, not ${JSON.stringify(method)} (OpenID4VP 1.0 §5.10)`,
      'invalid_request_uri_method',
    )
  }
  return method
}

/** What one POST to a `request_uri` left: its log and findings, filled in as it goes, kept when it fails. */
export interface RequestUriPost {
  log: RequestUriPostLog
  findings: Finding[]
}

export interface RequestUriPostContext {
  /** The wallet's fetch, recorded into the running exchange. */
  fetch: typeof globalThis.fetch
  /** The running exchange, whose recorded answer from `request_uri` keeps the Request Object decrypted. */
  exchange: Exchange
}

/**
 * Keeps the decrypted Request Object beside the JWE that `requestUri` answered, as the exchange recorded it: the last
 * POST to it. Found by URL: the verifier transport sends the request with a RequestInit of its own (`transport.ts`).
 */
function revealRequestObject(exchange: Exchange, requestUri: string, plaintext: string): void {
  for (const step of [...exchange.steps].reverse()) {
    const message = [...step.messages]
      .reverse()
      .find(({ request }) => request.method === 'POST' && request.url === requestUri)
    if (message?.response) {
      message.response.plaintext = plaintext
      return
    }
  }
}

/**
 * POSTs to the request's `request_uri` (§5.10.1) and returns the authorization request URI to give Credo: the same
 * scheme, `client_id` and the Request Object by value, decrypted. `post` collects the log and findings as it goes,
 * so a failure keeps them. Fails with PresentationRequestError: `invalid_request` when the `request_uri` gives no
 * answer or a non-2xx one, `invalid_request_object` when a JWE cannot be decrypted.
 */
export async function postRequestUri(
  { fetch, exchange }: RequestUriPostContext,
  uri: string,
  options: RequestUriPostOptions,
  post: RequestUriPost,
): Promise<string> {
  const parameters = requestParameters(uri)
  const requestUri = parameters.get('request_uri') ?? ''
  const outerClientId = parameters.get('client_id') ?? undefined
  const sendMetadata = options.walletMetadata !== false
  const sendNonce = options.walletNonce !== false
  const offerEncryption = sendMetadata && options.encryption !== false

  const key = offerEncryption ? await generateEncryptionKey() : undefined
  const kid = key ? `medusa-request-${crypto.randomUUID()}` : undefined
  const metadata = sendMetadata
    ? walletMetadata(key && { ...key.publicJwk, kid, use: 'enc', alg: 'ECDH-ES' })
    : undefined
  const nonce = sendNonce ? TypedArrayEncoder.toBase64Url(crypto.getRandomValues(new Uint8Array(32))) : undefined
  post.log.sent = { ...(metadata && { walletMetadata: metadata }), ...(nonce !== undefined && { walletNonce: nonce }) }
  if (!sendMetadata || !sendNonce || !offerEncryption) {
    const left = [
      !sendMetadata && 'no wallet_metadata',
      !sendNonce && 'no wallet_nonce',
      sendMetadata && !offerEncryption && 'no encryption key',
    ].filter(Boolean)
    post.findings.push(
      requestFinding(
        'request.request_uri_post',
        'info',
        `request_uri_method=post: ${left.join(', ')} sent, as the settings ask`,
        `${VP} §5.10.1`,
      ),
    )
  }

  const form = new URLSearchParams()
  if (metadata) form.set('wallet_metadata', JSON.stringify(metadata))
  if (nonce !== undefined) form.set('wallet_nonce', nonce)
  const init: RequestInit = {
    method: 'POST',
    headers: { Accept: REQUEST_OBJECT_TYPE, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  }
  let response: Response
  try {
    response = await fetch(requestUri, init)
  } catch (cause) {
    throw new PresentationRequestError(
      `Could not POST to request_uri ${requestUri}: ${errorMessage(cause)}`,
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
      `The request_uri answered the POST with HTTP ${response.status}`,
      'invalid_request',
      { response: detail },
    )
  }

  let jwt = body
  const encrypted = body.split('.').length === 5
  if (encrypted) {
    const jweHeader = joseHeader(body) ?? {}
    post.log.answer = { encrypted: true, jweHeader }
    if (!key) {
      throw new PresentationRequestError(
        'The request_uri answered with an encrypted Request Object, but medusa offered no key to encrypt it to',
        'invalid_request_object',
      )
    }
    if (jweHeader.kid !== kid) {
      post.findings.push(
        requestFinding(
          'request_object.jwe_kid_mismatch',
          'error',
          `the encrypted Request Object names kid ${JSON.stringify(jweHeader.kid)}, not ${kid}, the key medusa offered in wallet_metadata`,
          `${VP} §5.10.1`,
        ),
      )
    }
    try {
      jwt = (await decryptJwe(body, key.privateKey)).plaintext.trim()
    } catch (cause) {
      throw new PresentationRequestError(
        `Could not decrypt the Request Object: ${errorMessage(cause)}`,
        'invalid_request_object',
        { cause },
      )
    }
    revealRequestObject(exchange, requestUri, jwt)
  } else {
    post.log.answer = { encrypted: false }
    if (key) {
      post.findings.push(
        requestFinding(
          'request_object.not_encrypted',
          'info',
          'the Request Object came signed only, not encrypted to the key medusa offered in wallet_metadata',
          `${VP} §5.10.1`,
        ),
      )
    }
  }

  // Unverified: Credo verifies it right after.
  const payload = jwtPayload(jwt) ?? {}
  const received = payload.wallet_nonce
  if (nonce === undefined) {
    post.log.walletNonce = { check: 'not_sent', ...(received !== undefined && { received }) }
  } else if (received === undefined) {
    post.log.walletNonce = { check: 'missing' }
    post.findings.push(
      requestFinding(
        'request_object.wallet_nonce_missing',
        'error',
        'the Request Object does not carry the wallet_nonce medusa sent',
        `${VP} §5.10.1`,
      ),
    )
  } else if (received !== nonce) {
    post.log.walletNonce = { check: 'mismatch', received }
    post.findings.push(
      requestFinding(
        'request_object.wallet_nonce_mismatch',
        'error',
        `the Request Object carries wallet_nonce ${JSON.stringify(received)}, not the ${nonce} medusa sent`,
        `${VP} §5.10.1`,
      ),
    )
  } else {
    post.log.walletNonce = { check: 'match', received }
  }

  const innerClientId = payload.client_id
  const match = innerClientId === outerClientId
  post.log.clientId = { request: outerClientId, requestObject: innerClientId, match }
  if (!match) {
    post.findings.push(
      requestFinding(
        'request.client_id_mismatch',
        'error',
        `the request's client_id ${JSON.stringify(outerClientId)} is not the Request Object's ${JSON.stringify(innerClientId)}`,
        `${VP} §5, RFC 9101 §5`,
      ),
    )
  }

  // The signed client_id is the one Credo verifies against the signer; the request's own is only reported.
  const byValue = new URLSearchParams({
    client_id: typeof innerClientId === 'string' ? innerClientId : (outerClientId ?? ''),
    request: jwt,
  })
  const query = uri.indexOf('?')
  return `${query === -1 ? uri : uri.slice(0, query)}?${byValue}`
}

/** A new log for a POST to `request_uri`, before anything is sent. */
export const newRequestUriPost = (): RequestUriPost => ({
  log: { sent: {}, walletNonce: { check: 'not_sent' } },
  findings: [],
})

// What medusa reaches of Credo's OpenID4VP holder service: the client it resolves requests with (private in its types).
interface HolderClients {
  getOpenid4vpClient(...args: unknown[]): {
    resolveOpenId4vpAuthorizationRequest(options: { wallet?: Record<string, unknown> }): Promise<unknown>
  }
}

/**
 * Runs `task` with Credo's holder told which `wallet_nonce` the Request Object carries: `@openid4vc/openid4vp` 0.6.0
 * refuses a request whose `wallet_nonce` differs from the one it expects, and Credo 0.7.5 never says it expects one,
 * so any request answering a `wallet_nonce` would fail. medusa checks the nonce itself (`postRequestUri`), so Credo is
 * told the value the request carries. For that one resolution an own property shadows the service's
 * `getOpenid4vpClient`, as `agent.ts` does for status checks.
 */
export async function withWalletNonce<T>(agent: MedusaAgent, walletNonce: unknown, task: () => Promise<T>): Promise<T> {
  if (typeof walletNonce !== 'string') return task()
  const service = agent.dependencyManager.resolve(OpenId4VpHolderService) as unknown as HolderClients
  const clientFor = service.getOpenid4vpClient.bind(service)
  service.getOpenid4vpClient = (...args) => {
    const client = clientFor(...args)
    const resolve = client.resolveOpenId4vpAuthorizationRequest.bind(client)
    client.resolveOpenId4vpAuthorizationRequest = (options) =>
      resolve({ ...options, wallet: { ...options.wallet, expectedNonce: walletNonce } })
    return client
  }
  try {
    return await task()
  } finally {
    Reflect.deleteProperty(service, 'getOpenid4vpClient')
  }
}
