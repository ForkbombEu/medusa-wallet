import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  openWallet,
  PresentationRequestError,
  type RequestUriPostOptions,
  type StrictMode,
  StrictModeError,
  type Wallet,
} from '../src/index.js'
import {
  FAKE_SD_JWT_PID_QUERY,
  FAKE_VERIFIER_HOST,
  type FakeRequestOptions,
  FakeVerifier,
} from './support/fake-verifier.js'

/*
 * request_uri_method=post (OpenID4VP 1.0 §5.10.1) against the FakeVerifier: medusa POSTs wallet_metadata and a
 * wallet_nonce, decrypts an encrypted Request Object, checks the nonce and the client ids, and logs it all.
 */

/** What every X.509-signed request reports when the wallet has no verifier trust anchors configured. */
const UNCHECKED = 'trust.verifier.anchors_not_configured'

describe('request_uri_method=post', () => {
  let dir: string
  let verifier: FakeVerifier
  let wallet: Wallet

  async function open(strict?: StrictMode) {
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')), ...(strict && { strict }) })
  }

  async function resolve(options: Partial<FakeRequestOptions> = {}, requestUriPost?: RequestUriPostOptions) {
    const { uri, payload } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      requestUriMethod: 'post',
      ...options,
    })
    const request = await wallet.presentation.resolveRequest(uri, { ...(requestUriPost && { requestUriPost }) })
    return { uri, payload, request }
  }

  const codes = (findings: readonly { code: string }[]) => findings.map(({ code }) => code)
  /** The HAIP 1.0 rules the FakeVerifier's default request does not meet: x509_san_dns, direct_post. */
  const HAIP_UNMET = ['haip.response_mode', 'haip.client_id_prefix']

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-request-uri-post-test-'))
    verifier = await FakeVerifier.create()
    await open()
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('POSTs wallet_metadata and a fresh wallet_nonce as a form, and checks the nonce came back', async () => {
    const { request } = await resolve()

    expect(verifier.posted).toHaveLength(1)
    const [form] = verifier.posted
    const sent = verifier.requests.find(({ method }) => method === 'POST')
    expect(sent?.headers.get('content-type')).toBe('application/x-www-form-urlencoded')
    expect(sent?.headers.get('accept')).toBe('application/oauth-authz-req+jwt')
    expect(form?.wallet_nonce).toMatch(/^[A-Za-z0-9_-]{43}$/)
    const metadata = JSON.parse(form?.wallet_metadata ?? '{}') as Record<string, unknown>
    expect(metadata).toMatchObject({
      vp_formats_supported: {
        'dc+sd-jwt': { 'kb-jwt_alg_values': ['ES256'] },
        mso_mdoc: { deviceauth_alg_values: [-7] },
      },
      client_id_prefixes_supported: [
        'x509_san_dns',
        'x509_hash',
        'decentralized_identifier',
        'redirect_uri',
        'verifier_attestation',
        'openid_federation',
      ],
      request_object_signing_alg_values_supported: expect.arrayContaining(['ES256']),
      authorization_encryption_alg_values_supported: ['ECDH-ES'],
      authorization_encryption_enc_values_supported: ['A256GCM', 'A128GCM'],
      jwks: {
        keys: [{ kty: 'EC', crv: 'P-256', alg: 'ECDH-ES', use: 'enc', kid: expect.stringMatching(/^medusa-request-/) }],
      },
    })
    // Only the public half is sent.
    expect(JSON.stringify(metadata)).not.toContain('"d"')

    expect(request.requestDelivery).toEqual({
      type: 'by_reference',
      requestUri: expect.any(String),
      requestUriMethod: 'post',
      post: {
        sent: { walletMetadata: metadata, walletNonce: form?.wallet_nonce },
        answer: { encrypted: false },
        walletNonce: { check: 'match', received: form?.wallet_nonce },
        clientId: {
          request: `x509_san_dns:${FAKE_VERIFIER_HOST}`,
          requestObject: `x509_san_dns:${FAKE_VERIFIER_HOST}`,
          match: true,
        },
      },
    })
    expect(codes(request.findings)).toEqual([
      'vp.request_object.not_encrypted',
      UNCHECKED,
      'vp.response.unencrypted',
      ...HAIP_UNMET,
    ])
  })

  it('sends a new wallet_nonce for every request', async () => {
    await resolve()
    await resolve()
    expect(verifier.posted.map(({ wallet_nonce }) => wallet_nonce)).toHaveLength(2)
    expect(verifier.posted[0]?.wallet_nonce).not.toBe(verifier.posted[1]?.wallet_nonce)
  })

  it('decrypts a Request Object encrypted to the key it offered, and logs both forms', async () => {
    const { uri, request } = await resolve({ post: { encrypt: true } })

    expect(request.requestDelivery).toMatchObject({
      post: {
        answer: { encrypted: true, jweHeader: { alg: 'ECDH-ES', enc: 'A256GCM', kid: expect.any(String) } },
        walletNonce: { check: 'match' },
      },
    })
    expect(codes(request.findings)).toEqual([UNCHECKED, 'vp.response.unencrypted', ...HAIP_UNMET])
    expect(request.verifier.clientId).toBe(`x509_san_dns:${FAKE_VERIFIER_HOST}`)

    const [exchange] = await wallet.exchanges.list({ kind: 'verification' })
    expect(exchange).toBeUndefined()
    // Answering the request stores the exchange the resolution started.
    await wallet.presentation.decline(request)
    const [declined] = await wallet.exchanges.list({ kind: 'verification' })
    expect(declined?.request).toBe(uri)
    const message = declined?.steps[0]?.messages.find(({ request }) => request.method === 'POST')
    expect(message?.request.body).toContain('wallet_metadata=')
    expect(message?.response?.body?.split('.')).toHaveLength(5)
    expect(message?.response?.plaintext?.split('.')).toHaveLength(3)
    expect(declined?.verification?.request.requestObject?.jwt).toBe(message?.response?.plaintext)
    expect(declined?.verification?.request.requestUriPost).toMatchObject({
      answer: { encrypted: true },
      walletNonce: { check: 'match' },
    })
  })

  it('reports a Request Object without the wallet_nonce, and resolves it all the same', async () => {
    const { request } = await resolve({ post: { walletNonce: 'omit' } })

    expect(request.requestDelivery).toMatchObject({ post: { walletNonce: { check: 'missing' } } })
    expect(request.findings).toContainEqual({
      code: 'vp.request_object.wallet_nonce_missing',
      severity: 'error',
      message: 'the Request Object does not carry the wallet_nonce medusa sent',
      spec: 'OpenID4VP 1.0 §5.10.1',
      step: 'request',
      area: 'presentation',
    })
  })

  it('reports a Request Object with another wallet_nonce, and resolves it all the same', async () => {
    const { request } = await resolve({ post: { walletNonce: { value: 'replayed' } } })

    expect(request.requestDelivery).toMatchObject({
      post: { walletNonce: { check: 'mismatch', received: 'replayed' } },
    })
    expect(request.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.request_object.wallet_nonce_mismatch', severity: 'error' }),
    )
  })

  it('reports an encrypted Request Object naming another kid', async () => {
    const { request } = await resolve({ post: { encrypt: true, kid: 'someone-else' } })
    expect(request.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.request_object.jwe_kid_mismatch', severity: 'error' }),
    )
  })

  it('reports a client_id that differs from the Request Object, and answers the signed one', async () => {
    const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, requestUriMethod: 'post' })
    const forged = uri.replace(encodeURIComponent(`x509_san_dns:${FAKE_VERIFIER_HOST}`), 'x509_san_dns%3Aother.test')
    const request = await wallet.presentation.resolveRequest(forged)

    expect(request.verifier.clientId).toBe(`x509_san_dns:${FAKE_VERIFIER_HOST}`)
    expect(request.requestDelivery).toMatchObject({
      post: { clientId: { request: 'x509_san_dns:other.test', match: false } },
    })
    expect(request.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.request.client_id_mismatch', severity: 'error' }),
    )
  })

  it.each<[string, RequestUriPostOptions, Record<string, unknown>, string]>([
    ['wallet_metadata', { walletMetadata: false }, { walletNonce: expect.any(String) }, 'no wallet_metadata'],
    ['wallet_nonce', { walletNonce: false }, { walletMetadata: expect.any(Object) }, 'no wallet_nonce'],
  ])('leaves out %s when the settings ask, with an info finding', async (_name, options, sent, message) => {
    const { request } = await resolve({}, options)

    expect(request.requestDelivery).toMatchObject({ post: { sent } })
    const [form] = verifier.posted
    expect(Object.keys(form ?? {})).toEqual(
      Object.keys(sent).map((key) => (key === 'walletNonce' ? 'wallet_nonce' : 'wallet_metadata')),
    )
    expect(request.findings).toContainEqual(
      expect.objectContaining({
        code: 'vp.request.request_uri_post',
        severity: 'info',
        message: expect.stringContaining(message),
      }),
    )
  })

  it('skips the nonce check when no wallet_nonce was sent', async () => {
    const { request } = await resolve({}, { walletNonce: false })
    expect(request.requestDelivery).toMatchObject({ post: { walletNonce: { check: 'not_sent' } } })
    expect(codes(request.findings)).not.toContain('vp.request_object.wallet_nonce_missing')
  })

  it('offers no key when encryption is off, and fails a JWE it cannot decrypt as invalid_request_object', async () => {
    const { request } = await resolve({}, { encryption: false })
    const metadata = JSON.parse(verifier.posted[0]?.wallet_metadata ?? '{}') as Record<string, unknown>
    expect(metadata.jwks).toBeUndefined()
    expect(metadata.authorization_encryption_alg_values_supported).toBeUndefined()
    expect(codes(request.findings)).toContain('vp.request.request_uri_post')
    expect(codes(request.findings)).not.toContain('vp.request_object.not_encrypted')

    // A verifier that encrypts anyway, to a key of its own: there is nothing to decrypt it with.
    const { uri } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      requestUriMethod: 'post',
      post: { encrypt: true },
    })
    const error = await wallet.presentation.resolveRequest(uri, { requestUriPost: { walletMetadata: false } }).then(
      () => undefined,
      (failure: unknown) => failure,
    )
    expect(error).toBeInstanceOf(PresentationRequestError)
    expect((error as PresentationRequestError).errorCode).toBe('invalid_request_object')
    expect((error as PresentationRequestError).message).toMatch(/offered no key/)
    const exchange = await wallet.exchanges.get((error as PresentationRequestError).exchangeId ?? '')
    expect(exchange?.verification?.request.requestUriPost).toMatchObject({ sent: { walletNonce: expect.any(String) } })
    expect(codes(exchange?.findings ?? [])).toContain('vp.request.request_uri_post')
  })

  it('refuses a request_uri_method other than get or post, case-sensitively, as invalid_request_uri_method', async () => {
    for (const method of ['put', 'POST']) {
      const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, requestUriMethod: method })
      const error = await wallet.presentation.resolveRequest(uri).then(
        () => undefined,
        (failure: unknown) => failure,
      )
      expect(error).toBeInstanceOf(PresentationRequestError)
      expect((error as PresentationRequestError).errorCode).toBe('invalid_request_uri_method')
    }
    expect(verifier.posted).toEqual([])
  })

  it('refuses a missing wallet_nonce in strict mode for presentation, as invalid_request_object', async () => {
    await wallet.close()
    await open({ enabled: true, areas: ['presentation'] })
    const error = await resolve({ post: { walletNonce: 'omit' } }).then(
      () => undefined,
      (failure: unknown) => failure,
    )
    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).errorCode).toBe('invalid_request_object')
  })
})
