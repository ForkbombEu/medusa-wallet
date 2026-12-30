import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { browserPlatform } from '@medusa-wallet/browser'
import { nodePlatform } from '@medusa-wallet/node'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  type Credential,
  NoMatchingCredentialError,
  openWallet,
  PresentationError,
  StrictModeError,
  type Wallet,
} from '../src/index.js'
import {
  captureWalletUrl,
  createIssuanceSession,
  createPresentationSession,
  getPresentationEvents,
  getPresentationSession,
  MDOC_PID_DCQL,
  type PresentationSession,
  type PresentationSessionOptions,
  SD_JWT_PID_DCQL,
} from './support/capture-wallet.js'
import { TestIssuer } from './support/test-issuer.js'
import { retryUpstream } from './support/upstream.js'

/*
 * OpenID4VP 1.0 against capture-wallet's verifier: a PID received from its `eu-pid-jwt-proof-only` issuer, as SD-JWT
 * VC and as mdoc, presented under each response mode, request delivery and client id prefix the verifier offers,
 * then what the verifier checked read back from its session. One wallet for the file, and one presentation at a
 * time: capture-wallet flakes under load.
 */

const ISSUER = 'eu-pid-jwt-proof-only'
const CONFIGURATIONS = {
  'dc+sd-jwt': 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
  mso_mdoc: 'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof',
} as const
type Format = keyof typeof CONFIGURATIONS
const QUERIES: Record<Format, Record<string, unknown>> = { 'dc+sd-jwt': SD_JWT_PID_DCQL, mso_mdoc: MDOC_PID_DCQL }
const QUERY_IDS: Record<Format, string> = { 'dc+sd-jwt': 'pid-sd-jwt', mso_mdoc: 'pid-mdoc' }

type ResponseMode = NonNullable<PresentationSessionOptions['response_mode']>
type Delivery = NonNullable<PresentationSessionOptions['request_delivery']>
type Scheme = NonNullable<PresentationSessionOptions['client_id_scheme']>

/** The cells of the matrix: a plain request is unsigned, so `redirect_uri` only; a signed one under each x5c/DID prefix. */
const DELIVERIES: Array<[Delivery, Scheme]> = [
  ['plain', 'redirect_uri'],
  ['by_value', 'x509_hash'],
  ['by_value', 'x509_san_dns'],
  ['by_value', 'decentralized_identifier'],
  ['by_reference', 'x509_hash'],
  ['by_reference', 'x509_san_dns'],
  ['by_reference', 'decentralized_identifier'],
]

/**
 * Cells that fail on capture-wallet's side, each asserting exactly how, so the test turns red the day the verifier
 * is fixed (then move the cell back to the plain assertions). Confirmed by reading the verifier's source
 * (ForkbombEU/credimi-capture-wallet) and its session records.
 */
const KNOWN_VERIFIER_FAILURES: Partial<Record<Scheme, string>> = {
  // The hosted verifier certificate has a URI SAN and no dNSName SAN (`/openid4vp/client-identifiers` lists no
  // x509_san_dns): capture-wallet refuses to create the session, `HTTP 400 {"error":"x509_san_dns_requires_dns_san"}`.
  x509_san_dns: 'the hosted verifier certificate has no dNSName SAN',
}

const allChecksPass = (session: PresentationSession, transactionData: boolean) => {
  expect(session.status).toBe('presentation_validated')
  expect(session.checks).toEqual({
    presentation_valid: true,
    vp_token_format_valid: true,
    nonce_verified: true,
    holder_binding_verified: true,
    dcql_query_matched: true,
    transaction_data_verified: transactionData ? true : null,
    errors: [],
  })
}

/**
 * A PID in each format from capture-wallet's `eu-pid-jwt-proof-only` issuer. Hooks call it, which Vitest does not retry:
 * each PID is asked for again, in a new session, on an upstream failure. A failed attempt stores nothing.
 */
async function receivePids(wallet: Wallet): Promise<Record<Format, Credential>> {
  const held = {} as Record<Format, Credential>
  for (const format of Object.keys(CONFIGURATIONS) as Format[]) {
    const [credential] = await retryUpstream(`receiving the ${format} PID`, async () => {
      const session = await createIssuanceSession({
        issuer_configuration_id: ISSUER,
        credential_configuration_id: CONFIGURATIONS[format],
        flow: 'pre_authorized_code',
      })
      return wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(session.deeplink))
    })
    if (!credential) throw new Error(`${ISSUER} issued no ${format} PID`)
    held[format] = credential
  }
  return held
}

describe.skipIf(!captureWalletUrl)('capture-wallet verifier', () => {
  let dir: string
  let wallet: Wallet
  const held = {} as Record<Format, Credential>

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-verifier-'))
    wallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'wallet.db') }),
      allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
    })
    Object.assign(held, await receivePids(wallet))
  }, 120_000)
  afterAll(async () => {
    await wallet?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  async function presents(options: PresentationSessionOptions, format: Format) {
    const session = await createPresentationSession(options)
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    expect(request.verifier.clientIdPrefix).toBe(options.client_id_scheme)
    expect(request.matches[QUERY_IDS[format]]?.[0]?.credentialId).toBe(held[format].id)

    const result = await wallet.presentation.present(request)

    expect(result).toMatchObject({
      ok: true,
      verifierResponse: { status: 200 },
      presentedCredentialIds: [held[format].id],
    })
    const exchange = await wallet.exchanges.get(result.exchangeId)
    expect(exchange).toMatchObject({
      kind: 'verification',
      status: 'succeeded',
      request: session.deeplink,
      counterparty: request.verifier.clientId,
      credentialIds: [held[format].id],
      verification: {
        request: { payload: { nonce: request.nonce }, resolved: { verifier: request.verifier } },
        presentation: { choice: result.choice, vpToken: { [QUERY_IDS[format]]: [{ format }] } },
        verifierResponse: { status: 200 },
      },
    })
    if (options.response_mode === 'direct_post.jwt') {
      expect(exchange?.verification?.presentation?.encryption).toMatchObject({
        alg: 'ECDH-ES',
        kid: expect.any(String),
      })
    }
    return { session, request, result }
  }

  describe.each(Object.keys(CONFIGURATIONS) as Format[])('%s', (format) => {
    describe.each(['direct_post', 'direct_post.jwt'] as ResponseMode[])('%s', (responseMode) => {
      for (const [delivery, scheme] of DELIVERIES) {
        const name = `presents ${delivery} under ${scheme}`
        const options: PresentationSessionOptions = {
          dcql_query: QUERIES[format],
          response_mode: responseMode,
          request_delivery: delivery,
          // By reference, the request is fetched with GET (the verifier's default, asked for explicitly).
          ...(delivery === 'by_reference' && { request_uri_method: 'get' }),
          client_id_scheme: scheme,
        }
        const failure = KNOWN_VERIFIER_FAILURES[scheme]
        if (scheme === 'x509_san_dns') {
          it(`${name}: fails on the verifier's side, ${failure}`, async () => {
            await expect(createPresentationSession(options)).rejects.toThrow(/HTTP 400 .*x509_san_dns_requires_dns_san/)
          })
          continue
        }
        it(name, async () => {
          const { session, request } = await presents(options, format)
          expect(request.requestDelivery).toEqual(
            delivery === 'by_reference'
              ? { type: 'by_reference', requestUri: session.request_uri, requestUriMethod: 'get' }
              : { type: delivery },
          )
          allChecksPass(await getPresentationSession(session.session_id), false)
        })
      }
    })
  })

  describe('verifier_attestation', () => {
    it.each(['by_value', 'by_reference'] as Delivery[])(
      'presents %s, verifying the attestation with the key its issuer publishes, its issuer not trusted',
      async (delivery) => {
        const { session, request } = await presents(
          {
            dcql_query: SD_JWT_PID_DCQL,
            response_mode: 'direct_post.jwt',
            request_delivery: delivery,
            client_id_scheme: 'verifier_attestation',
          },
          'dc+sd-jwt',
        )
        expect(request.verifier.signer).toMatchObject({
          method: 'verifier_attestation',
          attestation: { jwt: expect.any(String) },
        })
        const jwt = request.verifier.signer?.attestation?.jwt ?? ''
        const header = JSON.parse(Buffer.from(jwt.split('.')[0] ?? '', 'base64url').toString()) as Record<
          string,
          unknown
        >
        // biome-ignore lint/suspicious/noConsole: the attestation header, so a run shows what capture-wallet sends.
        console.log(`capture-wallet Verifier Attestation header: ${JSON.stringify(header)}`)
        // capture-wallet's attestation header names its key by kid alone, no x5c and no jwk: OpenID4VP 1.0 §12 leaves
        // how the key is obtained out of scope (an info). With no key configured for its issuer medusa fetches the
        // keys capture-wallet publishes at <iss>/jwks.json, and one verifies the signature: a warning, since the
        // attester's own key vouches for nothing, and the issuer stays untrusted, an error, reported while the
        // presentation goes on. This turns red the day capture-wallet adds key material to the header.
        const iss = request.verifier.signer?.attestation?.iss ?? ''
        expect(
          request.findings.filter(({ area }) => area === 'trust').map(({ code, severity }) => ({ code, severity })),
        ).toEqual([
          { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
          { code: 'trust.verifier_attestation.key_from_attester', severity: 'warning' },
          { code: 'trust.verifier_attestation.issuer_untrusted', severity: 'error' },
        ])
        expect(request.verifier.trust).toMatchObject({ status: 'unknown' })
        expect(request.verifier.signer?.attestation?.attesterKey).toMatchObject({
          source: 'fetched',
          url: `${iss}/jwks.json`,
        })
        allChecksPass(await getPresentationSession(session.session_id), false)
        const [exchange] = await wallet.exchanges.list({ kind: 'verification' })
        expect(exchange?.steps.flatMap(({ messages }) => messages.map(({ request: sent }) => sent.url))).toContain(
          `${iss}/jwks.json`,
        )
      },
    )

    it("trusts the attestation in strict mode for trust with its issuer's keys configured, read from its iss", async () => {
      const options: PresentationSessionOptions = {
        dcql_query: SD_JWT_PID_DCQL,
        response_mode: 'direct_post.jwt',
        request_delivery: 'by_reference',
        client_id_scheme: 'verifier_attestation',
      }
      // The attester's iss, read from an attestation: capture-wallet publishes its keys at <iss>/jwks.json.
      const probe = await wallet.presentation.resolveRequest((await createPresentationSession(options)).deeplink)
      const jwt = probe.verifier.signer?.attestation?.jwt ?? ''
      const { iss } = JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString()) as { iss: string }
      const answer = await fetch(`${iss}/jwks.json`)
      expect(answer.status).toBe(200)
      const jwks = (await answer.json()) as { keys: { kty: string; kid?: string }[] }

      const attestedDir = await mkdtemp(join(tmpdir(), 'medusa-e2e-verifier-attester-'))
      const attestedWallet = await openWallet({
        platform: nodePlatform({ path: join(attestedDir, 'wallet.db') }),
        allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
        verifierAttesters: [{ issuer: iss, jwks }],
        strict: { enabled: true, areas: ['trust'] },
      })
      try {
        const pid = (await receivePids(attestedWallet))['dc+sd-jwt']
        const session = await createPresentationSession(options)
        const request = await attestedWallet.presentation.resolveRequest(session.deeplink)
        expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: iss })
        expect(
          request.findings.filter(({ area }) => area === 'trust').map(({ code, severity }) => ({ code, severity })),
        ).toEqual([
          { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
          { code: 'trust.verifier_attestation.trusted', severity: 'info' },
        ])

        const result = await attestedWallet.presentation.present(request)

        expect(result).toMatchObject({ ok: true, presentedCredentialIds: [pid.id] })
        allChecksPass(await getPresentationSession(session.session_id), false)
      } finally {
        await attestedWallet.close()
        await rm(attestedDir, { recursive: true, force: true })
      }
    })

    it('refuses the request in strict mode for trust when no verifier trust anchor vouches for the attester', async () => {
      const strictDir = await mkdtemp(join(tmpdir(), 'medusa-e2e-verifier-strict-'))
      const unrelated = await TestIssuer.create()
      const strictWallet = await openWallet({
        platform: nodePlatform({ path: join(strictDir, 'wallet.db') }),
        allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
        verifierTrustAnchors: [unrelated.signerCertificate('issuer').toString('base64')],
        strict: { enabled: true, areas: ['trust'] },
      })
      try {
        const session = await createPresentationSession({
          dcql_query: SD_JWT_PID_DCQL,
          response_mode: 'direct_post.jwt',
          request_delivery: 'by_reference',
          client_id_scheme: 'verifier_attestation',
        })
        const error = await strictWallet.presentation
          .resolveRequest(session.deeplink)
          .catch((caught: unknown) => caught)
        expect(error).toBeInstanceOf(StrictModeError)
        expect((error as StrictModeError).findings.map(({ code }) => code)).toEqual(
          expect.arrayContaining([expect.stringMatching(/^trust\.verifier_attestation\./)]),
        )
        // Not answered: the verifier never got a response.
        expect((await getPresentationSession(session.session_id)).status).not.toMatch(/^presentation_/)
      } finally {
        await strictWallet.close()
        await unrelated.close()
        await rm(strictDir, { recursive: true, force: true })
      }
    })
  })

  it.each(['direct_post', 'direct_post.jwt'] as ResponseMode[])(
    'signs transaction_data into the SD-JWT VC key binding, by %s',
    async (responseMode) => {
      const { session, request } = await presents(
        {
          dcql_query: SD_JWT_PID_DCQL,
          response_mode: responseMode,
          request_delivery: 'by_reference',
          client_id_scheme: 'x509_hash',
          transaction_data: [{ type: 'medusa_e2e_payment', credential_ids: ['pid-sd-jwt'], amount: '42.00 EUR' }],
        },
        'dc+sd-jwt',
      )
      expect(request.transactionData).toMatchObject([{ type: 'medusa_e2e_payment', matchedQueryIds: ['pid-sd-jwt'] }])
      allChecksPass(await getPresentationSession(session.session_id), true)
    },
  )

  // medusa hands the verifier's redirect_uri back without following it (`PresentationResult.redirectUri`); the test
  // follows it, as the user agent would, and capture-wallet's redirect page records the visit.
  it.each(['direct_post', 'direct_post.jwt'] as ResponseMode[])(
    'hands back the redirect_uri of an accepted presentation by %s, which the user agent follows',
    async (responseMode) => {
      const { session, result } = await presents(
        {
          dcql_query: SD_JWT_PID_DCQL,
          response_mode: responseMode,
          request_delivery: 'by_reference',
          client_id_scheme: 'x509_hash',
          redirect_uri: '{{base_url}}/openid4vp/redirect',
        },
        'dc+sd-jwt',
      )
      expect(session.redirect_uri).toMatch(/\/openid4vp\/redirect\?response_code=/)
      expect(result.redirectUri).toBe(session.redirect_uri)
      expect(result.verifierResponse.body).toEqual({ redirect_uri: session.redirect_uri })
      // The redirect_uri answers the info finding a presentation without one gets.
      expect(result.findings.map(({ code }) => code)).not.toContain('vp.response.no_redirect_uri')
      const exchange = await wallet.exchanges.get(result.exchangeId)
      expect(exchange?.verification?.redirectUri).toBe(session.redirect_uri)

      const visit = await fetch(result.redirectUri as string)
      expect(visit.status).toBe(200)
      const recorded = await getPresentationSession(session.session_id)
      allChecksPass(recorded, false)
      expect(recorded.redirect_uri_visit_count).toBe(1)
    },
  )

  it('gets no redirect_uri for a declined request, even when the verifier has one', async () => {
    const session = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      response_mode: 'direct_post.jwt',
      request_delivery: 'by_reference',
      client_id_scheme: 'x509_hash',
      redirect_uri: '{{base_url}}/openid4vp/redirect',
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)

    const result = await wallet.presentation.decline(request)

    // OpenID4VP 1.0 §8.2: an error response is acknowledged with 200 and an empty object.
    expect(result).toMatchObject({ error: 'access_denied', verifierResponse: { status: 200, body: {} } })
    expect(result.redirectUri).toBeUndefined()
  })

  it('fetches a request_uri_method=post request with wallet_metadata and a wallet_nonce it gets back', async () => {
    const { session, request, result } = await presents(
      {
        dcql_query: SD_JWT_PID_DCQL,
        response_mode: 'direct_post.jwt',
        request_delivery: 'by_reference',
        request_uri_method: 'post',
        client_id_scheme: 'x509_hash',
      },
      'dc+sd-jwt',
    )
    expect(request.requestDelivery).toMatchObject({
      type: 'by_reference',
      requestUriMethod: 'post',
      post: {
        sent: { walletMetadata: { jwks: { keys: [{ alg: 'ECDH-ES' }] } }, walletNonce: expect.any(String) },
        answer: { encrypted: expect.any(Boolean) },
        walletNonce: { check: 'match' },
        clientId: { match: true },
      },
    })
    const exchange = await wallet.exchanges.get(result.exchangeId)
    const posted = exchange?.steps[0]?.messages.find(({ request: sent }) => sent.method === 'POST')
    expect(new URLSearchParams(posted?.request.body).get('wallet_nonce')).toBe(
      (request.requestDelivery.type === 'by_reference' && request.requestDelivery.post?.sent.walletNonce) || null,
    )
    allChecksPass(await getPresentationSession(session.session_id), false)
  })

  it.each(['direct_post', 'direct_post.jwt'] as ResponseMode[])(
    'declines by %s: the verifier records access_denied',
    async (responseMode) => {
      const session = await createPresentationSession({
        dcql_query: SD_JWT_PID_DCQL,
        response_mode: responseMode,
        request_delivery: 'by_reference',
        client_id_scheme: 'x509_hash',
      })
      const request = await wallet.presentation.resolveRequest(session.deeplink)

      const result = await wallet.presentation.decline(request)

      expect(result).toMatchObject({ error: 'access_denied', verifierResponse: { status: 200 } })
      const recorded = await getPresentationSession(session.session_id)
      expect(recorded.status).toBe('presentation_invalid')
      expect(recorded.raw?.presentation_response_decrypted).toMatchObject({
        error: 'access_denied',
        state: request.state,
      })
      const events = await getPresentationEvents(session.session_id)
      expect(events.map(({ type }) => type)).toContain('vp_presentation_response_received')
      expect(await wallet.exchanges.get(result.exchangeId)).toMatchObject({
        status: 'succeeded',
        credentialIds: [],
        verification: {
          errorResponse: { error: 'access_denied', payload: { error: 'access_denied', state: request.state } },
          verifierResponse: { status: 200 },
        },
      })
    },
  )

  it('tells the verifier access_denied when nothing matches and the user agrees', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [{ id: 'diploma', format: 'dc+sd-jwt', meta: { vct_values: ['urn:medusa:e2e:no-such-type'] } }],
      },
      response_mode: 'direct_post.jwt',
      request_delivery: 'by_reference',
      client_id_scheme: 'x509_hash',
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    expect(request.unmatched).toEqual([{ queryId: 'diploma', reasons: [] }])

    const error = await wallet.presentation
      .present(request, { notifyVerifier: true })
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(NoMatchingCredentialError)
    expect((error as NoMatchingCredentialError).sentErrorResponse).toMatchObject({
      error: 'access_denied',
      verifierResponse: { status: 200 },
    })
    const recorded = await getPresentationSession(session.session_id)
    expect(recorded.raw?.presentation_response_decrypted).toMatchObject({ error: 'access_denied' })
  })

  // The browser platform keeps its keys in WebCrypto, the ephemeral ECDH-ES key of `direct_post.jwt` included. No
  // proxy here: Node has no CORS, so requests go direct.
  describe('browser platform', () => {
    let browserWallet: Wallet
    let browserHeld: Record<Format, Credential>

    beforeAll(async () => {
      browserWallet = await openWallet({
        platform: browserPlatform({ indexedDB: new IDBFactory() }),
        allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
      })
      browserHeld = await receivePids(browserWallet)
    }, 120_000)
    afterAll(async () => {
      await browserWallet?.close()
    })

    it.each(Object.keys(CONFIGURATIONS) as Format[])('presents %s by direct_post.jwt', async (format) => {
      const session = await createPresentationSession({
        dcql_query: QUERIES[format],
        response_mode: 'direct_post.jwt',
        request_delivery: 'by_reference',
        client_id_scheme: 'x509_hash',
      })
      const request = await browserWallet.presentation.resolveRequest(session.deeplink)

      const result = await browserWallet.presentation.present(request)

      expect(result).toMatchObject({
        verifierResponse: { status: 200 },
        presentedCredentialIds: [browserHeld[format].id],
      })
      allChecksPass(await getPresentationSession(session.session_id), false)
    })

    it('declines by direct_post.jwt', async () => {
      const session = await createPresentationSession({
        dcql_query: SD_JWT_PID_DCQL,
        response_mode: 'direct_post.jwt',
        request_delivery: 'by_reference',
        client_id_scheme: 'x509_hash',
      })
      const request = await browserWallet.presentation.resolveRequest(session.deeplink)

      await browserWallet.presentation.decline(request)

      const recorded = await getPresentationSession(session.session_id)
      expect(recorded.raw?.presentation_response_decrypted).toMatchObject({
        error: 'access_denied',
        state: request.state,
      })
    })
  })
})
