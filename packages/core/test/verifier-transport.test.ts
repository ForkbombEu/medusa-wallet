import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { type Exchange, openWallet, type Wallet } from '../src/index.js'
import { createVerifierTransport, minimalHeaders, trustedAuthorityUrls } from '../src/presentation/transport.js'
import { FakeIssuer } from './support/fake-issuer.js'
import { FAKE_RESPONSE_URI, FAKE_SD_JWT_PID_QUERY, FAKE_VERIFIER, FakeVerifier } from './support/fake-verifier.js'
import { issuePids, receivePid } from './support/pid-wallet.js'
import { TestIssuer } from './support/test-issuer.js'

/*
 * What a verifier hears of the wallet (OpenID4VP 1.0 §15.6, §15.10): the headers of the requests to `request_uri` and
 * `response_uri` as the FakeVerifier receives them, cookies and Referer, and no fetch of a `trusted_authorities` URL.
 */

// Each Node.js test opens a wallet and a verifier of its own and receives its credentials, which takes seconds under load.
vi.setConfig({ testTimeout: 30_000 })

const ACCEPT_REQUEST_OBJECT = 'application/oauth-authz-req+jwt, application/jwt;q=0.9, text/plain'
// What medusa itself POSTs to a `request_uri` with `request_uri_method=post` (`request-uri-post.ts`).
const ACCEPT_POSTED_REQUEST_OBJECT = 'application/oauth-authz-req+jwt'
const FORM = 'application/x-www-form-urlencoded'

const headersOf = (request: Request) => Object.fromEntries(request.headers.entries())

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

describe('requests to a verifier', () => {
  let dir: string
  let verifier: FakeVerifier
  let wallet: Wallet

  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  describe('in Node.js', () => {
    async function setUp() {
      dir = await mkdtemp(join(tmpdir(), 'medusa-transport-test-'))
      const issuer = new FakeIssuer()
      issuePids(issuer, testIssuer)
      verifier = await FakeVerifier.create({ next: issuer.fetch })
      wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')) })
      await receivePid(wallet, issuer, 'pid-sd-jwt')
    }

    it('send only Accept and Content-Type, an empty User-Agent, no cookies and no Referer', async () => {
      await setUp()
      const get = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, responseMode: 'direct_post.jwt' })
      const post = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, requestUriMethod: 'post' })

      const presented = await wallet.presentation.present(await wallet.presentation.resolveRequest(get.uri))
      await wallet.presentation.decline(await wallet.presentation.resolveRequest(post.uri))

      const [fetchGet, response, fetchPost, errorResponse] = verifier.requests
      expect(verifier.requests.map(({ method, url }) => [method, url])).toEqual([
        ['GET', expect.stringContaining(`${FAKE_VERIFIER}/request/`)],
        ['POST', FAKE_RESPONSE_URI],
        ['POST', expect.stringContaining(`${FAKE_VERIFIER}/request/`)],
        ['POST', FAKE_RESPONSE_URI],
      ])
      // A GET carries no body: no Content-Type.
      expect(fetchGet && headersOf(fetchGet)).toEqual({ accept: ACCEPT_REQUEST_OBJECT, 'user-agent': '' })
      expect(fetchPost && headersOf(fetchPost)).toEqual({
        accept: ACCEPT_POSTED_REQUEST_OBJECT,
        'content-type': FORM,
        'user-agent': '',
      })
      for (const answer of [response, errorResponse]) {
        expect(answer && headersOf(answer)).toEqual({ 'content-type': FORM, 'user-agent': '' })
      }
      for (const request of verifier.requests) {
        expect(request.credentials).toBe('omit')
        expect(request.referrerPolicy).toBe('no-referrer')
        expect(request.referrer).toBe('')
        expect(request.headers.has('cookie')).toBe(false)
      }

      // The exchange log keeps what was sent.
      const exchange = (await wallet.exchanges.get(presented.exchangeId)) as Exchange
      const sent = exchange.steps.flatMap(({ messages }) => messages).map(({ request }) => request.headers)
      expect(sent).toEqual([
        { accept: ACCEPT_REQUEST_OBJECT, 'user-agent': '' },
        { 'content-type': FORM, 'user-agent': '' },
      ])
      expect(exchange.findings.map(({ code }) => code)).not.toContain('vp.transport.browser_headers')
    })

    it('never fetch a URL of trusted_authorities', async () => {
      await setUp()
      const federation = `${FAKE_VERIFIER}/federation`
      const list = 'https://tl.medusa.test/list.xml'
      const { uri } = await verifier.request({
        dcqlQuery: {
          credentials: [
            {
              ...FAKE_SD_JWT_PID_QUERY.credentials[0],
              trusted_authorities: [
                { type: 'openid_federation', values: [federation] },
                { type: 'etsi_tl', values: [list] },
              ],
            },
          ],
        },
      })

      const request = await wallet.presentation.resolveRequest(uri)
      await wallet.presentation.decline(request)

      expect(request.queries[0]?.trustedAuthorities).toHaveLength(2)
      expect(verifier.requests.map(({ url }) => url)).not.toContain(federation)
      expect(verifier.requests.map(({ url }) => url)).not.toContain(list)
    })
  })

  describe('in a browser', () => {
    it('leave User-Agent to the browser, still without cookies or Referer, and report it as a fact', async () => {
      dir = await mkdtemp(join(tmpdir(), 'medusa-transport-test-'))
      verifier = await FakeVerifier.create()
      const platform = browserPlatform({ indexedDB: new IDBFactory() })
      wallet = await openWallet({
        platform: { ...platform, dependencies: { ...platform.dependencies, fetch: verifier.fetch } },
      })
      const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      const request = await wallet.presentation.resolveRequest(uri)
      await wallet.presentation.decline(request)

      for (const sent of verifier.requests) {
        expect(sent.headers.has('user-agent')).toBe(false)
        expect(sent.credentials).toBe('omit')
        expect(sent.referrerPolicy).toBe('no-referrer')
      }
      expect(request.findings).toContainEqual({
        code: 'vp.transport.browser_headers',
        severity: 'info',
        message: expect.stringContaining("the browser's own User-Agent"),
        spec: 'OpenID4VP 1.0 §15.6, §15.10',
        step: 'request',
        area: 'presentation',
      })
    })
  })
})

describe('createVerifierTransport', () => {
  it('passes requests to anything but a verifier endpoint through untouched', async () => {
    const next = vi.fn(async () => new Response('ok'))
    const transport = createVerifierTransport(next, 'settable')
    const init = { headers: { authorization: 'Bearer x', 'x-custom': '1' } }

    await transport.fetch('https://issuer.example/token', init)

    expect(next).toHaveBeenCalledWith('https://issuer.example/token', init)
  })

  it('rewrites a Request to an endpoint as well as a URL', async () => {
    const next = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response('ok'))
    const transport = createVerifierTransport(next, 'settable')
    transport.endpoint('https://verifier.example/response')

    await transport.fetch(
      new Request('https://verifier.example/response', {
        method: 'POST',
        headers: { 'content-type': FORM, 'user-agent': 'library/1.0', cookie: 'a=b' },
        body: 'x=1',
      }),
    )

    const sent = next.mock.calls[0]?.[0] as Request
    expect(headersOf(sent)).toEqual({ 'content-type': FORM, 'user-agent': '' })
    expect(await sent.text()).toBe('x=1')
  })

  it('refuses a trusted_authorities URL before anything is sent, unless it is an endpoint', async () => {
    const next = vi.fn(async () => new Response('ok'))
    const transport = createVerifierTransport(next)
    const queries = [
      {
        id: 'q',
        format: 'dc+sd-jwt',
        multiple: false,
        requireCryptographicHolderBinding: true,
        required: true,
        trustedAuthorities: [
          { type: 'aki', values: ['s9tIpPmhxdiuNkHMEWNpYim8S8Y'] },
          { type: 'openid_federation', values: ['https://federation.example', 'https://verifier.example/response'] },
        ],
      },
    ]
    expect(trustedAuthorityUrls(queries)).toEqual(['https://federation.example', 'https://verifier.example/response'])
    transport.forbid(trustedAuthorityUrls(queries))
    transport.endpoint('https://verifier.example/response')

    await expect(transport.fetch('https://federation.example/')).rejects.toThrow(
      'medusa never fetches a URL taken from trusted_authorities: https://federation.example/',
    )
    await transport.fetch('https://verifier.example/response', { method: 'POST' })
    expect(next).toHaveBeenCalledTimes(1)
  })
})

describe('minimalHeaders', () => {
  const given = {
    accept: 'application/jwt',
    'content-type': FORM,
    'user-agent': 'node',
    referer: 'https://x',
    cookie: 'a=b',
  }

  it('keeps Accept and Content-Type, empties User-Agent where it can', () => {
    expect(Object.fromEntries(minimalHeaders(given, 'POST', 'settable').entries())).toEqual({
      accept: 'application/jwt',
      'content-type': FORM,
      'user-agent': '',
    })
  })

  it('drops Content-Type on a GET, and leaves User-Agent to a browser', () => {
    expect(Object.fromEntries(minimalHeaders(given, 'get', 'runtime').entries())).toEqual({
      accept: 'application/jwt',
    })
  })
})
