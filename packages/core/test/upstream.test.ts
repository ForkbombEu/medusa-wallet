import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { openWallet, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { FakeVerifier } from './support/fake-verifier.js'
import { issuePids } from './support/pid-wallet.js'
import { TestIssuer } from './support/test-issuer.js'
import { retryUpstream, UPSTREAM_RETRY, upstreamFailure } from './support/upstream.js'

const thrownBy = async (action: () => unknown): Promise<unknown> => {
  try {
    await action()
  } catch (error) {
    return error
  }
  throw new Error('nothing was thrown')
}

describe('upstream failure', () => {
  it.each([
    ['HTTP 502', new Error('capture-wallet https://issuer.test/sessions: HTTP 502 <!DOCTYPE html>')],
    ['HTTP 503', new Error('The status list answered HTTP 503')],
    ['HTTP 504', new Error('Received response with status 504')],
    ['HTTP 502', new Error('Error retrieving credentials\n"<title>credimi.io | 502: Bad gateway</title>"')],
    ['HTTP 504', new Error('<title>504 Gateway Time-out</title>')],
    ['fetch failed', new TypeError('fetch failed')],
    ['ECONNREFUSED', new TypeError('fetch failed', { cause: Object.assign(new Error(''), { code: 'ECONNREFUSED' }) })],
    ['HTTP 502', Object.assign(new Error('no status in here'), { response: { ok: false, response: { status: 502 } } })],
    ['Test timed out in 60000ms', new Error('Test timed out in 60000ms.\nIf this is a long-running test, …')],
  ])('is %s in an error that shows it', (failure, error) => {
    expect(upstreamFailure(error)).toBe(failure)
  })

  it.each([
    ['a client error', new Error('capture-wallet https://issuer.test/sessions: HTTP 400 {"error":"invalid"}')],
    ["a server error of the service's own, which some tests provoke", new Error('HTTP 500')],
    ['an answered error', Object.assign(new Error('refused'), { response: { status: 400, body: {} } })],
    ['a number that is no status', new Error('expected 502 bytes in session 503')],
    ['a hook that timed out', new Error('Hook timed out in 10000ms.')],
    ['no error', undefined],
  ])('is not %s', (_name, error) => {
    expect(upstreamFailure(error)).toBeUndefined()
  })

  it('is no assertion, whatever it quotes', async () => {
    const quoted = 'HTTP 502'
    for (const assertion of [
      () => expect(quoted).toBe('ok'),
      () => expect([quoted], 'findings').toEqual([]),
      () => expect({ message: quoted }).toMatchObject({ message: 'ok' }),
      () => expect(Promise.reject(new Error(quoted))).rejects.toThrow(/HTTP 400/),
      () => expect.poll(() => quoted, { timeout: 20, interval: 5 }).toBe('ok'),
    ]) {
      expect(upstreamFailure(await thrownBy(assertion))).toBeUndefined()
    }
  })

  it('is what expect.poll asks for that does not answer', async () => {
    const pending = () => expect.poll(() => new Promise(() => {}), { timeout: 20 }).toBe('ok')
    expect(upstreamFailure(await thrownBy(pending))).toMatch(/didn't resolve in time/)
  })

  it('has a condition without the state a global RegExp keeps between matches', () => {
    expect(UPSTREAM_RETRY.condition.flags).toBe('')
  })
})

// The error a wallet call throws must show the failure as core reports it today: no product code helps the harness.
describe('upstream failure of a wallet call', () => {
  let dir: string
  let issuer: FakeIssuer
  let testIssuer: TestIssuer
  let verifier: FakeVerifier
  let wallet: Wallet

  beforeAll(async () => {
    testIssuer = await TestIssuer.create()
  })
  afterAll(async () => {
    await testIssuer.close()
  })
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-upstream-'))
    issuer = new FakeIssuer()
    issuePids(issuer, testIssuer)
    verifier = await FakeVerifier.create({ next: issuer.fetch })
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  const GATEWAY_PAGE = '<!DOCTYPE html>\n<html>\n<title>credimi.io | 502: Bad gateway</title>\n</html>'
  const FAILURES: Array<[string, () => Response, string]> = [
    ["the gateway's error page", () => new Response(GATEWAY_PAGE, { status: 502 }), 'HTTP 502'],
    ['an empty 502', () => new Response('', { status: 502 }), 'HTTP 502'],
    [
      'a dropped connection',
      () => {
        throw new TypeError('fetch failed', { cause: Object.assign(new Error('read'), { code: 'ECONNRESET' }) })
      },
      'ECONNRESET',
    ],
  ]

  describe.each(FAILURES)('%s', (_name, answer, failure) => {
    it.each(['nonce', 'token', 'credential'])('shows at the %s endpoint', async (endpoint) => {
      const offer = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))
      issuer.routes[`${FAKE_ISSUER}/${endpoint}`] = answer

      expect(upstreamFailure(await thrownBy(() => wallet.issuance.receivePreAuthorized(offer)))).toBe(failure)
    })

    it('shows at the PAR endpoint', async () => {
      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      issuer.routes[`${FAKE_ISSUER}/par`] = answer

      expect(upstreamFailure(await thrownBy(() => wallet.issuance.receiveWithAuthorization(offer)))).toBe(failure)
    })

    it('shows in the issuer metadata', async () => {
      issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = answer

      const error = await thrownBy(() => wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')))
      expect(upstreamFailure(error)).toBe(failure)
    })
  })
})

describe('retryUpstream', () => {
  const failing = (times: number, message: string) => {
    let calls = 0
    return {
      calls: () => calls,
      request: async () => {
        calls++
        if (calls <= times) throw new Error(message)
        return 'answer'
      },
    }
  }
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('repeats a request that fails upstream, twice at most, printing each', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const recovering = failing(2, 'HTTP 502')
    expect(await retryUpstream('GET /issuers', recovering.request, 0)).toBe('answer')
    expect(warn.mock.calls).toEqual([
      ['upstream retry 1 of 2: GET /issuers: HTTP 502'],
      ['upstream retry 2 of 2: GET /issuers: HTTP 502'],
    ])

    const lasting = failing(5, 'HTTP 502')
    await expect(retryUpstream('GET /issuers', lasting.request, 0)).rejects.toThrow('HTTP 502')
    expect(lasting.calls()).toBe(3)
  })

  it('does not repeat any other failure', async () => {
    const refused = failing(1, 'HTTP 404')
    await expect(retryUpstream('GET /issuers', refused.request, 0)).rejects.toThrow('HTTP 404')
    expect(refused.calls()).toBe(1)
  })
})
