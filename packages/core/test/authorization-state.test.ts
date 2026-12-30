import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  type AuthorizationSession,
  DEFAULT_REDIRECT_URI,
  type Exchange,
  IssuanceError,
  openWallet,
  StrictModeError,
  type Wallet,
  type WalletOptions,
} from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { issuePids } from './support/pid-wallet.js'
import { TestIssuer } from './support/test-issuer.js'

/*
 * The `state` of the authorization code flow (RFC 6749 §4.1.1, §4.1.2, §10.12): sent fresh with each authorization
 * request, and checked in the response of both flows, the headless one and the one a browser brings back.
 */

const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const PAR = `${FAKE_ISSUER}/par`
const TOKEN = `${FAKE_ISSUER}/token`
const MISSING = 'vci.authorization_response.state_missing'
const MISMATCH = 'vci.authorization_response.state_mismatch'
const UNBOUND =
  "without PKCE nothing else ties the code to this login, so the credential received may be someone else's"

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

describe('authorization state', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  async function open(options: Omit<WalletOptions, 'platform'> = {}) {
    await wallet?.close()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), ...options })
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-authorization-state-'))
    issuer = new FakeIssuer()
    issuePids(issuer, testIssuer)
    await open()
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  /** Changes the authorization server metadata; `undefined` removes a parameter. */
  async function advertise(changes: Record<string, unknown>) {
    const metadata = (await (await issuer.routes[AS_METADATA]?.(new Request(AS_METADATA)))?.json()) as object
    issuer.routes[AS_METADATA] = () => Response.json({ ...metadata, ...changes })
  }

  const offer = () => wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
  const start = async () => wallet.issuance.startAuthorization(await offer())
  const sentTo = (url: string) => issuer.requests.filter((request) => request.url === url)
  const pushedState = async (index = 0) => new URLSearchParams(await sentTo(PAR)[index]?.clone().text()).get('state')
  const redirect = (parameters: Record<string, string>) => `${DEFAULT_REDIRECT_URI}?${new URLSearchParams(parameters)}`
  const stateCodes = (exchange: Exchange | undefined) =>
    exchange?.findings.filter(({ code }) => code.includes('authorization_response')).map(({ code }) => code)
  const lastExchange = async () => (await wallet.exchanges.list())[0]

  it('sends a fresh unguessable state with each pushed authorization request, kept in the session', async () => {
    const first = await start()
    const second = await start()

    expect(await pushedState(0)).toBe(first.session.state)
    expect(await pushedState(1)).toBe(second.session.state)
    // 256 random bits, base64url.
    expect(first.session.state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(second.session.state).not.toBe(first.session.state)
  })

  it('sends it in the authorization URL when the server takes no pushed requests', async () => {
    await advertise({ pushed_authorization_request_endpoint: undefined, require_pushed_authorization_requests: false })

    const { authorizationUrl, session } = await start()

    expect(new URL(authorizationUrl).searchParams.get('state')).toBe(session.state)
  })

  it('sends it to an interactive authorization endpoint', async () => {
    const endpoint = `${FAKE_ISSUER}/interactive`
    await advertise({ interactive_authorization_endpoint: endpoint })
    issuer.routes[endpoint] = () =>
      Response.json({ status: 'require_interaction', type: 'redirect_to_web', auth_session: 's', request_uri: 'urn:r' })

    const { session } = await start()

    expect(new URLSearchParams(await sentTo(endpoint)[0]?.text()).get('state')).toBe(session.state)
  })

  describe('a redirect a browser brought back', () => {
    // How the response's `state` differs from the one sent; undefined leaves it out.
    const WRONG: [string, (sent: string) => string[], string][] = [
      ['is missing', () => [], MISSING],
      ['is another', () => ['not-the-state'], MISMATCH],
      ['comes twice', (sent) => [sent, sent], MISMATCH],
    ]
    const answer = (_session: AuthorizationSession, states: string[]) =>
      `${redirect({ code: 'the-code', iss: FAKE_ISSUER })}${states.map((state) => `&state=${state}`).join('')}`

    it('is completed without a finding when it returns the state sent', async () => {
      const { session } = await start()

      const credentials = await wallet.issuance.completeAuthorization(session, answer(session, [String(session.state)]))

      expect(credentials).toHaveLength(1)
      expect(stateCodes(await lastExchange())).toEqual([])
    })

    it.each(WRONG)('whose state %s is completed with an error finding', async (_name, states, code) => {
      const { session } = await start()

      const url = answer(session, states(String(session.state)))
      await expect(wallet.issuance.completeAuthorization(session, url)).resolves.toHaveLength(1)

      const exchange = await lastExchange()
      expect(stateCodes(exchange)).toEqual([code])
      expect(exchange?.findings.find((finding) => finding.code === code)).toMatchObject({
        severity: 'error',
        area: 'issuance',
        step: 'authorization',
        spec: 'RFC 6749 §4.1.2, §10.12',
      })
      expect(exchange?.findings.find((finding) => finding.code === code)?.message).not.toContain(UNBOUND)
      const token = new URLSearchParams(await sentTo(TOKEN)[0]?.text())
      expect(token.get('code_verifier')).toBe(session.codeVerifier)
    })

    it.each(WRONG)('whose state %s is refused in strict mode, its code sent nowhere', async (_name, states, code) => {
      await open({ strict: { enabled: true, areas: ['issuance'] } })
      const { session } = await start()

      const error = await wallet.issuance
        .completeAuthorization(session, answer(session, states(String(session.state))))
        .catch((thrown: unknown) => thrown)

      expect(error).toBeInstanceOf(StrictModeError)
      expect((error as StrictModeError).findings.map((finding) => finding.code)).toEqual([code])
      expect(sentTo(TOKEN)).toEqual([])
      expect(await wallet.credentials.list()).toEqual([])
      expect(await lastExchange()).toMatchObject({ status: 'failed' })
    })

    it.each(WRONG)(
      "whose state %s is completed without PKCE too, the finding saying the credential may be someone else's",
      async (_name, states, code) => {
        await advertise({ code_challenge_methods_supported: undefined })
        const { session } = await start()
        expect(session.codeVerifier).toBeUndefined()

        const url = answer(session, states(String(session.state)))
        await expect(wallet.issuance.completeAuthorization(session, url)).resolves.toHaveLength(1)

        expect(await wallet.credentials.list()).toHaveLength(1)
        const exchange = await lastExchange()
        expect(stateCodes(exchange)).toEqual([code])
        const finding = exchange?.findings.find((finding) => finding.code === code)
        expect(finding).toMatchObject({ severity: 'error', area: 'issuance' })
        expect(finding?.message).toContain(UNBOUND)
      },
    )

    it.each(WRONG)(
      'whose state %s is refused in strict mode without PKCE, its code sent nowhere',
      async (_name, states, code) => {
        await advertise({ code_challenge_methods_supported: undefined })
        await open({ strict: { enabled: true, areas: ['issuance'] } })
        const { session } = await start()
        expect(session.codeVerifier).toBeUndefined()

        const error = await wallet.issuance
          .completeAuthorization(session, answer(session, states(String(session.state))))
          .catch((thrown: unknown) => thrown)

        expect(error).toBeInstanceOf(StrictModeError)
        expect((error as StrictModeError).findings.map((finding) => finding.code)).toEqual([code])
        expect(sentTo(TOKEN)).toEqual([])
        expect(await wallet.credentials.list()).toEqual([])
        expect(await lastExchange()).toMatchObject({ status: 'failed' })
      },
    )

    it('fails with the error of an error response, its missing state reported beside it', async () => {
      await open({ strict: { enabled: true, areas: ['issuance'] } })
      const { session } = await start()

      const error = await wallet.issuance
        .completeAuthorization(session, redirect({ error: 'access_denied', iss: FAKE_ISSUER }))
        .catch((thrown: unknown) => thrown)

      expect(error).toBeInstanceOf(IssuanceError)
      expect((error as IssuanceError).response).toMatchObject({ error: 'access_denied' })
      expect(stateCodes(await lastExchange())).toEqual([MISSING])
    })

    it('is not checked for a session an earlier medusa started, which kept no state', async () => {
      const { session } = await start()
      const { state: _state, ...earlier } = session

      await expect(wallet.issuance.completeAuthorization(earlier, answer(session, []))).resolves.toHaveLength(1)

      expect(stateCodes(await lastExchange())).toEqual([])
    })
  })

  describe('the headless flow', () => {
    /** Approves at once, returning what `state` makes of the state pushed. */
    function approve(state: (sent: string) => string | undefined) {
      issuer.routes[`${FAKE_ISSUER}/authorize`] = async () => {
        const returned = state(String(await pushedState()))
        const location = redirect({
          code: 'the-code',
          iss: FAKE_ISSUER,
          ...(returned !== undefined && { state: returned }),
        })
        return new Response(null, { status: 302, headers: { location } })
      }
    }

    it.each([
      ['returns the state', (sent: string) => sent, []],
      ['leaves the state out', () => undefined, [MISSING]],
      ['returns another state', () => 'not-the-state', [MISMATCH]],
    ])('receives from a server that %s', async (_name, state, codes) => {
      approve(state)

      await expect(wallet.issuance.receiveWithAuthorization(await offer())).resolves.toHaveLength(1)

      expect(stateCodes(await lastExchange())).toEqual(codes)
    })

    it('goes on without PKCE too', async () => {
      await advertise({ code_challenge_methods_supported: undefined })
      approve(() => undefined)

      await expect(wallet.issuance.receiveWithAuthorization(await offer())).resolves.toHaveLength(1)

      expect(stateCodes(await lastExchange())).toEqual([MISSING])
    })

    it('refuses a missing state in strict mode', async () => {
      await open({ strict: { enabled: true, areas: ['issuance'] } })
      approve(() => undefined)

      await expect(wallet.issuance.receiveWithAuthorization(await offer())).rejects.toBeInstanceOf(StrictModeError)

      expect(sentTo(TOKEN)).toEqual([])
    })
  })
})
