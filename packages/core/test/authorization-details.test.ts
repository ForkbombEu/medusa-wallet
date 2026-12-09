import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DEFAULT_REDIRECT_URI, type Exchange, IssuanceError, openWallet, type Wallet } from '../src/index.js'
import {
  credentialIdentifiers,
  planCredentialRequests,
  withAuthorizationDetails,
} from '../src/issuance/authorization-details.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

const CREDENTIAL_ENDPOINT = `${FAKE_ISSUER}/credential`
const TOKEN_ENDPOINT = `${FAKE_ISSUER}/token`
const PAR_ENDPOINT = `${FAKE_ISSUER}/par`
const CALLBACK = `${DEFAULT_REDIRECT_URI}?code=the-code&iss=${encodeURIComponent(FAKE_ISSUER)}`
const SENT_DETAILS = [{ type: 'openid_credential', credential_configuration_id: FAKE_CONFIGURATION }]

const granted = (...identifiers: string[]) => [
  { type: 'openid_credential', credential_configuration_id: FAKE_CONFIGURATION, credential_identifiers: identifiers },
]

describe('credentialIdentifiers', () => {
  it('reads the identifiers of each openid_credential detail, by configuration', () => {
    const identifiers = credentialIdentifiers({
      access_token: 'a',
      authorization_details: [
        { type: 'openid_credential', credential_configuration_id: 'a', credential_identifiers: ['a-1', 'a-2'] },
        { type: 'other', credential_configuration_id: 'b' },
        { type: 'openid_credential', credential_configuration_id: 'c', credential_identifiers: ['c-1'] },
      ],
    })

    expect([...identifiers]).toEqual([
      ['a', ['a-1', 'a-2']],
      ['c', ['c-1']],
    ])
  })

  it('is empty without authorization_details, and fails on one it cannot use', () => {
    expect(credentialIdentifiers({ access_token: 'a' }).size).toBe(0)
    expect(() => credentialIdentifiers({ authorization_details: {} })).toThrow(IssuanceError)
    expect(() =>
      credentialIdentifiers({
        authorization_details: [{ type: 'openid_credential', credential_configuration_id: 'a' }],
      }),
    ).toThrow(/grants a without credential_identifiers/)
    expect(() =>
      credentialIdentifiers({ authorization_details: [{ type: 'openid_credential', credential_identifiers: ['x'] }] }),
    ).toThrow(/without credential_configuration_id/)
  })
})

describe('planCredentialRequests', () => {
  const offered = ['a', 'b']

  it('keeps the single request by configuration id when no identifier was granted', () => {
    expect(planCredentialRequests(undefined, offered, new Map(), false)).toEqual([
      { credentialConfigurationIds: undefined },
    ])
    expect(planCredentialRequests(['b'], offered, new Map(), false)).toEqual([{ credentialConfigurationIds: ['b'] }])
  })

  it('sends one request per identifier, and by configuration id for a configuration granted none', () => {
    expect(planCredentialRequests(undefined, offered, new Map([['a', ['a-1', 'a-2']]]), false)).toEqual([
      { credentialConfigurationIds: ['a'], credentialIdentifier: 'a-1' },
      { credentialConfigurationIds: ['a'], credentialIdentifier: 'a-2' },
      { credentialConfigurationIds: ['b'] },
    ])
  })

  it('ignores identifiers for configurations that were not requested', () => {
    expect(planCredentialRequests(['b'], offered, new Map([['a', ['a-1']]]), false)).toEqual([
      { credentialConfigurationIds: ['b'] },
    ])
  })

  it('fails when authorization_details were sent and a requested configuration got no identifier', () => {
    expect(() => planCredentialRequests(undefined, offered, new Map([['a', ['a-1']]]), true)).toThrow(
      /no credential_identifiers for b/,
    )
  })
})

describe('withAuthorizationDetails', () => {
  it('adds them to an authorization request sent without PAR, and leaves a PAR request_uri alone', () => {
    const plain = new URL(
      withAuthorizationDetails(`${FAKE_ISSUER}/authorize?client_id=medusa-wallet&scope=pid`, SENT_DETAILS as never),
    )
    expect(JSON.parse(plain.searchParams.get('authorization_details') ?? '')).toEqual(SENT_DETAILS)
    expect(plain.searchParams.get('scope')).toBe('pid')

    const pushed = `${FAKE_ISSUER}/authorize?client_id=medusa-wallet&request_uri=urn%3Apar%3A1`
    expect(withAuthorizationDetails(pushed, SENT_DETAILS as never)).toBe(pushed)
  })
})

let testIssuer: TestIssuer

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

describe('issuance with credential identifiers', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet
  // What the token endpoint returns in authorization_details; undefined returns none.
  let tokenDetails: unknown

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-authorization-details-test-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
    tokenDetails = undefined
    issuer.routes[TOKEN_ENDPOINT] = () =>
      Response.json({
        access_token: 'access-token',
        token_type: 'DPoP',
        expires_in: 60,
        ...(tokenDetails !== undefined && { authorization_details: tokenDetails }),
      })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    // Issues an SD-JWT VC bound to the key of the proof.
    issuer.routes[CREDENTIAL_ENDPOINT] = async (request) => {
      const body = (await request.json()) as { proofs?: { jwt?: string[] } }
      const [header] = (body.proofs?.jwt?.[0] ?? '').split('.')
      const { jwk } = JSON.parse(atob((header ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as { jwk: unknown }
      return Response.json({
        credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
      })
    }
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  const sentTo = (url: string) => issuer.requests.filter((request) => request.url === url)
  const credentialRequests = () =>
    Promise.all(sentTo(CREDENTIAL_ENDPOINT).map(async (request) => (await request.json()) as Record<string, unknown>))
  const formOf = async (request: Request | undefined) => new URLSearchParams(await request?.text())
  const messages = (exchange: Exchange | undefined, url: string) =>
    exchange?.steps.flatMap((step) => step.messages).filter((message) => message.request.url === url) ?? []

  const receivePreAuthorized = async (authorizationDetails?: boolean) =>
    wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')), {
      ...(authorizationDetails !== undefined && { authorizationDetails }),
    })

  it('pre-authorized: sends authorization_details at the token endpoint and one request per identifier', async () => {
    tokenDetails = granted('pid-1', 'pid-2')

    const credentials = await receivePreAuthorized(true)

    expect(credentials).toHaveLength(2)
    expect(await wallet.credentials.list()).toHaveLength(2)
    const [token] = sentTo(TOKEN_ENDPOINT)
    expect(JSON.parse((await formOf(token)).get('authorization_details') ?? '')).toEqual(SENT_DETAILS)
    const requests = await credentialRequests()
    expect(requests.map((request) => request.credential_identifier)).toEqual(['pid-1', 'pid-2'])
    for (const request of requests) expect(request).not.toHaveProperty('credential_configuration_id')

    // The log shows both as sent and received.
    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: credentials.map(({ id }) => id) })
    const [tokenMessage] = messages(exchange, TOKEN_ENDPOINT)
    expect(tokenMessage?.request.body).toContain('authorization_details=')
    expect(JSON.parse(tokenMessage?.response?.body ?? '{}')).toMatchObject({ authorization_details: tokenDetails })
    expect(
      messages(exchange, CREDENTIAL_ENDPOINT).map((message) => JSON.parse(message.request.body ?? '{}')),
    ).toMatchObject([{ credential_identifier: 'pid-1' }, { credential_identifier: 'pid-2' }])
  })

  it('uses the identifiers a token response grants unasked', async () => {
    tokenDetails = granted('pid-1')

    expect(await receivePreAuthorized()).toHaveLength(1)

    expect((await formOf(sentTo(TOKEN_ENDPOINT)[0])).has('authorization_details')).toBe(false)
    const [request, ...more] = await credentialRequests()
    expect(more).toEqual([])
    expect(request).toMatchObject({ credential_identifier: 'pid-1' })
    expect(request).not.toHaveProperty('credential_configuration_id')
  })

  it('requests by credential_configuration_id when not asked and none is granted', async () => {
    await receivePreAuthorized()

    expect((await formOf(sentTo(TOKEN_ENDPOINT)[0])).has('authorization_details')).toBe(false)
    const [request] = await credentialRequests()
    expect(request).toMatchObject({ credential_configuration_id: FAKE_CONFIGURATION })
    expect(request).not.toHaveProperty('credential_identifier')
  })

  it('fails before any credential request when asked and the token response grants no identifier', async () => {
    await expect(receivePreAuthorized(true)).rejects.toThrow(/grants no credential_identifiers for pid-sd-jwt/)

    expect(sentTo(CREDENTIAL_ENDPOINT)).toEqual([])
    expect(await wallet.credentials.list()).toEqual([])
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('failed')
  })

  it('authorization code: sends authorization_details at PAR, keeps the opt-in in the session, and uses the identifiers', async () => {
    tokenDetails = granted('pid-1')
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const { session } = await wallet.issuance.startAuthorization(offer, { authorizationDetails: true })

    expect(session.authorizationDetails).toBe(true)
    const par = await formOf(sentTo(PAR_ENDPOINT)[0])
    expect(JSON.parse(par.get('authorization_details') ?? '')).toEqual(SENT_DETAILS)
    expect(par.get('scope')).toBe('pid')

    const persisted = JSON.parse(JSON.stringify(session)) as typeof session
    const credentials = await wallet.issuance.completeAuthorization(persisted, CALLBACK)

    expect(credentials).toHaveLength(1)
    // The authorization request carried them; the token request repeats nothing.
    expect((await formOf(sentTo(TOKEN_ENDPOINT)[0])).has('authorization_details')).toBe(false)
    const [request] = await credentialRequests()
    expect(request).toMatchObject({ credential_identifier: 'pid-1' })
    expect(request).not.toHaveProperty('credential_configuration_id')
    const [exchange] = await wallet.exchanges.list()
    expect(messages(exchange, PAR_ENDPOINT)[0]?.request.body).toContain('authorization_details=')
  })

  it('authorization code: sends nothing extra at PAR unless asked', async () => {
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const { session } = await wallet.issuance.startAuthorization(offer)

    expect(session).not.toHaveProperty('authorizationDetails')
    expect((await formOf(sentTo(PAR_ENDPOINT)[0])).has('authorization_details')).toBe(false)
  })
})
