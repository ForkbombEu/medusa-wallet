import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createAgent } from '../src/agent.js'
import { createExchangeRecorder } from '../src/exchanges/recorder.js'
import { createExchangeStore } from '../src/exchanges/store.js'
import { DEFAULT_REDIRECT_URI, type Exchange, openWallet, type Wallet } from '../src/index.js'
import { createIssuance } from '../src/issuance/issuance.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

const NOTIFICATION_ENDPOINT = `${FAKE_ISSUER}/notification`
const CALLBACK = `${DEFAULT_REDIRECT_URI}?code=the-code&iss=${encodeURIComponent(FAKE_ISSUER)}`

const stepNames = (exchange: Exchange | undefined) => exchange?.steps.map((step) => step.name)
const notificationStep = (exchange: Exchange | undefined) =>
  exchange?.steps.find((step) => step.name === 'notification')

function jwtPayload(jwt: string | undefined): Record<string, unknown> {
  const [, payload] = (jwt ?? '').split('.')
  return JSON.parse(atob((payload ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>
}

let testIssuer: TestIssuer

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

// Issues an SD-JWT VC bound to the key in the proof the wallet sends, with a notification_id.
async function issueToProof(request: Request): Promise<Response> {
  const body = (await request.json()) as { proofs?: { jwt?: string[] } }
  const [header] = (body.proofs?.jwt?.[0] ?? '').split('.')
  const { jwk } = JSON.parse(atob((header ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as { jwk: unknown }
  return Response.json({
    credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
    notification_id: 'notification-1',
  })
}

// Makes the fake issuer advertise a notification endpoint and issue a credential with a notification_id.
function issuing(issuer: FakeIssuer, notification: (request: Request) => Response | Promise<Response>) {
  const metadata = issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
  issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = async (request) =>
    Response.json({
      ...((await (await metadata?.(request))?.json()) as Record<string, unknown>),
      notification_endpoint: NOTIFICATION_ENDPOINT,
    })
  issuer.routes[`${FAKE_ISSUER}/token`] = () =>
    Response.json({ access_token: 'access-token', token_type: 'DPoP', expires_in: 60 })
  issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  issuer.routes[`${FAKE_ISSUER}/credential`] = issueToProof
  issuer.routes[`${FAKE_ISSUER}/authorize`] = () => new Response(null, { status: 302, headers: { location: CALLBACK } })
  issuer.routes[NOTIFICATION_ENDPOINT] = notification
}

const notificationRequests = (issuer: FakeIssuer) =>
  issuer.requests.filter((request) => request.url === NOTIFICATION_ENDPOINT)

describe('notification', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-notification-test-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('tells the issuer the credential was accepted, with the DPoP-bound access token', async () => {
    issuing(issuer, () => new Response(null, { status: 204 }))

    const [credential] = await wallet.issuance.receivePreAuthorized(
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
    )

    const [request, ...others] = notificationRequests(issuer)
    expect(others).toEqual([])
    expect(request?.method).toBe('POST')
    expect(request?.headers.get('authorization')).toBe('DPoP access-token')
    expect(jwtPayload(request?.headers.get('dpop') ?? undefined)).toMatchObject({
      htm: 'POST',
      htu: NOTIFICATION_ENDPOINT,
      ath: expect.any(String),
    })
    expect(await request?.json()).toEqual({ notification_id: 'notification-1', event: 'credential_accepted' })

    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
    expect(stepNames(exchange)).toEqual(['offer', 'authorization', 'issuance', 'storage', 'notification'])
    expect(notificationStep(exchange)).toMatchObject({
      messages: [{ request: { url: NOTIFICATION_ENDPOINT }, response: { status: 204 } }],
    })
    expect(notificationStep(exchange)?.error).toBeUndefined()
  })

  it('notifies in the authorization code flow too', async () => {
    issuing(issuer, () => new Response(null, { status: 204 }))

    await wallet.issuance.receiveWithAuthorization(
      await wallet.issuance.resolveOffer(issuer.offer('authorization_code')),
    )

    const [request] = notificationRequests(issuer)
    expect(await request?.json()).toEqual({ notification_id: 'notification-1', event: 'credential_accepted' })
    expect(stepNames((await wallet.exchanges.list())[0])).toContain('notification')
  })

  it('retries with the DPoP nonce the notification endpoint asks for', async () => {
    let calls = 0
    issuing(issuer, () => {
      calls++
      if (calls > 1) return new Response(null, { status: 204 })
      return Response.json(
        { error: 'use_dpop_nonce' },
        {
          status: 401,
          headers: { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': 'fresh-nonce' },
        },
      )
    })

    await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')))

    const [first, retry] = notificationRequests(issuer)
    expect(jwtPayload(first?.headers.get('dpop') ?? undefined).nonce).toBeUndefined()
    expect(jwtPayload(retry?.headers.get('dpop') ?? undefined).nonce).toBe('fresh-nonce')
    const [exchange] = await wallet.exchanges.list()
    expect(notificationStep(exchange)?.messages.map((message) => message.response?.status)).toEqual([401, 204])
    expect(notificationStep(exchange)?.error).toBeUndefined()
  })

  it('keeps the credential when the issuer rejects the notification, leaving the error on its step', async () => {
    issuing(issuer, () => Response.json({ error: 'invalid_notification_id' }, { status: 400 }))

    const [credential] = await wallet.issuance.receivePreAuthorized(
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
    )

    expect(await wallet.credentials.list()).toEqual([credential])
    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
    expect(exchange?.error).toBeUndefined()
    expect(notificationStep(exchange)).toMatchObject({
      error: { name: 'IssuanceError', message: expect.stringMatching(/^Notification \(credential_accepted\) failed/) },
      messages: [{ response: { status: 400, body: '{"error":"invalid_notification_id"}' } }],
    })
  })

  it('keeps the credential when the notification endpoint cannot be reached', async () => {
    issuing(issuer, () => {
      throw new TypeError('fetch failed')
    })

    const [credential] = await wallet.issuance.receivePreAuthorized(
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
    )

    expect(credential).toBeDefined()
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(notificationStep(exchange)?.messages[0]?.error?.message).toBe('fetch failed')
    expect(notificationStep(exchange)?.error?.name).toBe('IssuanceError')
  })

  it('sends nothing when the issuer has no notification endpoint', async () => {
    issuing(issuer, () => new Response(null, { status: 204 }))
    issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = new FakeIssuer().routes[
      `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
    ] as (request: Request) => Response

    await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')))

    expect(notificationRequests(issuer)).toEqual([])
    expect(stepNames((await wallet.exchanges.list())[0])).not.toContain('notification')
  })
})

describe('notification of a credential the wallet could not store', () => {
  it('reports credential_failure and fails the issuance with the storage error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'medusa-notification-test-'))
    const issuer = new FakeIssuer()
    issuing(issuer, () => new Response(null, { status: 204 }))
    const platform = issuer.platform(join(dir, 'wallet.db'))
    await platform.prepare?.()
    const recorder = createExchangeRecorder(platform.dependencies.fetch)
    const agent = createAgent({ platform }, recorder.fetch)
    await agent.initialize()
    const store = createExchangeStore(agent)
    vi.spyOn(agent.sdJwtVc, 'store').mockRejectedValue(new Error('disk full'))
    try {
      const issuance = createIssuance(agent, { recorder, store })
      const offer = await issuance.resolveOffer(issuer.offer('pre-authorized_code'))

      await expect(issuance.receivePreAuthorized(offer)).rejects.toThrow('disk full')

      const [request] = notificationRequests(issuer)
      expect(await request?.json()).toEqual({ notification_id: 'notification-1', event: 'credential_failure' })
      const [exchange] = await store.list()
      expect(exchange).toMatchObject({ status: 'failed', credentialIds: [], error: { message: 'disk full' } })
      expect(stepNames(exchange)).toEqual(['offer', 'authorization', 'issuance', 'storage', 'notification'])
    } finally {
      await agent.shutdown()
      await rm(dir, { recursive: true, force: true })
    }
  })
})
