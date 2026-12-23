import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createAgent } from '../src/agent.js'
import { createExchangeRecorder } from '../src/exchanges/recorder.js'
import { createExchangeStore } from '../src/exchanges/store.js'
import { DEFAULT_REDIRECT_URI, type Exchange, type Finding, openWallet, STRICT_OFF, type Wallet } from '../src/index.js'
import { createDocumentReplay } from '../src/issuance/assessment.js'
import { createAuthorizationDetailsFetch } from '../src/issuance/authorization-details.js'
import { createCredentialEncryption } from '../src/issuance/encryption.js'
import { createIssuance } from '../src/issuance/issuance.js'
import { createReceiptVerification } from '../src/issuance/receipt.js'
import { createAnswerTolerance } from '../src/issuance/tolerance.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

// The findings of the flow itself, without the issuer assessment's (step `offer`), which a well-formed fake issuer
// leaves too: the HAIP checks it does not meet.
const beyondAssessment = (findings: readonly Finding[] | undefined) =>
  findings?.filter((finding) => finding.step !== 'offer')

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

// Issues an SD-JWT VC bound to the key in the proof the wallet sends, with `notificationId` unless undefined.
const issueToProof =
  (notificationId: string | undefined) =>
  async (request: Request): Promise<Response> => {
    const body = (await request.json()) as { proofs?: { jwt?: string[] } }
    const [header] = (body.proofs?.jwt?.[0] ?? '').split('.')
    const { jwk } = JSON.parse(atob((header ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as { jwk: unknown }
    return Response.json({
      credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
      ...(notificationId !== undefined && { notification_id: notificationId }),
    })
  }

// Makes the fake issuer advertise a notification endpoint and issue a credential with a notification_id.
function issuing(
  issuer: FakeIssuer,
  notification: (request: Request) => Response | Promise<Response>,
  { withNotificationId = true } = {},
) {
  const metadata = issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
  issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = async (request) =>
    Response.json({
      ...((await (await metadata?.(request))?.json()) as Record<string, unknown>),
      notification_endpoint: NOTIFICATION_ENDPOINT,
    })
  issuer.routes[`${FAKE_ISSUER}/token`] = () =>
    Response.json({ access_token: 'access-token', token_type: 'DPoP', expires_in: 60 })
  issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  issuer.routes[`${FAKE_ISSUER}/credential`] = issueToProof(withNotificationId ? 'notification-1' : undefined)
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
    expect(beyondAssessment(exchange?.findings)).toEqual([
      {
        code: 'issuance.notification_failed',
        severity: 'warning',
        message: expect.stringMatching(/^the issuer was not notified \(credential_accepted\): Notification/),
        spec: 'OpenID4VCI 1.0 §11',
        step: 'notification',
        area: 'issuance',
      },
    ])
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
    const encryption = createCredentialEncryption(recorder)
    const authorizationDetails = createAuthorizationDetailsFetch(encryption.fetch)
    const answers = createAnswerTolerance(authorizationDetails.fetch, recorder)
    const documents = createDocumentReplay(answers.fetch)
    const agent = createAgent({ platform }, documents.fetch)
    await agent.initialize()
    const store = createExchangeStore(agent)
    vi.spyOn(agent.sdJwtVc, 'store').mockRejectedValue(new Error('disk full'))
    try {
      const issuance = createIssuance(agent, {
        recorder,
        store,
        encryption,
        authorizationDetails,
        answers,
        documents,
        receipt: createReceiptVerification(agent),
        checkStatusOnReceipt: async () => new Map(),
        strict: STRICT_OFF,
      })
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

const accepted = () => new Response(null, { status: 204 })
const eventOf = async (request: Request | undefined) => ((await request?.clone().json()) as { event?: string })?.event
const dpopJwk = (request: Request | undefined) => {
  const [header] = (request?.headers.get('dpop') ?? '').split('.')
  return (JSON.parse(atob((header ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as { jwk: unknown }).jwk
}

describe('credential_deleted', () => {
  const notifyIssuer = { notifyIssuer: true }

  let dir: string
  let path: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-notification-test-'))
    path = join(dir, 'wallet.db')
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(path) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  const receive = async () => {
    const [credential] = await wallet.issuance.receivePreAuthorized(
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
    )
    return credential?.id ?? ''
  }

  it('tells the issuer nothing unless asked to: OpenID4VCI defines credential_deleted for a failed issuance', async () => {
    issuing(issuer, accepted)
    const first = await receive()
    await receive()

    expect(await wallet.credentials.delete(first)).toBeUndefined()
    expect(await wallet.credentials.deleteAll()).toEqual([])

    expect(await wallet.credentials.list()).toEqual([])
    expect(await Promise.all(notificationRequests(issuer).map(eventOf))).toEqual([
      'credential_accepted',
      'credential_accepted',
    ])
    expect(await wallet.exchanges.list()).toEqual([])
  })

  it('tells the issuer, with the access token and DPoP key of the issuance, and keeps the log of it', async () => {
    issuing(issuer, accepted)
    const id = await receive()
    // As the CLI does: another process opens the wallet to delete.
    await wallet.close()
    wallet = await openWallet({ platform: issuer.platform(path) })

    const notification = await wallet.credentials.delete(id, notifyIssuer)

    expect(await wallet.credentials.list()).toEqual([])
    const [acceptedRequest, deletedRequest, ...others] = notificationRequests(issuer)
    expect(others).toEqual([])
    expect(await eventOf(acceptedRequest)).toBe('credential_accepted')
    expect(await deletedRequest?.json()).toEqual({ notification_id: 'notification-1', event: 'credential_deleted' })
    expect(deletedRequest?.headers.get('authorization')).toBe('DPoP access-token')
    expect(jwtPayload(deletedRequest?.headers.get('dpop') ?? undefined)).toMatchObject({
      htm: 'POST',
      htu: NOTIFICATION_ENDPOINT,
    })
    const token = issuer.requests.find((request) => request.url === `${FAKE_ISSUER}/token`)
    expect(dpopJwk(deletedRequest)).toEqual(dpopJwk(token))

    const [logged, ...rest] = await wallet.exchanges.list()
    expect(rest).toEqual([])
    expect(notification).toEqual({ credentialId: id, event: 'credential_deleted', exchangeId: logged?.id })
    expect(logged).toMatchObject({
      kind: 'notification',
      status: 'succeeded',
      counterparty: FAKE_ISSUER,
      credentialIds: [id],
    })
    expect(stepNames(logged)).toEqual(['notification'])
    expect(notificationStep(logged)?.messages[0]?.response?.status).toBe(204)
  })

  it('deletes the credential when the issuer refuses the expired access token, and says why', async () => {
    issuing(issuer, async (request) =>
      (await eventOf(request)) === 'credential_deleted'
        ? Response.json(
            { error: 'invalid_token' },
            { status: 401, headers: { 'www-authenticate': 'DPoP error="invalid_token"' } },
          )
        : accepted(),
    )
    const id = await receive()

    const notification = await wallet.credentials.delete(id, notifyIssuer)

    expect(await wallet.credentials.list()).toEqual([])
    expect(notification?.error).toEqual({
      name: 'IssuanceError',
      message: expect.stringMatching(/^Notification \(credential_deleted\) failed: .*\(HTTP 401\)$/),
    })
    const logged = await wallet.exchanges.get(notification?.exchangeId ?? '')
    expect(logged).toMatchObject({ kind: 'notification', status: 'failed', error: notification?.error })
    expect(notificationStep(logged)?.messages[0]?.response).toMatchObject({ status: 401 })
    expect(beyondAssessment(logged?.findings)).toEqual([
      expect.objectContaining({ code: 'issuance.notification_failed', severity: 'warning', area: 'issuance' }),
    ])
  })

  it('deletes the credential when the issuer cannot be reached', async () => {
    let reachable = true
    issuing(issuer, () => {
      if (reachable) return accepted()
      throw new TypeError('fetch failed')
    })
    const id = await receive()
    reachable = false

    const notification = await wallet.credentials.delete(id, notifyIssuer)

    expect(await wallet.credentials.list()).toEqual([])
    expect(notification?.error?.message).toMatch(/^Notification \(credential_deleted\) failed: /)
  })

  it('sends nothing for a credential the issuer gave no notification_id, or one that was imported', async () => {
    issuing(issuer, accepted, { withNotificationId: false })
    const id = await receive()
    const imported = await wallet.credentials.import(await testIssuer.sdJwtVc())

    expect(await wallet.credentials.delete(id, notifyIssuer)).toBeUndefined()
    expect(await wallet.credentials.delete(imported.id, notifyIssuer)).toBeUndefined()

    expect(notificationRequests(issuer)).toEqual([])
    expect(await wallet.exchanges.list()).toEqual([])
  })

  it('deletes everything first, then tells each issuer, keeping those logs', async () => {
    issuing(issuer, accepted)
    const first = await receive()
    const second = await receive()
    await wallet.credentials.import(await testIssuer.sdJwtVc())

    const notifications = await wallet.credentials.deleteAll(notifyIssuer)

    expect(await wallet.credentials.list()).toEqual([])
    expect(notifications.map(({ credentialId, error }) => ({ credentialId, error }))).toEqual(
      expect.arrayContaining([
        { credentialId: first, error: undefined },
        { credentialId: second, error: undefined },
      ]),
    )
    expect(notifications).toHaveLength(2)
    const logged = await wallet.exchanges.list()
    expect(logged.map((exchange) => exchange.kind)).toEqual(['notification', 'notification'])
    expect(logged.map((exchange) => exchange.id).sort()).toEqual(notifications.map((n) => n.exchangeId).sort())
  })
})
