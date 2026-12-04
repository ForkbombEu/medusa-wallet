import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { createAgent } from '../src/agent.js'
import { createExchangeRecorder } from '../src/exchanges/recorder.js'
import type { ExchangeStore } from '../src/exchanges/store.js'
import {
  DEFAULT_REDIRECT_URI,
  type Exchange,
  IssuanceError,
  OfferResolutionError,
  openWallet,
  TxCodeRequiredError,
  type Wallet,
} from '../src/index.js'
import { createIssuance } from '../src/issuance/issuance.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

const CALLBACK = `${DEFAULT_REDIRECT_URI}?code=the-code&iss=${encodeURIComponent(FAKE_ISSUER)}`

const stepNames = (exchange: Exchange | undefined) => exchange?.steps.map((step) => step.name)
const urls = (exchange: Exchange | undefined, step: string) =>
  exchange?.steps.find((candidate) => candidate.name === step)?.messages.map((message) => message.request.url)

let testIssuer: TestIssuer

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

// Issues an SD-JWT VC bound to the key in the proof the wallet sends.
async function issueToProof(request: Request): Promise<Response> {
  const body = (await request.json()) as { proofs?: { jwt?: string[] } }
  const [header] = (body.proofs?.jwt?.[0] ?? '').split('.')
  const { jwk } = JSON.parse(atob((header ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as { jwk: unknown }
  return Response.json({
    credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
  })
}

describe('exchange log', () => {
  let dir: string
  let path: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-exchanges-test-'))
    path = join(dir, 'wallet.db')
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(path) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('records a successful issuance in steps and keeps it apart from the credentials', async () => {
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[`${FAKE_ISSUER}/credential`] = issueToProof
    const offerUri = issuer.offer('pre-authorized_code')

    const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offerUri))

    const [exchange, ...rest] = await wallet.exchanges.list()
    expect(rest).toEqual([])
    expect(exchange).toMatchObject({
      kind: 'issuance',
      status: 'succeeded',
      counterparty: FAKE_ISSUER,
      offer: offerUri,
      credentialIds: [credential?.id],
    })
    expect(exchange?.error).toBeUndefined()
    expect(stepNames(exchange)).toEqual(['offer', 'authorization', 'issuance', 'storage'])
    expect(urls(exchange, 'offer')).toContain(`${FAKE_ISSUER}/.well-known/openid-credential-issuer`)
    expect(urls(exchange, 'authorization')).toEqual([`${FAKE_ISSUER}/token`])
    expect(urls(exchange, 'issuance')).toEqual([`${FAKE_ISSUER}/nonce`, `${FAKE_ISSUER}/credential`])
    const credentialMessage = exchange?.steps[2]?.messages[1]
    expect(credentialMessage?.request.headers).toMatchObject({
      authorization: 'DPoP access-token',
      dpop: expect.any(String),
    })
    expect(credentialMessage?.response?.body).toContain(credential?.raw)
    expect(await wallet.exchanges.get(exchange?.id ?? '')).toEqual(exchange)

    await wallet.exchanges.delete(exchange?.id ?? '')
    expect(await wallet.exchanges.list()).toEqual([])
    expect(await wallet.exchanges.get(exchange?.id ?? '')).toBeUndefined()
    expect(await wallet.credentials.list()).toEqual([credential])
    await wallet.exchanges.delete('no-such-exchange')
  })

  it('keeps a failed issuance with the error and every message so far', async () => {
    const offer = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))
    expect(await wallet.exchanges.list()).toEqual([])

    await expect(wallet.issuance.receivePreAuthorized(offer)).rejects.toBeInstanceOf(IssuanceError)

    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({
      status: 'failed',
      credentialIds: [],
      error: {
        name: 'IssuanceError',
        message: expect.stringMatching(/^Token request failed/),
        detail: { error: 'invalid_grant' },
      },
    })
    expect(exchange?.finishedAt).toBeDefined()
    expect(stepNames(exchange)).toEqual(['offer', 'authorization'])
    expect(exchange?.steps[1]).toMatchObject({
      error: { name: 'IssuanceError' },
      messages: [
        {
          request: { method: 'POST', url: `${FAKE_ISSUER}/token`, body: expect.stringContaining('pre-code') },
          response: { status: 400, body: '{"error":"invalid_grant"}' },
        },
      ],
    })
  })

  it('keeps an offer that failed to resolve', async () => {
    delete issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
    const offerUri = issuer.offer('pre-authorized_code')

    await expect(wallet.issuance.resolveOffer(offerUri)).rejects.toBeInstanceOf(OfferResolutionError)

    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({ status: 'failed', offer: offerUri, error: { name: 'OfferResolutionError' } })
    expect(stepNames(exchange)).toEqual(['offer'])
    expect(exchange?.steps[0]?.messages[0]?.response?.status).toBe(404)
  })

  it('gives each call with a resolved offer its own exchange, starting with the offer step', async () => {
    const offer = await wallet.issuance.resolveOffer(
      issuer.offer('pre-authorized_code').replace('%22pre-code%22', '%22pre-code%22%2C%22tx_code%22%3A%7B%7D'),
    )

    await expect(wallet.issuance.receivePreAuthorized(offer)).rejects.toBeInstanceOf(TxCodeRequiredError)
    await expect(wallet.issuance.receivePreAuthorized(offer, { txCode: '1234' })).rejects.toBeInstanceOf(IssuanceError)

    const [retry, first] = await wallet.exchanges.list()
    expect(first).toMatchObject({ status: 'failed', error: { name: 'TxCodeRequiredError', detail: {} } })
    expect(stepNames(first)).toEqual(['offer'])
    expect(retry?.id).not.toBe(first?.id)
    expect(stepNames(retry)).toEqual(['offer', 'authorization'])
    expect(retry?.steps[0]).toEqual(first?.steps[0])
  })

  it('appends the completion of an authorization code flow to the exchange its start left pending', async () => {
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
    const { session } = await wallet.issuance.startAuthorization(offer)

    const pending = await wallet.exchanges.get(session.exchangeId ?? '')
    expect(pending).toMatchObject({ status: 'pending', counterparty: FAKE_ISSUER })
    expect(pending?.finishedAt).toBeUndefined()
    expect(urls(pending, 'authorization')).toEqual([`${FAKE_ISSUER}/par`])
    expect(pending?.steps[1]?.messages[0]?.request.headers.dpop).toBeDefined()

    // As the CLI does with --start and --complete: another process opens the wallet to complete.
    await wallet.close()
    wallet = await openWallet({ platform: issuer.platform(path) })
    const persisted = JSON.parse(JSON.stringify(session)) as typeof session
    await expect(
      wallet.issuance.completeAuthorization(persisted, 'https://elsewhere.medusa.test/cb?code=1'),
    ).rejects.toThrow(/is not a redirect/)
    expect((await wallet.exchanges.get(session.exchangeId ?? ''))?.status).toBe('pending')
    await expect(wallet.issuance.completeAuthorization(persisted, CALLBACK)).rejects.toThrow(/^Token request failed/)

    const [exchange, ...rest] = await wallet.exchanges.list()
    expect(rest).toEqual([])
    expect(exchange?.id).toBe(session.exchangeId)
    expect(exchange).toMatchObject({ status: 'failed', error: { name: 'IssuanceError' } })
    expect(stepNames(exchange)).toEqual(['offer', 'authorization'])
    expect(urls(exchange, 'authorization')).toEqual([`${FAKE_ISSUER}/par`, `${FAKE_ISSUER}/token`])
    expect(exchange?.steps[1]?.messages[1]?.request.body).toContain('the-code')
  })

  it('records a headless authorization code flow as one exchange', async () => {
    issuer.routes[`${FAKE_ISSUER}/authorize`] = () =>
      new Response(null, { status: 302, headers: { location: CALLBACK } })
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    await expect(wallet.issuance.receiveWithAuthorization(offer)).rejects.toThrow(/^Token request failed/)

    const [exchange, ...rest] = await wallet.exchanges.list()
    expect(rest).toEqual([])
    expect(urls(exchange, 'authorization')).toEqual([
      `${FAKE_ISSUER}/par`,
      expect.stringMatching(/\/authorize\?/),
      `${FAKE_ISSUER}/token`,
    ])
    expect(exchange?.steps[1]?.messages[1]?.response).toMatchObject({ status: 302, headers: { location: CALLBACK } })
  })

  it('lists newest first, filters by kind and deletes all', async () => {
    delete issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
    for (let attempt = 0; attempt < 3; attempt++) {
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')).catch(() => undefined)
    }

    const listed = await wallet.exchanges.list({ kind: 'issuance' })
    expect(listed).toHaveLength(3)
    expect(listed.map((exchange) => exchange.startedAt)).toEqual(
      listed
        .map((exchange) => exchange.startedAt)
        .sort()
        .reverse(),
    )
    expect(await wallet.exchanges.list({ kind: 'verification' })).toEqual([])

    await wallet.exchanges.deleteAll({ kind: 'verification' })
    expect(await wallet.exchanges.list()).toHaveLength(3)
    await wallet.exchanges.deleteAll()
    expect(await wallet.exchanges.list()).toEqual([])
  })
})

describe('exchange log storage failure', () => {
  it('never masks the outcome of the flow', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'medusa-exchanges-test-'))
    const issuer = new FakeIssuer()
    const platform = issuer.platform(join(dir, 'wallet.db'))
    await platform.prepare?.()
    const recorder = createExchangeRecorder(platform.dependencies.fetch)
    const agent = createAgent({ platform }, recorder.fetch)
    await agent.initialize()
    const broken = new Error('storage is down')
    const store = {
      save: async () => {
        throw broken
      },
    } as unknown as ExchangeStore
    try {
      const issuance = createIssuance(agent, { recorder, store })
      const offer = await issuance.resolveOffer(issuer.offer('pre-authorized_code'))
      await expect(issuance.receivePreAuthorized(offer)).rejects.toThrow(/^Token request failed/)

      delete issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
      await expect(issuance.resolveOffer(issuer.offer('pre-authorized_code'))).rejects.toBeInstanceOf(
        OfferResolutionError,
      )
    } finally {
      await agent.shutdown()
      await rm(dir, { recursive: true, force: true })
    }
  })
})
