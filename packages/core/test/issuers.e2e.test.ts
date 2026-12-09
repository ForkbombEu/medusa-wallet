import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { browserPlatform } from '@medusa-wallet/browser'
import { nodePlatform } from '@medusa-wallet/node'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  type Credential,
  type IssuanceError,
  openWallet,
  type ProofType,
  type ResolvedOffer,
  type Wallet,
} from '../src/index.js'
import {
  captureWalletUrl,
  createIssuanceSession,
  discoverIssuerCases,
  getSession,
  getSessionEvents,
  getSessionRequests,
  type IssuerCase,
  type SessionOptions,
} from './support/capture-wallet.js'
import { allowsEs256, expectedType, type Flow } from './support/issuer-matrix.js'
import { type NegativeScenario, negativeScenarios } from './support/negative-scenarios.js'
import { representativeCases, type SessionVariant, variantsFor } from './support/session-variants.js'

// Discovered at collection time so each combination is its own test: a new capture-wallet issuer or
// configuration is exercised without touching this file.
const cases: IssuerCase[] = captureWalletUrl ? await discoverIssuerCases() : []
const issuerIds = [...new Set(cases.map((issuerCase) => issuerCase.issuerId))]
const representatives = representativeCases(cases)
const negatives = captureWalletUrl ? negativeScenarios(captureWalletUrl) : []
// Every runnable combination that also offers the attestation proof type, run once more with it.
const attestationCases = cases.filter(
  (issuerCase) => !issuerCase.skipReason && allowsEs256(issuerCase.configuration, 'attestation'),
)

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  let dir: string
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-'))
    wallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'wallet.db'), key: 'e2e' }),
      allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
    })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('publishes at least one combination medusa can run', () => {
    expect(cases.filter((issuerCase) => !issuerCase.skipReason)).not.toEqual([])
  })

  describe.each(issuerIds)('%s', (issuerId) => {
    for (const issuerCase of cases.filter((candidate) => candidate.issuerId === issuerId)) {
      const name = `${issuerCase.configurationId} via ${issuerCase.flow}`
      if (issuerCase.skipReason) {
        it.skip(`${name}: ${issuerCase.skipReason}`, () => {})
        continue
      }
      it(name, () => receivesAndStores(wallet, issuerCase))
    }
  })

  describe('attestation proof type', () => {
    it('is offered by at least one combination', () => {
      expect(attestationCases).not.toEqual([])
    })

    for (const issuerCase of attestationCases) {
      it(`${issuerCase.issuerId} ${issuerCase.configurationId} via ${issuerCase.flow}`, () =>
        receivesAndStores(wallet, issuerCase, {}, { proofType: 'attestation' }))
    }
  })

  describe('session options', () => {
    it('has a representative configuration for each format', () => {
      expect(representatives.map((representative) => representative.configuration.format)).toEqual([
        'dc+sd-jwt',
        'mso_mdoc',
      ])
    })

    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        for (const variant of variantsFor(representative.configuration.format)) {
          it(variant.name, () => receivesVariant(wallet, representative, variant))
        }
      },
    )
  })

  // The browser platform has no proxy here: Node has no CORS, so requests go direct.
  describe('browser platform', () => {
    let browserWallet: Wallet

    beforeEach(async () => {
      browserWallet = await openWallet({
        platform: browserPlatform({ indexedDB: new IDBFactory() }),
        allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
      })
    })
    afterEach(async () => {
      await browserWallet.close()
    })

    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        it('receives and stores the credential', () => receivesAndStores(browserWallet, representative))
        it('tells the issuer when the credential is deleted, if asked to', () =>
          deletesAndNotifies(browserWallet, representative))
        it('receives it encrypted', () => receivesEncrypted(browserWallet, representative))
      },
    )
  })

  // capture-wallet's access tokens live 10 minutes and come with no refresh token: delete right after receiving.
  describe('deleting a received credential', () => {
    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        it('tells the issuer only if asked to, and keeps the log of it', () =>
          deletesAndNotifies(wallet, representative))
      },
    )
  })

  // capture-wallet's issuers advertise credential request and response encryption, optional: medusa encrypts on demand.
  describe('encryption', () => {
    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        for (const flow of ['pre_authorized_code', 'authorization_code'] as const) {
          it(`encrypts the credential request and response via ${flow}`, () =>
            receivesEncrypted(wallet, { ...representative, flow }))
        }
      },
    )
  })

  // capture-wallet grants credential_identifiers when the wallet sends authorization_details (at PAR or the token endpoint).
  describe('credential identifiers', () => {
    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        for (const flow of ['pre_authorized_code', 'authorization_code'] as const) {
          it(`sends authorization_details and requests the credential_identifier via ${flow}`, () =>
            receivesByIdentifier(wallet, { ...representative, flow }))
        }
      },
    )
  })

  describe('misbehaving issuer', () => {
    describe.each(representatives.map((representative) => [representative.configurationId, representative] as const))(
      '%s',
      (_configurationId, representative) => {
        for (const scenario of negatives.filter((candidate) =>
          (candidate.formats as string[]).includes(representative.configuration.format),
        )) {
          it(`refuses ${scenario.name}`, () => refuses(wallet, representative, scenario))
        }
      },
    )
  })
})

async function refuses(wallet: Wallet, issuerCase: IssuerCase, scenario: NegativeScenario): Promise<void> {
  const flow = scenario.flow ?? 'pre_authorized_code'
  const session = await createIssuanceSession({
    issuer_configuration_id: issuerCase.issuerId,
    credential_configuration_id: issuerCase.configurationId,
    flow,
    ...scenario.options,
  })

  const attempt = async () => {
    const offer = await wallet.issuance.resolveOffer(session.deeplink)
    if (scenario.failsAt === 'resolveOffer') return
    if (flow === 'pre_authorized_code') await wallet.issuance.receivePreAuthorized(offer)
    else await wallet.issuance.receiveWithAuthorization(offer)
  }
  const error = await attempt().then(
    () => undefined,
    (thrown: unknown) => thrown,
  )
  expect(error).toBeInstanceOf(scenario.error)
  if (scenario.message) expect((error as Error).message).toMatch(scenario.message)
  if (scenario.response !== undefined) expect((error as IssuanceError).response).toMatchObject(scenario.response)
  expect(await wallet.credentials.list()).toEqual([])
  const [exchange, ...others] = await wallet.exchanges.list()
  expect(others).toEqual([])
  expect(exchange).toMatchObject({
    status: 'failed',
    credentialIds: [],
    error: { name: scenario.error.name, message: (error as Error).message },
  })
  // A by-value offer that does not parse fails before the wallet sends anything.
  if (scenario.failsAt === 'receive') expect(exchange?.steps.flatMap((step) => step.messages)).not.toEqual([])

  if (scenario.options.issuance_response_scenario) {
    const events = await getSessionEvents(session.session_id)
    expect(events.map((event) => event.type)).toContain('issuance_response_scenario_applied')
  }
}

// By default a delete tells the issuer nothing; with notifyIssuer it sends credential_deleted.
async function deletesAndNotifies(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
  const quiet = await receivesAndStores(wallet, issuerCase)
  expect(await wallet.credentials.delete(quiet.credential?.id ?? '')).toBeUndefined()
  expect(await wallet.exchanges.list()).toEqual([])
  const [silent] = (await getSession(quiet.sessionId)).notifications ?? []
  expect(silent?.received.map((report) => report.event)).toEqual(['credential_accepted'])

  const { credential, sessionId } = await receivesAndStores(wallet, issuerCase)

  const notification = await wallet.credentials.delete(credential?.id ?? '', { notifyIssuer: true })

  expect(await wallet.credentials.list()).toEqual([])
  expect(notification).toMatchObject({ credentialId: credential?.id, event: 'credential_deleted' })
  expect(notification?.error).toBeUndefined()
  const [exchange, ...others] = await wallet.exchanges.list()
  expect(others).toEqual([])
  expect(exchange).toMatchObject({
    id: notification?.exchangeId,
    kind: 'notification',
    status: 'succeeded',
    credentialIds: [credential?.id],
  })
  expect(exchange?.steps.map((step) => step.name)).toEqual(['notification'])
  const [reported] = (await getSession(sessionId)).notifications ?? []
  expect(reported?.received.map((report) => report.event)).toEqual(['credential_accepted', 'credential_deleted'])
}

async function receivesVariant(wallet: Wallet, issuerCase: IssuerCase, variant: SessionVariant): Promise<void> {
  const { credential } = await receivesAndStores(wallet, issuerCase, variant.options)
  const claims = variant.claims?.[issuerCase.configuration.format as keyof typeof variant.claims]
  if (claims) expect(credential?.claims).toMatchObject(claims)
}

// What the wallet is asked to send: the proof type and whether to encrypt the credential request and response.
type ReceiveOptions = { proofType?: ProofType; encrypt?: boolean; authorizationDetails?: boolean }

// The pre-authorized flow, or the authorization code flow headless: capture-wallet's authorization server
// approves without a login.
async function receive(
  wallet: Wallet,
  offer: ResolvedOffer,
  flow: Flow,
  options: ReceiveOptions = {},
): Promise<Credential[]> {
  if (flow === 'pre_authorized_code') {
    expect(offer.grants.preAuthorizedCode).toBeDefined()
    return wallet.issuance.receivePreAuthorized(offer, options)
  }
  expect(offer.grants.authorizationCode).toBeDefined()
  return wallet.issuance.receiveWithAuthorization(offer, options)
}

async function receivesAndStores(
  wallet: Wallet,
  issuerCase: IssuerCase,
  options: SessionOptions = {},
  receiveOptions: ReceiveOptions = {},
) {
  const { format } = issuerCase.configuration
  const type = expectedType(issuerCase.configuration)
  const session = await createIssuanceSession({
    issuer_configuration_id: issuerCase.issuerId,
    credential_configuration_id: issuerCase.configurationId,
    flow: issuerCase.flow,
    ...options,
  })
  expect(session.deeplink.startsWith(options.offer_scheme ?? 'openid-credential-offer://')).toBe(true)

  const offer = await wallet.issuance.resolveOffer(session.deeplink)
  expect(offer.credentialIssuer).toBe(issuerCase.credentialIssuer)
  expect(offer.credentialConfigurations).toEqual([{ id: issuerCase.configurationId, format, type }])
  const [credential, ...rest] = await receive(wallet, offer, issuerCase.flow, receiveOptions)

  expect(rest).toEqual([])
  expect(credential).toMatchObject({ format, type })
  expect(await wallet.credentials.list()).toEqual([credential])
  const [exchange, ...others] = await wallet.exchanges.list()
  expect(others).toEqual([])
  expect(exchange).toMatchObject({
    kind: 'issuance',
    status: 'succeeded',
    counterparty: issuerCase.credentialIssuer,
    offer: session.deeplink,
    credentialIds: [credential?.id],
  })
  for (const name of ['offer', 'authorization', 'issuance'] as const) {
    expect(exchange?.steps.find((step) => step.name === name)?.messages, name).not.toEqual([])
  }

  const issued = await getSession(session.session_id)
  expect(issued.status).toBe('credential_issued')
  // What the issuer checked of the proof medusa sent.
  expect(issued.checks).toMatchObject(
    receiveOptions.proofType === 'attestation'
      ? {
          proof_attestation_present: true,
          proof_jwt_present: false,
          key_attestation_verified: true,
          nonce_verified: true,
        }
      : { proof_attestation_present: false, proof_jwt_present: true },
  )
  // The wallet tells the issuer it stored the credential, with the access token of the issuance.
  const notification = exchange?.steps.find((step) => step.name === 'notification')
  if (issuerCase.notificationEndpoint) {
    expect(notification?.error).toBeUndefined()
    expect(notification?.messages.map((message) => message.request.url)).toEqual([issuerCase.notificationEndpoint])
    expect(issued.notifications).toEqual([
      expect.objectContaining({
        credential_configuration_id: issuerCase.configurationId,
        received: [expect.objectContaining({ event: 'credential_accepted', received_count: 1 })],
      }),
    ])
  } else {
    expect(notification).toBeUndefined()
  }
  const issuerStates = (await getSessionEvents(session.session_id))
    .filter((event) => event.type === 'credo_issuance_state_changed')
    .map((event) => event.detail.state)
  expect(issuerStates.at(-1)).toBe('Completed')
  return { credential, exchange, sessionId: session.session_id }
}

// The log keeps the JWEs as sent and received with their plaintext; capture-wallet saw an encrypted request asking for
// an encrypted response, and answered with one.
async function receivesEncrypted(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
  const { credential, exchange, sessionId } = await receivesAndStores(wallet, issuerCase, {}, { encrypt: true })

  const [message, ...more] =
    exchange?.steps
      .find((step) => step.name === 'issuance')
      ?.messages.filter((candidate) => new URL(candidate.request.url).pathname.endsWith('/credential')) ?? []
  expect(more).toEqual([])
  expect(message?.request.headers['content-type']).toBe('application/jwt')
  expect(JSON.parse(message?.request.plaintext ?? '{}')).toMatchObject({
    credential_configuration_id: issuerCase.configurationId,
    credential_response_encryption: { jwk: { kty: 'EC', crv: 'P-256', alg: 'ECDH-ES' }, enc: 'A256GCM' },
  })
  expect(message?.response?.headers['content-type']).toMatch(/^application\/jwt/)
  expect(message?.response?.body?.split('.')).toHaveLength(5)
  expect(JSON.parse(message?.response?.plaintext ?? '{}')).toMatchObject({ credentials: [expect.any(Object)] })
  expect(message?.response?.plaintext).toContain(credential?.raw.split('~')[0])

  const credentialRequests = (await getSessionRequests(sessionId)).filter((request) =>
    request.path.endsWith('/credential'),
  )
  expect(credentialRequests).toMatchObject([
    {
      method: 'POST',
      headers: { 'content-type': 'application/jwt' },
      body: { credential_response_encryption: { enc: 'A256GCM' } },
      response: { status: 200, content_type: expect.stringMatching(/^application\/jwt/) },
    },
  ])
}

// The log shows authorization_details as sent and the identifiers the token response granted; capture-wallet received a
// credential request naming the identifier, not the configuration.
async function receivesByIdentifier(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
  const { exchange, sessionId } = await receivesAndStores(wallet, issuerCase, {}, { authorizationDetails: true })

  const sent = [{ type: 'openid_credential', credential_configuration_id: issuerCase.configurationId }]
  const authorization = exchange?.steps.find((step) => step.name === 'authorization')?.messages ?? []
  const carrier = authorization.find((message) =>
    new URL(message.request.url).pathname.endsWith(issuerCase.flow === 'pre_authorized_code' ? '/token' : '/par'),
  )
  expect(JSON.parse(new URLSearchParams(carrier?.request.body).get('authorization_details') ?? '')).toEqual(sent)
  const token = authorization.find((message) => new URL(message.request.url).pathname.endsWith('/token'))
  const [granted, ...moreGranted] =
    (
      JSON.parse(token?.response?.body ?? '{}') as {
        authorization_details?: Array<{ credential_configuration_id: string; credential_identifiers: string[] }>
      }
    ).authorization_details ?? []
  expect(moreGranted).toEqual([])
  expect(granted).toMatchObject({ type: 'openid_credential', credential_configuration_id: issuerCase.configurationId })
  const [identifier, ...moreIdentifiers] = granted?.credential_identifiers ?? []
  expect(identifier).toEqual(expect.any(String))
  expect(moreIdentifiers).toEqual([])

  const [credentialRequest, ...moreRequests] = (await getSessionRequests(sessionId)).filter((request) =>
    request.path.endsWith('/credential'),
  )
  expect(moreRequests).toEqual([])
  expect(credentialRequest).toMatchObject({ method: 'POST', body: { credential_identifier: identifier } })
  expect(credentialRequest?.body).not.toHaveProperty('credential_configuration_id')
}
