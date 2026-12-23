import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { nodePlatform } from '@medusa-wallet/node'
import { afterEach, beforeEach, describe, expect, inject, it } from 'vitest'
import {
  type Credential,
  describeIssuerTrust,
  type Exchange,
  type IssuanceError,
  openWallet,
  type ProofType,
  type ResolvedOffer,
  type Wallet,
  type WalletOptions,
} from '../../src/index.js'
import {
  captureWalletUrl,
  createIssuanceSession,
  getSession,
  getSessionEvents,
  getSessionRequests,
  type IssuerCase,
  type SessionOptions,
} from './capture-wallet.js'
import { anchorId, DEFAULT_FEDERATION_TRUST_ANCHORS } from './discovery.js'
import { expectedType, type Flow } from './issuer-matrix.js'
import { type NegativeScenario, negativeScenarios } from './negative-scenarios.js'
import { caseName, casesOfPass, type Pass } from './reduced-matrix.js'
import { type Format, representativeCases, type SessionVariant, variantsFor } from './session-variants.js'

/**
 * What the `issuers-*.e2e.test.ts` files share: the combinations capture-wallet publishes and the flows each
 * test runs against it. Each file is its own Vitest process, so they run in parallel; each test opens its own
 * wallet and creates its own capture-wallet session, so no state crosses files.
 */

/** Whether a wallet may talk plain HTTP: only to a local capture-wallet. */
export const allowInsecureHttp = captureWalletUrl?.startsWith('http://') ?? false

// Discovered by the global setup, once per run, and read at collection time so each combination is its own test: a new
// capture-wallet issuer or configuration is exercised without touching the test files.
const discovery = inject('discovery')
if (captureWalletUrl && !discovery) throw new Error('nothing was discovered: e2e-global-setup.ts did not run')
export const cases: IssuerCase[] = discovery?.cases ?? []
export const federationMembers = discovery?.federationMembers ?? []
export const representatives = representativeCases(cases)
/** The representatives as `[configurationId, representative]` rows, for `describe.each('%s')`. */
export const representativeRows = representatives.map(
  (representative) => [representative.configurationId, representative] as const,
)
export const negatives = captureWalletUrl ? negativeScenarios(captureWalletUrl) : []
export { DEFAULT_FEDERATION_TRUST_ANCHORS }
// Every runnable combination that also offers the attestation proof type, run once more with it.
export const attestationCases = casesOfPass('attestation proof', cases)

const OMITTED = 'omitted from the reduced matrix, runs with E2E_MATRIX=full'
/** Whether this run leaves the combination out of `pass`: its test is then skipped, and says so. */
const isOmitted = (pass: Pass, issuerCase: IssuerCase) =>
  discovery?.omitted[pass].includes(caseName(issuerCase)) ?? false

/** Opens a fresh Node.js wallet in its own temporary directory before each test of the enclosing describe. */
export function useNodeWallet(options: Pick<WalletOptions, 'walletProviderUrl' | 'keyAttester'> = {}): () => Wallet {
  let dir: string
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-'))
    wallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'wallet.db') }),
      allowInsecureHttp,
      federationTrustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS,
      ...options,
    })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  return () => wallet
}

/** One describe per issuer, one test per configuration over `flow`: the per-issuer suite, split by flow across files. */
export function describeIssuerCases(flow: Flow, wallet: () => Wallet): void {
  const flowCases = cases.filter((issuerCase) => issuerCase.flow === flow)
  describe.each([...new Set(flowCases.map((issuerCase) => issuerCase.issuerId))])('%s', (issuerId) => {
    for (const issuerCase of flowCases.filter((candidate) => candidate.issuerId === issuerId)) {
      const name = `${issuerCase.configurationId} via ${issuerCase.flow}`
      const skipReason = issuerCase.skipReason ?? (isOmitted('default proof', issuerCase) ? OMITTED : undefined)
      if (skipReason) {
        it.skip(`${name}: ${skipReason}`, () => {})
        continue
      }
      it(name, () => receivesAndStores(wallet(), issuerCase))
    }
  })
}

/** One test per combination that offers the attestation proof type, sent over `flow`, split by flow across files. */
export function describeAttestationCases(flow: Flow, wallet: () => Wallet): void {
  for (const issuerCase of attestationCases.filter((candidate) => candidate.flow === flow)) {
    const name = caseName(issuerCase)
    if (isOmitted('attestation proof', issuerCase)) {
      it.skip(`${name}: ${OMITTED}`, () => {})
      continue
    }
    it(name, () => receivesAndStores(wallet(), issuerCase, {}, { proofType: 'attestation' }))
  }
}

/** Every session variant of `format` on its representative configuration, split by format across files. */
export function describeSessionVariants(format: Format, wallet: () => Wallet): void {
  describe.each(representativeRows.filter(([, representative]) => representative.configuration.format === format))(
    '%s',
    (_configurationId, representative) => {
      for (const variant of variantsFor(representative.configuration.format)) {
        it(variant.name, () => receivesVariant(wallet(), representative, variant))
      }
    },
  )
}

export async function refuses(wallet: Wallet, issuerCase: IssuerCase, scenario: NegativeScenario): Promise<void> {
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
export async function deletesAndNotifies(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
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

export async function receivesAndStores(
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
  // capture-wallet signs its issuer metadata (x5c) when asked for application/jwt, and serves the same unsigned: medusa
  // verifies it and hands Credo the signed metadata, which Credo verifies again.
  expect(
    offer.findings
      .filter(({ code }) => /^vci\.issuer_metadata\.(signed|unsigned)/.test(code))
      .map(({ code, severity }) => ({ code, severity })),
  ).toEqual([
    { code: 'vci.issuer_metadata.signed', severity: 'info' },
    { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
  ])
  const [credential, ...rest] = await receive(wallet, offer, issuerCase.flow, receiveOptions)

  expect(rest).toEqual([])
  expect(credential).toMatchObject({ format, type })
  expect(credential?.verificationReport?.findings, 'verified on receipt').toEqual([])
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
  for (const name of ['offer', 'federation', 'authorization', 'issuance'] as const) {
    expect(exchange?.steps.find((step) => step.name === name)?.messages, name).not.toEqual([])
  }
  expectIssuerTrust(exchange, issuerCase.credentialIssuer)

  const issued = await getSession(session.session_id)
  expect(issued.status).toBe('credential_issued')
  // What the issuer checked of the proof medusa sent: `attestation` when asked for, or when the configuration offers
  // no other proof type (medusa then sends it unasked, STANDARDS.md).
  const proofTypes = Object.keys(issuerCase.configuration.proof_types_supported ?? {})
  const attestationOnly = proofTypes.length > 0 && proofTypes.every((type) => type === 'attestation')
  expect(issued.checks).toMatchObject(
    receiveOptions.proofType === 'attestation' || attestationOnly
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

// Every capture-wallet issuer names the Credimi federation in its authority_hints; those its anchor lists are trusted
// through it, with the issuer metadata medusa used, and the others are reported outside it, never refused.
function expectIssuerTrust(exchange: Exchange | undefined, credentialIssuer: string): void {
  if (!federationMembers.includes(credentialIssuer)) {
    expect(exchange?.issuerTrust).toMatchObject({ status: 'unknown' })
    return
  }
  expect(exchange?.issuerTrust).toMatchObject({
    status: 'trusted',
    anchor: anchorId,
    chain: [
      { iss: credentialIssuer, sub: credentialIssuer },
      { iss: anchorId, sub: credentialIssuer },
      { iss: anchorId, sub: anchorId },
    ],
    metadata: { matches: true, differences: [] },
  })
  expect(describeIssuerTrust(exchange?.issuerTrust ?? { status: 'invalid', reason: 'none', checkedAt: '' })).toBe(
    `trusted via ${anchorId}`,
  )
}

// The log keeps the JWEs as sent and received with their plaintext; capture-wallet saw an encrypted request asking for
// an encrypted response, and answered with one.
export async function receivesEncrypted(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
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
export async function receivesByIdentifier(wallet: Wallet, issuerCase: IssuerCase): Promise<void> {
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
