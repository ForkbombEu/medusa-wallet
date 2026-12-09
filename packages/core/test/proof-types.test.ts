import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DEFAULT_REDIRECT_URI, IssuanceError, openWallet, type Wallet, type WalletPlatform } from '../src/index.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

const CALLBACK = `${DEFAULT_REDIRECT_URI}?code=the-code&iss=${encodeURIComponent(FAKE_ISSUER)}`

const decodePart = (part: string | undefined) =>
  JSON.parse(atob((part ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>

interface CredentialRequestBody {
  proofs?: { jwt?: string[]; attestation?: string[] }
}

let testIssuer: TestIssuer

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

// Both platforms attest keys: the Node.js one (Askar) and the browser one (WebCrypto, IndexedDB).
const platforms: [string, (issuer: FakeIssuer, dir: string) => WalletPlatform][] = [
  ['node', (issuer, dir) => issuer.platform(join(dir, 'wallet.db'))],
  [
    'browser',
    (issuer) => {
      const platform = browserPlatform({ indexedDB: new IDBFactory() })
      return { ...platform, dependencies: { ...platform.dependencies, fetch: issuer.fetch } }
    },
  ],
]

describe.each(platforms)('proof types on the %s platform', (_name, platformFor) => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet
  let credentialRequests: CredentialRequestBody[]

  // An issuer whose configuration offers `proofTypes`, each requiring key attestations, and issues to the proven key.
  function offering(proofTypes: string[]) {
    const supported = Object.fromEntries(
      proofTypes.map((type) => [
        type,
        { proof_signing_alg_values_supported: ['ES256'], key_attestations_required: {} },
      ]),
    )
    const metadataUrl = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
    const metadata = issuer.routes[metadataUrl]
    issuer.routes[metadataUrl] = async (request) => {
      const body = (await (await metadata?.(request))?.json()) as {
        credential_configurations_supported: Record<string, Record<string, unknown>>
      }
      const configuration = body.credential_configurations_supported[FAKE_CONFIGURATION] ?? {}
      configuration.proof_types_supported = supported
      return Response.json(body)
    }
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as CredentialRequestBody
      credentialRequests.push(body)
      const [attestation] = body.proofs?.attestation ?? []
      const jwk = attestation
        ? (decodePart(attestation.split('.')[1]).attested_keys as unknown[])[0]
        : decodePart(body.proofs?.jwt?.[0]?.split('.')[0]).jwk
      return Response.json({
        credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
      })
    }
  }

  const resolve = () => wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-proof-types-test-'))
    issuer = new FakeIssuer()
    credentialRequests = []
    wallet = await openWallet({ platform: platformFor(issuer, dir) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('sends a jwt proof with the key attestation in its header by default', async () => {
    offering(['jwt', 'attestation'])

    const [credential] = await wallet.issuance.receivePreAuthorized(await resolve())

    expect(credential).toMatchObject({ format: 'dc+sd-jwt' })
    const [request] = credentialRequests
    expect(Object.keys(request?.proofs ?? {})).toEqual(['jwt'])
    const header = decodePart(request?.proofs?.jwt?.[0]?.split('.')[0])
    expect(header).toMatchObject({ typ: 'openid4vci-proof+jwt', key_attestation: expect.any(String) })
    expect(decodePart(String(header.key_attestation).split('.')[1]).nonce).toBeUndefined()
  })

  it('sends the key attestation with the c_nonce as the attestation proof when asked to', async () => {
    offering(['jwt', 'attestation'])

    const [credential] = await wallet.issuance.receivePreAuthorized(await resolve(), { proofType: 'attestation' })

    expect(await wallet.credentials.list()).toEqual([credential])
    const [request] = credentialRequests
    expect(request?.proofs?.jwt).toBeUndefined()
    expect(request?.proofs?.attestation).toHaveLength(1)
    const [header, payload] = (request?.proofs?.attestation?.[0] ?? '').split('.')
    expect(decodePart(header)).toMatchObject({ alg: 'ES256', typ: 'key-attestation+jwt', x5c: [expect.any(String)] })
    expect(decodePart(payload)).toMatchObject({ nonce: 'nonce-1', attested_keys: [expect.any(Object)] })
    // The exchange log keeps the proof as sent.
    const [exchange] = await wallet.exchanges.list()
    const sent = exchange?.steps
      .flatMap((step) => step.messages)
      .find((message) => message.request.url === `${FAKE_ISSUER}/credential`)
    expect(sent?.request.body).toContain('"attestation"')
  })

  it('sends the attestation proof to a configuration that offers only that', async () => {
    offering(['attestation'])

    await wallet.issuance.receivePreAuthorized(await resolve())

    expect(Object.keys(credentialRequests[0]?.proofs ?? {})).toEqual(['attestation'])
  })

  it('refuses a proof type the configuration does not offer before asking for a token', async () => {
    offering(['jwt'])

    const attempt = wallet.issuance.receivePreAuthorized(await resolve(), { proofType: 'attestation' })

    await expect(attempt).rejects.toThrow(IssuanceError)
    await expect(attempt).rejects.toThrow(`${FAKE_CONFIGURATION} does not offer the attestation proof type`)
    expect(issuer.requests.map((request) => request.url)).not.toContain(`${FAKE_ISSUER}/token`)
    expect(await wallet.credentials.list()).toEqual([])
  })

  it('keeps the proof type of an authorization code flow between its two steps', async () => {
    offering(['jwt', 'attestation'])
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const { session } = await wallet.issuance.startAuthorization(offer, { proofType: 'attestation' })
    // As a frontend keeps it between the two steps.
    const persisted = JSON.parse(JSON.stringify(session)) as typeof session
    await wallet.issuance.completeAuthorization(persisted, CALLBACK)

    expect(session.proofType).toBe('attestation')
    expect(Object.keys(credentialRequests[0]?.proofs ?? {})).toEqual(['attestation'])
  })

  it('refuses a proof type the configuration does not offer before the login', async () => {
    offering(['jwt'])
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    await expect(wallet.issuance.startAuthorization(offer, { proofType: 'attestation' })).rejects.toThrow(
      /does not offer the attestation proof type/,
    )
    expect(issuer.requests.map((request) => request.url)).not.toContain(`${FAKE_ISSUER}/par`)
  })
})
