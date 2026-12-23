import { createPublicKey, type JsonWebKey, verify, X509Certificate } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  DEFAULT_REDIRECT_URI,
  IssuanceError,
  openWallet,
  type SuppliedKeyAttester,
  type Wallet,
  type WalletOptions,
  type WalletPlatform,
} from '../src/index.js'
import { generateKeyAttester } from './support/certificate.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { addWalletProvider, attest, FAKE_WALLET_PROVIDER } from './support/fake-wallet-provider.js'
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
  function offering(proofTypes: string[], required: Record<string, string[]> = {}) {
    const supported = Object.fromEntries(
      proofTypes.map((type) => [
        type,
        { proof_signing_alg_values_supported: ['ES256'], key_attestations_required: required },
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

  it('logs that medusa attested the key when no wallet provider is configured', async () => {
    offering(['jwt'])

    await wallet.issuance.receivePreAuthorized(await resolve())

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.keyAttestations).toEqual([
      {
        credentialConfigurationId: FAKE_CONFIGURATION,
        proofType: 'jwt',
        attester: { type: 'medusa' },
        signedBy: expect.stringContaining('CN=Medusa Test Key Attester'),
        keyStorage: ['iso_18045_moderate'],
        userAuthentication: ['iso_18045_moderate'],
      },
    ])
  })

  describe('with a wallet provider', () => {
    beforeEach(async () => {
      await wallet.close()
      await rm(dir, { recursive: true, force: true })
      wallet = await openWallet({ platform: platformFor(issuer, dir), walletProviderUrl: FAKE_WALLET_PROVIDER })
    })

    it('puts the attestation it gets in the jwt proof, signed by the attested key, and logs who signed it', async () => {
      offering(['jwt', 'attestation'])
      const asked = addWalletProvider(issuer)

      const [credential] = await wallet.issuance.receivePreAuthorized(await resolve())

      expect(await wallet.credentials.list()).toEqual([credential])
      // Only the public key, under its KMS key id; the nonce would turn the proof into an attestation proof.
      expect(asked).toEqual([
        {
          jwkSet: {
            keys: [{ kty: 'EC', crv: 'P-256', x: expect.any(String), y: expect.any(String), kid: expect.any(String) }],
          },
        },
      ])
      expect(Object.keys(credentialRequests[0]?.proofs ?? {})).toEqual(['jwt'])
      const header = decodePart(credentialRequests[0]?.proofs?.jwt?.[0]?.split('.')[0])
      expect(decodePart(String(header.key_attestation).split('.')[1])).toMatchObject({
        attested_keys: asked[0]?.jwkSet.keys,
        key_storage: ['iso_18045_high'],
      })
      expect(header.jwk).toMatchObject({ x: asked[0]?.jwkSet.keys[0]?.x })
      const [exchange] = await wallet.exchanges.list()
      expect(exchange?.keyAttestations).toEqual([
        {
          credentialConfigurationId: FAKE_CONFIGURATION,
          proofType: 'jwt',
          attester: { type: 'wallet_provider', url: FAKE_WALLET_PROVIDER },
          keyStorage: ['iso_18045_high'],
          userAuthentication: ['iso_18045_high'],
        },
      ])
      const step = exchange?.steps.find(({ name }) => name === 'issuance')
      expect(step?.messages.map(({ request }) => request.url)).toContain(FAKE_WALLET_PROVIDER)
    })

    it('sends it the c_nonce for an attestation proof', async () => {
      offering(['jwt', 'attestation'])
      const asked = addWalletProvider(issuer)

      await wallet.issuance.receivePreAuthorized(await resolve(), { proofType: 'attestation' })

      expect(asked).toMatchObject([{ nonce: 'nonce-1' }])
      expect(Object.keys(credentialRequests[0]?.proofs ?? {})).toEqual(['attestation'])
      expect((await wallet.exchanges.list())[0]?.keyAttestations).toMatchObject([{ proofType: 'attestation' }])
    })

    it.each<[string, Parameters<typeof addWalletProvider>[1], string]>([
      ['fails', () => new Response('down', { status: 502 }), 'HTTP 502'],
      [
        'attests another key',
        (request) =>
          Response.json({ keyAttestation: attest(request, { payload: { attested_keys: [{ kty: 'EC' }] } }) }),
        'it attests another key',
      ],
    ])('fails the issuance when the provider %s, never signing in its place', async (_name, answer, reason) => {
      offering(['jwt'])
      addWalletProvider(issuer, answer)

      const attempt = wallet.issuance.receivePreAuthorized(await resolve())

      await expect(attempt).rejects.toBeInstanceOf(IssuanceError)
      await expect(attempt).rejects.toThrow(
        `The wallet provider ${FAKE_WALLET_PROVIDER} gave no usable key attestation: ${reason}`,
      )
      expect(credentialRequests).toEqual([])
      const [exchange] = await wallet.exchanges.list()
      expect(exchange?.status).toBe('failed')
      expect(exchange?.keyAttestations).toBeUndefined()
    })
  })

  describe('with a wallet provider whose attestation is wrong', () => {
    beforeEach(async () => {
      await wallet.close()
      await rm(dir, { recursive: true, force: true })
      // Strict everywhere: what a provider does wrong is no reason to refuse the issuer.
      wallet = await openWallet({
        platform: platformFor(issuer, dir),
        walletProviderUrl: FAKE_WALLET_PROVIDER,
        strict: { enabled: true, areas: ['issuance'] },
      })
    })
    const codes = async () =>
      (await wallet.exchanges.list())[0]?.findings
        .filter(({ code }) => code.startsWith('vci.key_attestation.'))
        .map(({ code, severity, step }) => `${severity} ${step} ${code.slice('vci.key_attestation.'.length)}`)
    const x5c = ['bm90IGEgY2VydGlmaWNhdGU=']

    it.each(['jwt', 'attestation'] as const)('sends it in the %s proof and reports it', async (proofType) => {
      offering(['jwt', 'attestation'], { key_storage: ['iso_18045_basic'] })
      addWalletProvider(issuer, (request) => Response.json({ keyAttestation: attest(request, { header: { x5c } }) }))

      await wallet.issuance.receivePreAuthorized(await resolve(), { proofType })

      expect(credentialRequests).toHaveLength(1)
      expect((await wallet.exchanges.list())[0]?.status).toBe('succeeded')
      expect(await codes()).toEqual([
        'warning issuance x5c_invalid',
        'warning issuance signature_unverified',
        'warning issuance key_storage_not_accepted',
      ])
    })

    // The OpenID4VCI library refuses each of these: the issuer gets it as the provider made it, and says what it thinks.
    const jwk = { kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' }
    it.each<[string, Parameters<typeof attest>[1], string]>([
      ['an x5c that is not DER', { header: { x5c } }, 'x5c_invalid'],
      ['an empty x5c', { header: { x5c: [] } }, 'x5c_invalid'],
      ['an empty kid', { header: { kid: '' } }, 'header_malformed'],
      ['a critical extension', { header: { crit: ['x'], x: 1 } }, 'crit_unsupported'],
      ['b64 without crit', { header: { b64: true } }, 'header_malformed'],
      ['a private key in its jwk', { header: { jwk: { ...jwk, d: 'AA' } } }, 'header_malformed'],
      ['an x5t that is not base64url', { header: { x5t: 'a+b=' } }, 'header_malformed'],
      ['an empty trust_chain entry', { header: { kid: 'k', trust_chain: [''] } }, 'header_malformed'],
      ['an empty jti', { payload: { jti: '' } }, 'claim_malformed'],
      ['a cnf naming two keys', { payload: { cnf: { jwk, jkt: 'AA' } } }, 'claim_malformed'],
      ['a private key in its cnf', { payload: { cnf: { jwk: { ...jwk, d: 'AA' } } } }, 'claim_malformed'],
    ])('sends one with %s as it came, in either proof', async (_name, changes, code) => {
      offering(['jwt', 'attestation'])
      const made: string[] = []
      addWalletProvider(issuer, (request) => {
        made.push(attest(request, changes))
        return Response.json({ keyAttestation: made.at(-1) })
      })

      await wallet.issuance.receivePreAuthorized(await resolve(), { proofType: 'jwt' })
      expect(await codes()).toContain(`warning issuance ${code}`)
      await wallet.issuance.receivePreAuthorized(await resolve(), { proofType: 'attestation' })

      expect(made).toHaveLength(2)
      const [inJwt, alone] = credentialRequests
      const [header = '', payload = '', signature = ''] = (inJwt?.proofs?.jwt?.[0] ?? '').split('.')
      const { key_attestation: sent, jwk: holder } = decodePart(header)
      expect(sent).toBe(made[0])
      // Signed by the holder key over the header that is sent, not the one Credo made.
      const key = createPublicKey({ key: holder as JsonWebKey, format: 'jwk' })
      const input = Buffer.from(`${header}.${payload}`)
      const ecdsa = { key, dsaEncoding: 'ieee-p1363' } as const
      expect(verify('sha256', input, ecdsa, Buffer.from(signature, 'base64url'))).toBe(true)
      expect(alone?.proofs?.attestation).toEqual([made[1]])
    })

    // The first fails for the wrong key; the rest because medusa does not send them.
    it.each<[string, Parameters<typeof attest>[1], string, string]>([
      [
        'another key',
        { payload: { attested_keys: [{ kty: 'EC' }] } },
        'it attests another key',
        'signature_unverified',
      ],
      ['no iat', { payload: { iat: undefined } }, 'it has no iat', 'iat_missing'],
      ['alg none', { header: { alg: 'none' } }, 'it is not signed', 'alg_invalid'],
      ['an x5c of numbers', { header: { x5c: [1] } }, 'its x5c is not an array of strings', 'x5c_invalid'],
      ['jwk and kid', { header: { jwk: { kty: 'EC' }, kid: '1' } }, 'its header has both jwk and kid', 'x5c_missing'],
      ['no level', { payload: { key_storage: [] } }, 'its key_storage is not a non-empty array', 'claim_malformed'],
      ['no URL', { payload: { certification: 'x' } }, 'its certification is not a URL', 'claim_malformed'],
      ['status text', { payload: { status: 'ok' } }, 'its status is not an object', 'claim_malformed'],
    ])('reports what is wrong with one it cannot send: %s', async (_name, changes, reason, code) => {
      offering(['jwt'])
      addWalletProvider(issuer, (request) => Response.json({ keyAttestation: attest(request, changes) }))

      await expect(wallet.issuance.receivePreAuthorized(await resolve())).rejects.toThrow(reason)

      expect(credentialRequests).toEqual([])
      expect(await codes()).toContain(`warning issuance ${code}`)
    })
  })

  it("reports the levels medusa's own attester claims when the issuer accepts others", async () => {
    offering(['jwt'], { key_storage: ['iso_18045_high'], user_authentication: ['iso_18045_moderate'] })

    await wallet.issuance.receivePreAuthorized(await resolve())

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.findings.filter(({ code }) => code.startsWith('vci.key_attestation.'))).toEqual([
      {
        code: 'vci.key_attestation.key_storage_not_accepted',
        severity: 'warning',
        message:
          "medusa's own key attestation claims key_storage iso_18045_moderate, and the issuer accepts only iso_18045_high",
        spec: 'OpenID4VCI 1.0 §12.2.4',
        step: 'issuance',
        area: 'issuance',
      },
    ])
  })

  // Up to three issuances a test, each written to disk by the Node.js platform.
  describe('with a supplied attester', { timeout: 20_000 }, () => {
    const attester = generateKeyAttester()
    let supply: () => Promise<SuppliedKeyAttester>
    let asked: number

    const reopen = async (options: Partial<WalletOptions> = {}) => {
      await wallet.close()
      wallet = await openWallet({ platform, ...options })
    }
    const keyAttester = () => {
      asked += 1
      return supply()
    }
    let platform: WalletPlatform

    beforeEach(async () => {
      supply = async () => attester
      asked = 0
      platform = platformFor(issuer, join(dir, 'supplied'))
      await reopen({ keyAttester })
    })

    const verified = (attestation: string) => {
      const [header, payload, signature] = attestation.split('.')
      const { x5c } = decodePart(header) as { x5c: string[] }
      const { publicKey } = new X509Certificate(Buffer.from(x5c[0] ?? '', 'base64'))
      const key = { key: publicKey, dsaEncoding: 'ieee-p1363' as const }
      const input = Buffer.from(`${header}.${payload}`)
      return { x5c, valid: verify('sha256', input, key, Buffer.from(signature ?? '', 'base64url')) }
    }

    it('signs the attestation proof with it, and logs who signed', async () => {
      offering(['attestation'])

      await wallet.issuance.receivePreAuthorized(await resolve())

      const attestation = credentialRequests[0]?.proofs?.attestation?.[0] ?? ''
      expect(verified(attestation)).toEqual({ x5c: [attester.certificate], valid: true })
      expect(decodePart(attestation.split('.')[0])).toMatchObject({ alg: 'ES256', typ: 'key-attestation+jwt' })
      expect(decodePart(attestation.split('.')[1])).toMatchObject({ nonce: 'nonce-1' })
      const [exchange] = await wallet.exchanges.list()
      expect(exchange?.keyAttestations).toEqual([
        {
          credentialConfigurationId: FAKE_CONFIGURATION,
          proofType: 'attestation',
          attester: { type: 'supplied' },
          signedBy: 'CN=Medusa supplied test attester',
          keyStorage: ['iso_18045_moderate'],
          userAuthentication: ['iso_18045_moderate'],
        },
      ])
      expect(JSON.stringify(exchange)).not.toContain(attester.privateJwk.d)
    })

    it('goes in the header of a jwt proof the holder key signs, without a nonce', async () => {
      offering(['jwt', 'attestation'])

      await wallet.issuance.receivePreAuthorized(await resolve())

      const header = decodePart(credentialRequests[0]?.proofs?.jwt?.[0]?.split('.')[0])
      expect(verified(String(header.key_attestation)).valid).toBe(true)
      const claims = decodePart(String(header.key_attestation).split('.')[1])
      expect(claims.nonce).toBeUndefined()
      expect(claims.attested_keys).toMatchObject([{ x: (header.jwk as { x: string }).x }])
    })

    it('has the levels it claims reported when the issuer accepts others', async () => {
      offering(['jwt'], { key_storage: ['iso_18045_high'], user_authentication: ['iso_18045_moderate'] })

      await wallet.issuance.receivePreAuthorized(await resolve())

      const [exchange] = await wallet.exchanges.list()
      expect(exchange?.findings.filter(({ code }) => code.startsWith('vci.key_attestation.'))).toEqual([
        expect.objectContaining({
          code: 'vci.key_attestation.key_storage_not_accepted',
          severity: 'warning',
          message:
            "the supplied attester's key attestation claims key_storage iso_18045_moderate, and the issuer accepts only iso_18045_high",
        }),
      ])
    })

    it('is asked for only when an attestation is needed, each time, so a rotated key signs at once', async () => {
      offering(['attestation'])
      const offer = await resolve()
      expect(asked).toBe(0)
      await wallet.issuance.receivePreAuthorized(offer)
      const rotated = generateKeyAttester()
      supply = async () => rotated
      await wallet.issuance.receivePreAuthorized(await resolve())

      expect(asked).toBe(2)
      expect(verified(credentialRequests[1]?.proofs?.attestation?.[0] ?? '').x5c).toEqual([rotated.certificate])
    })

    it('leaves the attester of the wallet as it was', async () => {
      offering(['attestation'])
      const signerOf = (request: CredentialRequestBody | undefined) =>
        verified(request?.proofs?.attestation?.[0] ?? '').x5c
      await reopen()
      await wallet.issuance.receivePreAuthorized(await resolve())
      await reopen({ keyAttester })
      await wallet.issuance.receivePreAuthorized(await resolve())
      await reopen()
      await wallet.issuance.receivePreAuthorized(await resolve())

      const [before, supplied, after] = credentialRequests.map(signerOf)
      expect(supplied).toEqual([attester.certificate])
      expect(before).not.toEqual(supplied)
      expect(after).toEqual(before)
    })

    it.each<[string, () => Promise<SuppliedKeyAttester>, string]>([
      ['is missing', () => Promise.reject(new Error('no file')), 'no file'],
      [
        'has the certificate of another key',
        async () => ({ ...attester, certificate: generateKeyAttester().certificate }),
        'its certificate is for another key',
      ],
    ])('fails the issuance when it %s, never signing in its place', async (_name, broken, reason) => {
      offering(['jwt'])
      supply = broken

      const attempt = wallet.issuance.receivePreAuthorized(await resolve())

      await expect(attempt).rejects.toBeInstanceOf(IssuanceError)
      await expect(attempt).rejects.toThrow(`The supplied key attester cannot sign: ${reason}`)
      expect(credentialRequests).toEqual([])
      const [exchange] = await wallet.exchanges.list()
      expect(exchange?.status).toBe('failed')
      expect(exchange?.keyAttestations).toBeUndefined()
    })

    it('does not open with a wallet provider too', async () => {
      const both = { platform: platformFor(issuer, join(dir, 'both')), walletProviderUrl: FAKE_WALLET_PROVIDER }

      await expect(openWallet({ ...both, keyAttester })).rejects.toThrow(
        new TypeError('Give a walletProviderUrl or a keyAttester, not both'),
      )
    })
  })

  it('does not open with a wallet provider that is not https, unless insecure http is allowed', async () => {
    const walletProviderUrl = 'http://localhost:8080/jwk-set'
    const platform = () => platformFor(issuer, join(dir, 'other'))

    await expect(openWallet({ platform: platform(), walletProviderUrl })).rejects.toThrow(
      new TypeError(`Invalid wallet provider: ${walletProviderUrl} is not an https URL`),
    )
    const opened = await openWallet({ platform: platform(), walletProviderUrl, allowInsecureHttp: true })
    await opened.close()
  })
})
