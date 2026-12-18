import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { type Credential, type Finding, IssuanceError, StrictModeError, type WalletOptions } from '../src/index.js'
import { FAKE_ISSUER } from './support/fake-issuer.js'
import { MDOC_CLAIMS, PresentationWallet, SD_JWT_CLAIMS } from './support/presentation-wallet.js'
import { PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * Received credentials that do not verify, or are bound to a key the wallet does not hold: kept with
 * `verified: false` and a finding per rule they break, refused only in strict mode for `issuance` (STANDARDS.md,
 * Received credentials). Against a FakeIssuer that issues what each test crafts.
 */

// Each test opens a wallet and a verifier of its own and receives its credentials, which takes seconds under load.
vi.setConfig({ testTimeout: 30_000 })

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

let current: PresentationWallet | undefined
afterEach(async () => {
  await current?.close()
  current = undefined
})

async function open(options: Omit<WalletOptions, 'platform'> = {}) {
  current = await PresentationWallet.create(testIssuer, options)
  return current
}

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

/** Makes the fake issuer answer each credential request with `craft(holder)`, the key of the wallet's proof. */
function issue(holder: PresentationWallet, craft: (key: Kms.PublicJwk) => Promise<string>) {
  holder.issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
    const body = (await request.json()) as { proofs: { jwt: string[] } }
    const { jwk } = decodeSegment((body.proofs.jwt[0] ?? '').split('.')[0]) as { jwk: unknown }
    return Response.json({ credentials: [{ credential: await craft(Kms.PublicJwk.fromUnknown(jwk)) }] })
  }
}

/** The SD-JWT VC with the last character of its issuer signature changed. */
function withBrokenSignature(compact: string): string {
  const [jwt = '', ...disclosures] = compact.split('~')
  const last = jwt.at(-2) === 'A' ? 'B' : 'A'
  return [`${jwt.slice(0, -2)}${last}${jwt.at(-1)}`, ...disclosures].join('~')
}

/** The SD-JWT VC with one more Disclosure, which no digest of the signed payload references. */
function withExtraDisclosure(compact: string): string {
  const disclosure = Buffer.from(JSON.stringify(['salt-of-medusa', 'nickname', 'Ada'])).toString('base64url')
  return `${compact}${disclosure}~`
}

const codes = (findings: readonly Finding[] | undefined) => findings?.map(({ code }) => code)

async function onlyExchange(holder: PresentationWallet) {
  const [exchange, ...others] = await holder.wallet.exchanges.list()
  expect(others).toEqual([])
  return exchange
}

const sdJwtQuery = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [PID_VCT] } }] }

describe('received credentials that do not verify', () => {
  it('keeps an SD-JWT VC whose issuer signature does not verify, unverified, with the finding', async () => {
    const holder = await open()
    issue(holder, async (key) => withBrokenSignature(await testIssuer.sdJwtVc(SD_JWT_CLAIMS, key)))

    const credential = await holder.receive('pid-sd-jwt')

    expect(credential).toMatchObject({ verified: false, verificationOnReceipt: { verified: false, keyHeld: true } })
    expect(codes(credential.verificationOnReceipt?.findings)).toEqual(['issuance.credential.signature_invalid'])
    expect(credential.verificationOnReceipt?.findings[0]).toMatchObject({
      severity: 'error',
      area: 'issuance',
      step: 'issuance',
      spec: 'RFC 7515 §5.2',
    })
    expect(await holder.wallet.credentials.list()).toEqual([credential])
    const exchange = await onlyExchange(holder)
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential.id] })
    expect(codes(exchange?.findings)).toContain('issuance.credential.signature_invalid')
  })

  it('reports every rule a credential breaks, not only the first', async () => {
    const holder = await open()
    issue(holder, async (key) =>
      withBrokenSignature(await testIssuer.sdJwtVc(SD_JWT_CLAIMS, key, { exp: 1_700_000_100 })),
    )

    const credential = await holder.receive('pid-sd-jwt')

    expect(credential.verified).toBe(false)
    expect(codes(credential.verificationOnReceipt?.findings)).toEqual([
      'issuance.credential.signature_invalid',
      'issuance.credential.expired',
    ])
  })

  it('reports what is wrong with an SD-JWT VC Credo cannot even decode, beside the failure', async () => {
    const holder = await open()
    issue(holder, async (key) =>
      withExtraDisclosure(await testIssuer.sdJwtVc(SD_JWT_CLAIMS, key, { exp: 1_700_000_100 })),
    )

    const error = await holder.receive('pid-sd-jwt').catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(IssuanceError)
    expect(codes((error as IssuanceError).findings)).toEqual(
      expect.arrayContaining(['issuance.credential.disclosure_unreferenced', 'issuance.credential.expired']),
    )
    expect(await holder.wallet.credentials.list()).toEqual([])
    expect(codes((await onlyExchange(holder))?.findings)).toContain('issuance.credential.disclosure_unreferenced')
  })

  it('still offers a credential that does not verify, whose key the wallet holds, to a verifier', async () => {
    const holder = await open()
    issue(holder, async (key) => withBrokenSignature(await testIssuer.sdJwtVc(SD_JWT_CLAIMS, key)))
    const credential = await holder.receive('pid-sd-jwt')

    const { uri } = await holder.request({ dcqlQuery: sdJwtQuery })
    const request = await holder.wallet.presentation.resolveRequest(uri)

    expect(request.matches.pid?.map(({ credentialId }) => credentialId)).toEqual([credential.id])
  })

  it('reports each check an mdoc fails, as @owf/mdoc runs them', async () => {
    const holder = await open()
    // Signed tomorrow: not valid yet.
    const tomorrow = new Date(Date.now() + 24 * 3600 * 1000)
    issue(holder, (key) => testIssuer.mdoc(MDOC_CLAIMS, { holder: key, signedAt: tomorrow }))

    const credential = await holder.receive('pid-mdoc')

    expect(credential).toMatchObject({ format: 'mso_mdoc', verified: false })
    expect(credential.verificationOnReceipt?.findings).toEqual([
      expect.objectContaining({
        code: 'issuance.credential.issuer_auth',
        severity: 'error',
        message: expect.stringMatching(/^the mdoc fails a check of ISSUER_AUTH: The MSO must be valid at the time/),
        spec: 'ISO/IEC 18013-5 §9.3.1',
      }),
    ])
  })

  it('leaves a credential that verifies as it was', async () => {
    const holder = await open()

    const credential: Credential = await holder.receive('pid-sd-jwt')

    expect(credential.verified).toBe(true)
    expect(credential.verificationOnReceipt).toBeUndefined()
  })
})

describe('received credentials bound to a key the wallet does not hold', () => {
  it('keeps an SD-JWT VC, unverified, and never offers it to a verifier that asks for holder binding', async () => {
    const holder = await open()
    // Bound to a key of the issuer's own, not the one the wallet proved possession of.
    issue(holder, () => testIssuer.sdJwtVc(SD_JWT_CLAIMS))
    const credential = await holder.receive('pid-sd-jwt')

    expect(credential).toMatchObject({ verified: false, verificationOnReceipt: { keyHeld: false } })
    expect(codes(credential.verificationOnReceipt?.findings)).toEqual(['issuance.credential.key_not_held'])

    const { uri } = await holder.request({ dcqlQuery: sdJwtQuery })
    const request = await holder.wallet.presentation.resolveRequest(uri)
    expect(request.matches.pid).toEqual([])
    expect(request.unmatched[0]?.reasons.join()).toMatch(/does not hold/)
  })

  it('keeps an mdoc, unverified', async () => {
    const holder = await open()
    issue(holder, () => testIssuer.mdoc(MDOC_CLAIMS, { signedAt: new Date() }))

    const credential = await holder.receive('pid-mdoc')

    expect(credential).toMatchObject({ verified: false, verificationOnReceipt: { keyHeld: false } })
    expect(codes(credential.verificationOnReceipt?.findings)).toEqual(['issuance.credential.key_not_held'])
  })
})

describe('strict mode for issuance', () => {
  it('refuses a credential that does not verify, stores nothing and keeps the finding in the log', async () => {
    const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })
    issue(holder, async (key) => withBrokenSignature(await testIssuer.sdJwtVc(SD_JWT_CLAIMS, key)))

    const error = await holder.receive('pid-sd-jwt').catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect(codes((error as StrictModeError).findings)).toEqual(['issuance.credential.signature_invalid'])
    expect(await holder.wallet.credentials.list()).toEqual([])
    const exchange = await onlyExchange(holder)
    expect(exchange).toMatchObject({ status: 'failed', credentialIds: [] })
    expect(codes(exchange?.findings)).toContain('issuance.credential.signature_invalid')
  })

  it('refuses a credential bound to a key the wallet does not hold', async () => {
    const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })
    issue(holder, () => testIssuer.sdJwtVc(SD_JWT_CLAIMS))

    await expect(holder.receive('pid-sd-jwt')).rejects.toBeInstanceOf(StrictModeError)
    expect(await holder.wallet.credentials.list()).toEqual([])
  })
})
