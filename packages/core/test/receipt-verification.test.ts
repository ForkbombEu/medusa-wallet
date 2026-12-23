import { Kms, SdJwtVcRecord } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { decodeSdJwtVcRecord } from '../src/credentials/decode.js'
import {
  type Credential,
  type Finding,
  IssuanceError,
  StrictModeError,
  UnsupportedCredentialError,
  type WalletOptions,
} from '../src/index.js'
import { FAKE_ISSUER } from './support/fake-issuer.js'
import { MDOC_CLAIMS, PresentationWallet, SD_JWT_CLAIMS } from './support/presentation-wallet.js'
import { PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * Received credentials that do not verify, or are bound to a key the wallet does not hold: kept with
 * `verification: 'failed'` and a finding per rule they break, refused only in strict mode for `issuance` (STANDARDS.md,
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

    expect(credential).toMatchObject({
      verification: 'failed',
      verificationReport: { verified: false, checkedOn: 'receipt', keyHeld: true },
    })
    expect(codes(credential.verificationReport?.findings)).toEqual(['issuance.credential.signature_invalid'])
    expect(credential.verificationReport?.findings[0]).toMatchObject({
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

    expect(credential.verification).toBe('failed')
    expect(codes(credential.verificationReport?.findings)).toEqual([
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

    expect(credential).toMatchObject({ format: 'mso_mdoc', verification: 'failed' })
    expect(credential.verificationReport?.findings).toEqual([
      expect.objectContaining({
        code: 'issuance.credential.issuer_auth',
        severity: 'error',
        message: expect.stringMatching(/^the mdoc fails a check of ISSUER_AUTH: The MSO must be valid at the time/),
        spec: 'ISO/IEC 18013-5 §9.3.1',
      }),
    ])
  })

  it('keeps an mdoc of another doctype than the configuration requested, unverified, with a warning', async () => {
    const holder = await open()
    issue(holder, (key) =>
      testIssuer.mdoc(MDOC_CLAIMS, { holder: key, signedAt: new Date(), docType: 'org.example.not-a-pid' }),
    )

    const credential = await holder.receive('pid-mdoc')

    expect(credential).toMatchObject({ verification: 'failed', verificationReport: { keyHeld: true } })
    expect(credential.verificationReport?.findings).toEqual([
      expect.objectContaining({
        code: 'issuance.credential.doctype_mismatch',
        severity: 'warning',
        message: expect.stringContaining('"org.example.not-a-pid"'),
        spec: 'OpenID4VCI 1.0 §8, Appendix A.2.2',
      }),
    ])
    expect(codes((await onlyExchange(holder))?.findings)).toContain('issuance.credential.doctype_mismatch')
  })

  it('keeps an SD-JWT VC of another vct than the configuration requested, unverified, with a warning', async () => {
    const holder = await open()
    issue(holder, (key) => testIssuer.sdJwtVc(SD_JWT_CLAIMS, key, { vct: 'urn:example:not-a-pid' }))

    const credential = await holder.receive('pid-sd-jwt')

    expect(credential.verification).toBe('failed')
    expect(credential.verificationReport?.findings).toEqual([
      expect.objectContaining({
        code: 'issuance.credential.vct_mismatch',
        severity: 'warning',
        spec: 'OpenID4VCI 1.0 §8, Appendix A.3.2',
      }),
    ])
  })

  it('keeps an SD-JWT VC whose iss its certificate does not name, unverified, with the finding', async () => {
    const holder = await open()
    issue(holder, (key) => testIssuer.sdJwtVc(SD_JWT_CLAIMS, key, { iss: 'https://other.medusa.test' }))

    const credential = await holder.receive('pid-sd-jwt')

    expect(credential).toMatchObject({ verification: 'failed', verificationReport: { keyHeld: true } })
    expect(credential.verificationReport?.findings).toEqual([
      expect.objectContaining({
        code: 'issuance.credential.invalid',
        severity: 'error',
        message: expect.stringMatching(/'iss' claim .* does not match a 'SAN-URI' name/),
      }),
    ])
    expect(codes((await onlyExchange(holder))?.findings)).toContain('issuance.credential.invalid')
  })

  it('leaves a credential that verifies as it was', async () => {
    const holder = await open()

    const credential: Credential = await holder.receive('pid-sd-jwt')

    expect(credential).toMatchObject({
      verification: 'verified',
      verificationReport: { verified: true, checkedOn: 'receipt', keyHeld: true, findings: [] },
    })
  })
})

describe('received credentials bound to a key the wallet does not hold', () => {
  it('keeps an SD-JWT VC, unverified, and never offers it to a verifier that asks for holder binding', async () => {
    const holder = await open()
    // Bound to a key of the issuer's own, not the one the wallet proved possession of.
    issue(holder, () => testIssuer.sdJwtVc(SD_JWT_CLAIMS))
    const credential = await holder.receive('pid-sd-jwt')

    expect(credential).toMatchObject({ verification: 'failed', verificationReport: { keyHeld: false } })
    expect(codes(credential.verificationReport?.findings)).toEqual(['issuance.credential.key_not_held'])

    const { uri } = await holder.request({ dcqlQuery: sdJwtQuery })
    const request = await holder.wallet.presentation.resolveRequest(uri)
    expect(request.matches.pid).toEqual([])
    expect(request.unmatched[0]?.reasons.join()).toMatch(/does not hold/)
  })

  it('keeps an mdoc, unverified', async () => {
    const holder = await open()
    issue(holder, () => testIssuer.mdoc(MDOC_CLAIMS, { signedAt: new Date() }))

    const credential = await holder.receive('pid-mdoc')

    expect(credential).toMatchObject({ verification: 'failed', verificationReport: { keyHeld: false } })
    expect(codes(credential.verificationReport?.findings)).toEqual(['issuance.credential.key_not_held'])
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

  it('keeps a credential of another type than the one requested: the mismatch is a warning', async () => {
    const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })
    issue(holder, (key) =>
      testIssuer.mdoc(MDOC_CLAIMS, { holder: key, signedAt: new Date(), docType: 'org.example.not-a-pid' }),
    )

    const credential = await holder.receive('pid-mdoc')

    expect(codes(credential.verificationReport?.findings)).toEqual(['issuance.credential.doctype_mismatch'])
  })

  it('refuses a credential bound to a key the wallet does not hold', async () => {
    const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })
    issue(holder, () => testIssuer.sdJwtVc(SD_JWT_CLAIMS))

    await expect(holder.receive('pid-sd-jwt')).rejects.toBeInstanceOf(StrictModeError)
    expect(await holder.wallet.credentials.list()).toEqual([])
  })
})

describe('imported credentials', () => {
  /** Receives a credential, bound to a key of the wallet's, and deletes it: what is left is its raw form and the key. */
  async function receivedThenDeleted(holder: PresentationWallet, configuration: 'pid-sd-jwt' | 'pid-mdoc') {
    const { id, raw } = await holder.receive(configuration)
    await holder.wallet.credentials.delete(id)
    return raw
  }

  it('verifies an SD-JWT VC bound to a key the wallet holds, and offers it to a verifier', async () => {
    const holder = await open()
    const raw = await receivedThenDeleted(holder, 'pid-sd-jwt')

    const credential = await holder.wallet.credentials.import(raw)

    expect(credential).toMatchObject({
      verification: 'verified',
      verificationReport: { verified: true, checkedOn: 'import', keyHeld: true, findings: [] },
    })
    expect(await holder.wallet.credentials.get(credential.id)).toEqual(credential)
    const { uri } = await holder.request({ dcqlQuery: sdJwtQuery })
    const request = await holder.wallet.presentation.resolveRequest(uri)
    expect(request.matches.pid?.map(({ credentialId }) => credentialId)).toEqual([credential.id])
  })

  it('verifies an mdoc bound to a key the wallet holds', async () => {
    const holder = await open()
    const raw = await receivedThenDeleted(holder, 'pid-mdoc')

    const credential = await holder.wallet.credentials.import(raw)

    expect(credential).toMatchObject({
      format: 'mso_mdoc',
      verification: 'verified',
      verificationReport: { checkedOn: 'import', keyHeld: true, findings: [] },
    })
  })

  it('stores one whose signature does not verify, with the finding and no exchange', async () => {
    const holder = await open()
    const raw = await receivedThenDeleted(holder, 'pid-sd-jwt')

    const credential = await holder.wallet.credentials.import(withBrokenSignature(raw))

    expect(credential).toMatchObject({
      verification: 'failed',
      verificationReport: { verified: false, checkedOn: 'import', keyHeld: true },
    })
    expect(credential.verificationReport?.findings).toEqual([
      {
        code: 'issuance.credential.signature_invalid',
        severity: 'error',
        message: expect.any(String),
        spec: 'RFC 7515 §5.2',
        area: 'issuance',
      },
    ])
    expect(await holder.wallet.exchanges.list()).toEqual([])
  })

  it('stores one bound to a key the wallet does not hold, and never offers it for holder binding', async () => {
    const holder = await open()

    const credential = await holder.wallet.credentials.import(await testIssuer.sdJwtVc(SD_JWT_CLAIMS))

    expect(credential).toMatchObject({ verification: 'failed', verificationReport: { keyHeld: false } })
    expect(codes(credential.verificationReport?.findings)).toEqual(['issuance.credential.key_not_held'])
    const { uri } = await holder.request({ dcqlQuery: sdJwtQuery })
    const request = await holder.wallet.presentation.resolveRequest(uri)
    expect(request.matches.pid).toEqual([])
  })

  it.each(['pid-sd-jwt', 'pid-mdoc'] as const)(
    'keeps a %s when the key store fails looking for its key, with a finding, strict or not',
    async (configuration) => {
      const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })
      const raw = await receivedThenDeleted(holder, configuration)
      const failing = vi
        .spyOn(Kms.KeyManagementApi.prototype, 'getPublicKey')
        .mockRejectedValue(new Kms.KeyManagementError('the key store is busy'))

      let credential: Credential
      try {
        credential = await holder.wallet.credentials.import(raw)
      } finally {
        failing.mockRestore()
      }

      expect(credential.verificationReport).toMatchObject({
        keyHeld: false,
        findings: [
          {
            code: 'issuance.credential.key_lookup_failed',
            severity: 'warning',
            message: expect.stringContaining('the key store is busy'),
          },
        ],
      })
      expect(await holder.wallet.credentials.list()).toEqual([credential])
      // The key is not lost: importing the credential again finds it.
      await holder.wallet.credentials.delete(credential.id)
      expect(await holder.wallet.credentials.import(raw)).toMatchObject({ verification: 'verified' })
    },
  )

  it('refuses an SD-JWT VC Credo cannot decode, with what is wrong with it', async () => {
    const holder = await open()

    const error = await holder.wallet.credentials
      .import(withExtraDisclosure(await testIssuer.sdJwtVc(SD_JWT_CLAIMS)))
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(UnsupportedCredentialError)
    expect(codes((error as UnsupportedCredentialError).findings)).toContain(
      'issuance.credential.disclosure_unreferenced',
    )
    expect(await holder.wallet.credentials.list()).toEqual([])
  })

  it('refuses one that does not verify in strict mode for issuance, storing nothing', async () => {
    const holder = await open({ strict: { enabled: true, areas: ['issuance'] } })

    const error = await holder.wallet.credentials
      .import(await testIssuer.sdJwtVc(SD_JWT_CLAIMS))
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect(codes((error as StrictModeError).findings)).toEqual(['issuance.credential.key_not_held'])
    expect(await holder.wallet.credentials.list()).toEqual([])
  })

  it('reads a credential stored before medusa recorded verification as not checked', async () => {
    const record = new SdJwtVcRecord({
      credentialInstances: [{ compactSdJwtVc: await testIssuer.sdJwtVc(SD_JWT_CLAIMS) }],
    })

    const credential = decodeSdJwtVcRecord(record)

    expect(credential.verification).toBe('unchecked')
    expect(credential).not.toHaveProperty('verificationReport')
  })
})
