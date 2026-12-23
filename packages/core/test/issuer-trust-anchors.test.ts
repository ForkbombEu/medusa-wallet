import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms, Mdoc, MdocRecord, SdJwtVcRecord, TypedArrayEncoder } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { type Finding, openWallet, type Wallet } from '../src/index.js'
import { issuerAnchorFindings, issuerTrustAnchorProblem, readIssuerTrustAnchors } from '../src/issuance/issuer-x509.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

let testIssuer: TestIssuer
let issuerCertificate: string
let otherCertificate: string

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
  issuerCertificate = testIssuer.signerCertificate('issuer').toString('base64')
  otherCertificate = testIssuer.signerCertificate('status-list').toString('base64')
})
afterAll(async () => {
  await testIssuer.close()
})

const anchorFindings = (findings: readonly Finding[]) =>
  findings.filter((finding) => finding.code.startsWith('trust.issuer.'))

describe('issuer trust anchors', () => {
  let dir: string
  let issuer: FakeIssuer
  const wallets: Wallet[] = []

  async function wallet(certificates?: string[], strict = false): Promise<Wallet> {
    const opened = await openWallet({
      platform: issuer.platform(join(dir, `wallet-${wallets.length}.db`)),
      ...(certificates && { trust: { certificates } }),
      ...(strict && { strict: { enabled: true, areas: ['trust'] } }),
    })
    wallets.push(opened)
    return opened
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-issuer-anchors-test-'))
    issuer = new FakeIssuer()
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    // An SD-JWT VC signed under the test issuer's certificate, bound to the key of the wallet's proof.
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as { proofs?: { jwt?: string[] } }
      const proof = body.proofs?.jwt?.[0] ?? ''
      const { jwk } = JSON.parse(
        TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(proof.split('.')[0] ?? '')),
      )
      const credential = await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk))
      return Response.json({ credentials: [{ credential }] })
    }
  })
  afterEach(async () => {
    for (const opened of wallets.splice(0)) await opened.close()
    await rm(dir, { recursive: true, force: true })
  })

  const receive = async (opened: Wallet) =>
    opened.issuance.receivePreAuthorized(await opened.issuance.resolveOffer(issuer.offer('pre-authorized_code')))

  it('reports nothing without issuer trust anchors, receiving from any issuer', async () => {
    const opened = await wallet()

    expect(await receive(opened)).toHaveLength(1)
    expect(anchorFindings((await opened.exchanges.list())[0]?.findings ?? [])).toEqual([])
  })

  it('reports a credential whose chain reaches an issuer trust anchor as trusted', async () => {
    const opened = await wallet([issuerCertificate])

    expect(await receive(opened)).toHaveLength(1)
    expect(anchorFindings((await opened.exchanges.list())[0]?.findings ?? [])).toEqual([
      expect.objectContaining({
        code: 'trust.issuer.x5c_trusted',
        severity: 'info',
        area: 'trust',
        step: 'issuance',
        message: expect.stringContaining('issuer trust anchor CN=Medusa Test Issuer'),
      }),
    ])
  })

  it('receives a credential whose chain reaches no issuer trust anchor, with a warning, even in strict mode', async () => {
    const opened = await wallet([otherCertificate], true)

    const credentials = await receive(opened)

    expect(credentials).toHaveLength(1)
    expect(await opened.credentials.list()).toHaveLength(1)
    const [exchange] = await opened.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(anchorFindings(exchange?.findings ?? [])).toEqual([
      expect.objectContaining({ code: 'trust.issuer.x5c_untrusted', severity: 'warning', spec: 'medusa policy' }),
    ])
  })

  it('refuses to open with an issuer trust anchor that is not a certificate', async () => {
    await expect(wallet(['not a certificate'])).rejects.toThrow(/Issuer trust anchor 1 is not a PEM or base64 DER/)
  })

  it('names why a setting is not an issuer trust anchor', () => {
    expect(issuerTrustAnchorProblem(issuerCertificate)).toBeUndefined()
    expect(issuerTrustAnchorProblem('not a certificate')).toMatch(/^not a PEM or base64 DER certificate: /)
  })

  it('checks the x5chain of an mdoc and the x5c of an SD-JWT VC', async () => {
    const { credo } = testIssuer
    const issuerSigned = Mdoc.fromBase64Url(await testIssuer.mdoc())
    issuerSigned.deviceKeyId = 'any'
    const decoded = credo.sdJwtVc.fromCompact(await testIssuer.sdJwtVc())
    decoded.kmsKeyId = 'any'
    const mdoc = MdocRecord.fromMdoc(issuerSigned)
    const sdJwtVc = SdJwtVcRecord.fromSdJwtVc(decoded)
    const { context } = credo

    const trusted = await issuerAnchorFindings(context, [mdoc, sdJwtVc], readIssuerTrustAnchors([issuerCertificate]))
    const untrusted = await issuerAnchorFindings(context, [mdoc], readIssuerTrustAnchors([otherCertificate]))

    expect(trusted.map((finding) => finding.code)).toEqual(['trust.issuer.x5c_trusted', 'trust.issuer.x5c_trusted'])
    expect(untrusted.map((finding) => `${finding.code} ${finding.severity}`)).toEqual([
      'trust.issuer.x5c_untrusted warning',
    ])
  })
})
