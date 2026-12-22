import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  type Finding,
  OfferResolutionError,
  openWallet,
  type ResolvedOffer,
  StrictModeError,
  type Wallet,
} from '../src/index.js'
import { signedAgainstUnsignedFindings, signedMetadataFindings } from '../src/issuance/assessment-checks.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { MetadataSigner } from './support/metadata-signer.js'

const ISSUER_METADATA = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
const SIGNED_VCT = 'urn:eudi:pid:signed'

type Json = Record<string, unknown>

const codes = (findings: readonly Finding[]) => findings.map((finding) => finding.code)
/** The signed metadata findings, by code and severity, in the order reported. */
const signedFindings = (findings: readonly Finding[]) =>
  findings
    .filter(({ code }) => /^vci\.issuer_metadata\.(signed|unsigned)/.test(code))
    .map(({ code, severity }) => ({ code, severity }))

describe('signed Credential Issuer Metadata', () => {
  let signer: MetadataSigner
  let dir: string
  let issuer: FakeIssuer
  const wallets: Wallet[] = []

  beforeAll(async () => {
    signer = await MetadataSigner.create()
  })
  afterAll(async () => {
    await signer.close()
  })
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-signed-metadata-test-'))
    issuer = new FakeIssuer()
  })
  afterEach(async () => {
    for (const opened of wallets.splice(0)) await opened.close()
    await rm(dir, { recursive: true, force: true })
  })

  async function wallet(options: { strict?: boolean; anchors?: string[] } = {}): Promise<Wallet> {
    const opened = await openWallet({
      platform: issuer.platform(join(dir, `wallet-${wallets.length}.db`)),
      ...(options.strict && { strict: { enabled: true, areas: ['issuance'] } }),
      ...(options.anchors && { trust: { certificates: options.anchors } }),
    })
    wallets.push(opened)
    return opened
  }

  /**
   * Makes the fake issuer serve its metadata signed when asked for `application/jwt` (always, with `unsigned: false`),
   * with `header` and the claims `change` makes to the unsigned metadata plus `iss`, `sub` and `iat`.
   */
  function serveSigned(
    header: Json,
    { change = () => {}, unsigned = true }: { change?: (payload: Json) => void; unsigned?: boolean } = {},
  ) {
    const original = issuer.routes[ISSUER_METADATA]
    if (!original) throw new Error('no issuer metadata route')
    issuer.routes[ISSUER_METADATA] = async (request) => {
      const json = (await (await original(request)).json()) as Json
      if (unsigned && !(request.headers.get('accept') ?? '').includes('application/jwt')) return Response.json(json)
      const payload: Json = {
        ...structuredClone(json),
        iss: FAKE_ISSUER,
        sub: FAKE_ISSUER,
        iat: Math.floor(Date.now() / 1000),
      }
      change(payload)
      return new Response(await signer.sign(header, payload), { headers: { 'content-type': 'application/jwt' } })
    }
  }

  /** Changes the signed metadata's `vct`, so the resolved offer shows which metadata Credo was handed. */
  const signedVct = (payload: Json) => {
    const configurations = payload.credential_configurations_supported as Record<string, Json>
    ;(configurations[FAKE_CONFIGURATION] as Json).vct = SIGNED_VCT
  }

  async function resolve(options: { strict?: boolean; anchors?: string[] } = {}): Promise<ResolvedOffer> {
    return (await wallet(options)).issuance.resolveOffer(issuer.offer('pre-authorized_code'))
  }

  it('verifies a good x5c signature, compares the unsigned metadata, and hands Credo the signed one', async () => {
    serveSigned({ x5c: [signer.certificateBase64] }, { change: signedVct })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_mismatch', severity: 'warning' },
    ])
    expect(offer.findings.find(({ code }) => code === 'vci.issuer_metadata.signed_mismatch')?.message).toContain(
      'credential_configurations_supported',
    )
    expect(offer.credentialConfigurations[0]?.type).toBe(SIGNED_VCT)
    // Signed, then unsigned, both by the assessment; Credo's own request is answered from the first.
    const asked = issuer.requests.filter(({ url }) => url === ISSUER_METADATA).map((r) => r.headers.get('accept'))
    expect(asked).toEqual(['application/jwt, application/json', 'application/json'])
    expect(offer.documents.filter(({ kind }) => kind === 'credential_issuer_metadata')).toEqual([
      expect.objectContaining({ accept: 'application/jwt, application/json', contentType: 'application/jwt' }),
      expect.objectContaining({ accept: 'application/json', contentType: 'application/json' }),
    ])
  })

  it('reports each parameter the signed metadata lacks or changes', async () => {
    serveSigned(
      { x5c: [signer.certificateBase64] },
      {
        change: (payload) => {
          delete payload.notification_endpoint
          payload.nonce_endpoint = `${FAKE_ISSUER}/signed-nonce`
          payload.batch_credential_issuance = { batch_size: 2 }
        },
      },
    )
    issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = wrapUnsigned(
      issuer.routes[ISSUER_METADATA],
      (json) => {
        json.notification_endpoint = `${FAKE_ISSUER}/notification`
      },
    )
    const offer = await resolve()

    expect(
      offer.findings
        .filter(({ code }) => /signed_(mismatch|parameter_missing)/.test(code))
        .map(({ code, severity, message }) => ({ code, severity, message })),
    ).toEqual([
      {
        code: 'vci.issuer_metadata.signed_mismatch',
        severity: 'warning',
        message: `the signed and the unsigned Credential Issuer Metadata differ in nonce_endpoint: ${FAKE_ISSUER}/signed-nonce signed, ${FAKE_ISSUER}/nonce unsigned`,
      },
      {
        code: 'vci.issuer_metadata.signed_parameter_missing',
        severity: 'error',
        message:
          'the unsigned Credential Issuer Metadata has notification_endpoint, which the signed metadata does not carry',
      },
      {
        code: 'vci.issuer_metadata.signed_mismatch',
        severity: 'warning',
        message:
          'the signed Credential Issuer Metadata has batch_credential_issuance, which the unsigned metadata does not carry',
      },
    ])
    expect(codes(offer.findings)).not.toContain('vci.issuer_metadata.signed_rejected')
  })

  it('reports a bad signature, goes on with the unsigned metadata, and strict mode refuses it', async () => {
    serveSigned({ x5c: [signer.otherBase64] }, { change: signedVct })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_signature_invalid', severity: 'error' },
      { code: 'vci.issuer_metadata.signed_mismatch', severity: 'warning' },
      { code: 'vci.issuer_metadata.signed_rejected', severity: 'info' },
    ])
    expect(offer.findings.find(({ code }) => code === 'vci.issuer_metadata.signed_rejected')?.message).toContain(
      'goes on with the unsigned metadata',
    )
    // Credo was handed the unsigned metadata, so it did not throw on the signature.
    expect(offer.credentialConfigurations[0]?.type).toBe('urn:eudi:pid:1')

    const strict = await wallet({ strict: true })
    const error = await strict.issuance
      .receivePreAuthorized(await strict.issuance.resolveOffer(issuer.offer('pre-authorized_code')))
      .catch((caught: unknown) => caught)
    expect(error).toBeInstanceOf(StrictModeError)
    expect(codes((error as StrictModeError).findings)).toEqual(['vci.issuer_metadata.signed_signature_invalid'])
    expect(issuer.requests.some(({ url }) => url === `${FAKE_ISSUER}/token`)).toBe(false)
  })

  it('hands Credo the claims, unverified, when the issuer serves no unsigned metadata', async () => {
    serveSigned({ x5c: [signer.otherBase64] }, { change: signedVct, unsigned: false })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_signature_invalid', severity: 'error' },
      { code: 'vci.issuer_metadata.unsigned_unavailable', severity: 'error' },
      { code: 'vci.issuer_metadata.signed_rejected', severity: 'warning' },
    ])
    expect(offer.findings.find(({ code }) => code === 'vci.issuer_metadata.signed_rejected')?.message).toContain(
      "the signed metadata's claims as JSON, unverified",
    )
    expect(offer.credentialConfigurations[0]?.type).toBe(SIGNED_VCT)
    // Without strict mode the flow goes on to the issuer, and the exchange keeps the findings.
    const holder = wallets[0] as Wallet
    await expect(holder.issuance.receivePreAuthorized(offer)).rejects.toThrow('Token request failed')
    const [exchange] = await holder.exchanges.list()
    expect(codes(exchange?.findings ?? [])).toContain('vci.issuer_metadata.signed_signature_invalid')
  })

  it('goes on with the unsigned metadata when the signed answer is no JWT', async () => {
    const original = issuer.routes[ISSUER_METADATA]
    if (!original) throw new Error('no issuer metadata route')
    issuer.routes[ISSUER_METADATA] = (request) =>
      (request.headers.get('accept') ?? '').includes('application/jwt')
        ? new Response('not a jwt', { headers: { 'content-type': 'application/jwt' } })
        : original(request)
    const offer = await resolve()

    expect(offer.findings.filter(({ code }) => code.startsWith('vci.issuer_metadata.not_json'))).toEqual([
      expect.objectContaining({ severity: 'error', area: 'issuance' }),
    ])
    expect(signedFindings(offer.findings)).toEqual([{ code: 'vci.issuer_metadata.signed_rejected', severity: 'info' }])
    expect(offer.credentialConfigurations[0]?.type).toBe('urn:eudi:pid:1')
  })

  it('reports when nothing names the key, without failing', async () => {
    serveSigned({}, { change: signedVct })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_key_unresolved', severity: 'warning' },
      { code: 'vci.issuer_metadata.signed_mismatch', severity: 'warning' },
      { code: 'vci.issuer_metadata.signed_rejected', severity: 'info' },
    ])
    expect(offer.credentialConfigurations[0]?.type).toBe('urn:eudi:pid:1')
  })

  it.each([
    ['a kid alone', { kid: 'key-1' }, 'names kid key-1'],
    ['a trust_chain', { kid: 'key-1', trust_chain: ['a.b.c'] }, 'trust_chain'],
    ['an unresolvable DID', { kid: 'did:example:123#0' }, 'did:example:123#0 cannot be resolved'],
  ])('reports a key it cannot establish from %s', async (_name, header, reason) => {
    serveSigned(header)
    const offer = await resolve()

    const unresolved = offer.findings.find(({ code }) => code === 'vci.issuer_metadata.signed_key_unresolved')
    expect(unresolved).toMatchObject({ severity: 'warning', area: 'issuance', step: 'offer' })
    expect(unresolved?.message).toContain(reason)
    expect(codes(offer.findings)).toContain('vci.issuer_metadata.signed_rejected')
  })

  it('verifies a jwk or did:jwk signer, the jwk with a warning that nothing vouches for it', async () => {
    serveSigned({ jwk: signer.publicJwk }, { change: signedVct })
    const byJwk = await resolve()
    expect(signedFindings(byJwk.findings).filter(({ code }) => code !== 'vci.issuer_metadata.signed_mismatch')).toEqual(
      [
        { code: 'vci.issuer_metadata.signed', severity: 'info' },
        { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
        { code: 'vci.issuer_metadata.signed_signer_untrusted', severity: 'warning' },
      ],
    )
    expect(byJwk.credentialConfigurations[0]?.type).toBe(SIGNED_VCT)

    issuer = new FakeIssuer()
    serveSigned(
      { kid: '#0' },
      {
        change: (payload) => {
          signedVct(payload)
          payload.iss = signer.did
        },
      },
    )
    const byDid = await resolve()
    expect(codes(byDid.findings)).toContain('vci.issuer_metadata.signed_verified')
    expect(codes(byDid.findings)).not.toContain('vci.issuer_metadata.signed_rejected')
    expect(byDid.credentialConfigurations[0]?.type).toBe(SIGNED_VCT)
  })

  it('rejects a DID signer other than the iss, as Credo does', async () => {
    serveSigned({ kid: `${signer.did}#0` }, { change: signedVct })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_signer_untrusted', severity: 'warning' },
      { code: 'vci.issuer_metadata.signed_mismatch', severity: 'warning' },
      { code: 'vci.issuer_metadata.signed_rejected', severity: 'info' },
    ])
    expect(offer.credentialConfigurations[0]?.type).toBe('urn:eudi:pid:1')
  })

  it('rejects an expired x5c certificate', async () => {
    serveSigned({ x5c: [signer.expiredBase64] })
    const offer = await resolve()

    expect(signedFindings(offer.findings)).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_x5c_invalid', severity: 'error' },
      { code: 'vci.issuer_metadata.signed_rejected', severity: 'info' },
    ])
  })

  it('reports the x5c chain against the issuer trust anchors', async () => {
    serveSigned({ x5c: [signer.certificateBase64] })
    const trusted = await resolve({ anchors: [signer.rootBase64] })
    expect(signedFindings(trusted.findings)).toContainEqual({
      code: 'vci.issuer_metadata.signed_signer_trusted',
      severity: 'info',
    })

    const untrusted = await resolve({ anchors: [signer.otherBase64] })
    expect(signedFindings(untrusted.findings)).toContainEqual({
      code: 'vci.issuer_metadata.signed_signer_untrusted',
      severity: 'warning',
    })
    expect(codes(untrusted.findings)).not.toContain('vci.issuer_metadata.signed_rejected')
  })

  it('reports claims that break §12.2.3 and keeps the findings on an OfferResolutionError', async () => {
    serveSigned(
      { x5c: [signer.certificateBase64], typ: 'JWT' },
      {
        change: (payload) => {
          payload.iss = 42
          payload.exp = Math.floor(Date.now() / 1000) - 60
          delete payload.credential_configurations_supported
        },
        unsigned: false,
      },
    )
    const error = await resolve().catch((caught: unknown) => caught)

    // Credo is handed the claims, which lack credential_configurations_supported: it cannot go on.
    expect(error).toBeInstanceOf(OfferResolutionError)
    const findings = (error as OfferResolutionError).findings
    expect(
      findings.filter(({ code }) => code === 'vci.issuer_metadata.signed_invalid').map(({ message }) => message),
    ).toEqual([
      "the signed metadata's typ is not openidvci-issuer-metadata+jwt (JWT)",
      "the signed metadata's iss is not a string (42)",
      expect.stringMatching(/^the signed metadata expired at /),
    ])
    expect(codes(findings)).toContain('vci.issuer_metadata.signed_rejected')
  })
})

describe('signed metadata checks', () => {
  it('reads the header and claims of a JWT without verifying it', () => {
    const encode = (value: Json) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const jwt = `${encode({ alg: 'HS256', typ: 'openidvci-issuer-metadata+jwt' })}.${encode({ sub: 'https://other', iat: 1.5, exp: 'soon' })}.sig`
    const { findings, jwt: decoded } = signedMetadataFindings(jwt, FAKE_ISSUER)
    expect(decoded?.payload).toEqual({ sub: 'https://other', iat: 1.5, exp: 'soon' })
    expect(findings.map(({ message }) => message)).toEqual([
      'the Credential Issuer Metadata is signed',
      "the signed metadata's alg is not an asymmetric signature algorithm (HS256)",
      `the signed metadata's sub is not the Credential Issuer Identifier ${FAKE_ISSUER} (https://other)`,
      "the signed metadata's iat is not an integer (1.5)",
      "the signed metadata's exp is not an integer (soon)",
    ])
  })

  it('compares members whatever their order, and ignores the JWT claims', () => {
    expect(
      signedAgainstUnsignedFindings(
        { a: { x: 1, y: [1, 2] }, iss: 'i', sub: 's', iat: 1, exp: 2 },
        { a: { y: [1, 2], x: 1 } },
      ),
    ).toEqual([])
    expect(codes(signedAgainstUnsignedFindings({ a: { y: [2, 1] } }, { a: { y: [1, 2] } }))).toEqual([
      'vci.issuer_metadata.signed_mismatch',
    ])
  })
})

/** A route that answers JSON requests with the unsigned metadata `change` makes, and passes the others to `route`. */
function wrapUnsigned(route: FakeIssuer['routes'][string] | undefined, change: (json: Json) => void) {
  if (!route) throw new Error('no route')
  return async (request: Request) => {
    const response = await route(request)
    if ((request.headers.get('accept') ?? '').includes('application/jwt')) return response
    const json = (await response.json()) as Json
    change(json)
    return Response.json(json)
  }
}
