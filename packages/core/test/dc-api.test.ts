import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  type Credential,
  NoMatchingCredentialError,
  openWallet,
  PresentationRequestError,
  StrictModeError,
  UnsupportedPresentationRequestError,
  type Wallet,
} from '../src/index.js'
import { isWebOrigin, pickDcApiRequest } from '../src/presentation/dc-api.js'
import { FakeFederation, fakeEntity } from './support/fake-federation.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { FAKE_MDOC_PID_QUERY, FAKE_SD_JWT_PID_QUERY, FAKE_VERIFIER, FakeVerifier } from './support/fake-verifier.js'
import { PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * wallet.dcApi: OpenID4VP over the Digital Credentials API in inspect mode. The FakeVerifier makes the requests a page
 * would pass to navigator.credentials.get; medusa builds the response and sends nothing.
 */

const ORIGIN = 'https://verifier.medusa.test'
const OTHER_ORIGIN = 'https://elsewhere.medusa.test'

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

// Makes the fake issuer issue an SD-JWT VC PID (`pid-sd-jwt`) or an mdoc PID (`pid-mdoc`) bound to the proof's key.
function issuing(issuer: FakeIssuer) {
  issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = () =>
    Response.json({
      credential_issuer: FAKE_ISSUER,
      credential_endpoint: `${FAKE_ISSUER}/credential`,
      nonce_endpoint: `${FAKE_ISSUER}/nonce`,
      credential_configurations_supported: {
        'pid-sd-jwt': {
          format: 'dc+sd-jwt',
          vct: PID_VCT,
          cryptographic_binding_methods_supported: ['jwk'],
          credential_signing_alg_values_supported: ['ES256'],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
        },
        'pid-mdoc': {
          format: 'mso_mdoc',
          doctype: PID_DOCTYPE,
          cryptographic_binding_methods_supported: ['cose_key'],
          credential_signing_alg_values_supported: [-7],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
        },
      },
    })
  issuer.routes[`${FAKE_ISSUER}/token`] = () =>
    Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
  issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
    const body = (await request.json()) as { credential_configuration_id: string; proofs: { jwt: string[] } }
    const { jwk } = decodeSegment((body.proofs.jwt[0] ?? '').split('.')[0]) as { jwk: unknown }
    const holder = Kms.PublicJwk.fromUnknown(jwk)
    const credential =
      body.credential_configuration_id === 'pid-mdoc'
        ? await testIssuer.mdoc({ given_name: 'Ada', family_name: 'Lovelace' }, { holder, signedAt: new Date() })
        : await testIssuer.sdJwtVc({ given_name: 'Ada', family_name: 'Lovelace', birthdate: '1815-12-10' }, holder)
    return Response.json({ credentials: [{ credential }] })
  }
}

// The KB-JWT payload of an SD-JWT VC presentation.
const keyBinding = (presentation: unknown) => decodeSegment(String(presentation).split('~').at(-1)?.split('.')[1])

describe('wallet.dcApi.inspect', () => {
  let dir: string
  let issuer: FakeIssuer
  let verifier: FakeVerifier
  let wallet: Wallet
  let sdJwt: Credential
  let mdoc: Credential

  async function open(strict = false) {
    wallet = await openWallet({
      platform: verifier.platform(join(dir, 'wallet.db')),
      ...(strict && { strict: { enabled: true, areas: ['presentation'] } }),
    })
  }

  async function receive(configuration: 'pid-sd-jwt' | 'pid-mdoc'): Promise<Credential> {
    const offer = issuer
      .offer('pre-authorized_code')
      .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent(configuration))
    const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))
    if (!credential) throw new Error('no credential received')
    return credential
  }

  // What the inspection failed with, and the exchange that logged it.
  async function refused(request: unknown, origin = ORIGIN) {
    const error = await wallet.dcApi.inspect(request, { origin }).catch((caught: unknown) => caught)
    const exchangeId = (error as { exchangeId?: string }).exchangeId
    return { error, exchange: exchangeId ? await wallet.exchanges.get(exchangeId) : undefined }
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-dc-api-test-'))
    issuer = new FakeIssuer()
    issuing(issuer)
    verifier = await FakeVerifier.create({ next: issuer.fetch })
    await open()
    sdJwt = await receive('pid-sd-jwt')
    mdoc = await receive('pid-mdoc')
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('builds the dc_api response of an unsigned request, bound to origin:<origin>, and sends nothing', async () => {
    const request = await verifier.dcApiRequest({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, origin: ORIGIN })

    const inspection = await wallet.dcApi.inspect(request, { origin: ORIGIN })

    expect(inspection.request).toMatchObject({
      protocol: 'openid4vp-v1-unsigned',
      origin: ORIGIN,
      verifier: { clientIdPrefix: 'origin', clientId: `origin:${ORIGIN}`, trust: { status: 'unknown' } },
      responseMode: 'dc_api',
      nonce: request.payload.nonce,
      unmatched: [],
    })
    expect(inspection.request.matches['pid-sd-jwt']?.[0]?.credentialId).toBe(sdJwt.id)
    expect(inspection.audience).toBe(`origin:${ORIGIN}`)
    expect(inspection.presentedCredentialIds).toEqual([sdJwt.id])
    const presentation = (inspection.response.data.vp_token as Record<string, unknown[]>)['pid-sd-jwt']?.[0]
    expect(inspection.response.protocol).toBe('openid4vp-v1-unsigned')
    expect(keyBinding(presentation)).toMatchObject({ aud: `origin:${ORIGIN}`, nonce: request.payload.nonce })
    expect(inspection.vpToken['pid-sd-jwt']?.[0]).toMatchObject({
      format: 'dc+sd-jwt',
      keyBinding: { payload: { aud: `origin:${ORIGIN}` } },
    })
    expect(inspection.findings).toEqual([
      expect.objectContaining({ code: 'vp.dc_api.unencrypted', severity: 'info', area: 'presentation' }),
    ])
    expect(verifier.requests).toEqual([])
    expect(await wallet.exchanges.get(inspection.exchangeId)).toMatchObject({
      kind: 'verification',
      status: 'succeeded',
      counterparty: `origin:${ORIGIN}`,
      credentialIds: [sdJwt.id],
      findings: inspection.findings,
      verification: {
        request: {
          parameters: { protocol: 'openid4vp-v1-unsigned', origin: ORIGIN },
          payload: { nonce: request.payload.nonce },
          resolved: { verifier: { clientId: `origin:${ORIGIN}` } },
        },
        presentation: { choice: inspection.choice, payload: inspection.payload },
      },
    })
    expect(JSON.parse(JSON.stringify(inspection))).toEqual(inspection)
  })

  it('encrypts a signed dc_api.jwt response to the verifier key, an mdoc bound to the origin', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_MDOC_PID_QUERY,
      origin: ORIGIN,
      signed: true,
      responseMode: 'dc_api.jwt',
    })

    const inspection = await wallet.dcApi.inspect(JSON.stringify({ digital: { requests: [request] } }), {
      origin: ORIGIN,
    })

    expect(inspection.request).toMatchObject({
      protocol: 'openid4vp-v1-signed',
      verifier: { clientIdPrefix: 'x509_hash', clientId: verifier.clientId('x509_hash'), signer: { method: 'x5c' } },
      responseMode: 'dc_api.jwt',
      expectedOrigins: [ORIGIN],
    })
    expect(inspection.presentedCredentialIds).toEqual([mdoc.id])
    const jwe = inspection.response.data.response
    expect(typeof jwe).toBe('string')
    expect(inspection.encryption).toMatchObject({ alg: 'ECDH-ES', verifierJwk: { use: 'enc' } })
    const decrypted = await verifier.decrypt(String(jwe))
    expect(decrypted.vp_token).toEqual(inspection.payload.vp_token)
    expect(inspection.vpToken['pid-mdoc']?.[0]).toMatchObject({ format: 'mso_mdoc' })
    // The wallet has no verifier trust anchors: the chain is checked, not against an anchor.
    expect(inspection.findings.map(({ code }) => code)).toEqual(['trust.verifier.anchors_not_configured'])
  })

  it('reports a signed request whose chain the configured anchors do not reach as an error strict mode for trust refuses', async () => {
    const verifierTrustAnchors = [testIssuer.signerCertificate('issuer').toString('base64')]
    await wallet.close()
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')), verifierTrustAnchors })
    const request = await verifier.dcApiRequest({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, origin: ORIGIN, signed: true })

    const inspection = await wallet.dcApi.inspect(request, { origin: ORIGIN })

    expect(inspection.request.verifier.trust).toMatchObject({
      status: 'unknown',
      reason: expect.stringContaining('neither in the x5c nor a verifier trust anchor'),
    })
    expect(inspection.findings.filter(({ area }) => area === 'trust')).toEqual([
      expect.objectContaining({
        code: 'trust.verifier.x5c_chain_incomplete',
        severity: 'error',
        spec: 'OpenID4VP 1.0 §5.9.3',
      }),
    ])

    await wallet.close()
    wallet = await openWallet({
      platform: verifier.platform(join(dir, 'wallet.db')),
      verifierTrustAnchors,
      strict: { enabled: true, areas: ['trust'] },
    })
    const { error } = await refused(request)
    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).errorCode).toBe('invalid_request')
  })

  it('reports a signed request whose expected_origins miss the origin, and inspects it bound to the origin', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: OTHER_ORIGIN,
      signed: true,
    })

    const inspection = await wallet.dcApi.inspect(request, { origin: ORIGIN })

    expect(inspection.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dc_api.origin_not_expected', severity: 'error', step: 'request' }),
    )
    const presentation = (inspection.payload.vp_token as Record<string, unknown[]>)['pid-sd-jwt']?.[0]
    expect(keyBinding(presentation).aud).toBe(`origin:${ORIGIN}`)
  })

  it('refuses it in strict mode, keeping the error response the wallet would return', async () => {
    await wallet.close()
    await open(true)
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: OTHER_ORIGIN,
      signed: true,
    })

    const { error, exchange } = await refused(request)

    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).errorCode).toBe('invalid_request')
    expect(exchange).toMatchObject({
      status: 'failed',
      error: { name: 'StrictModeError', code: 'invalid_request' },
      verification: {
        errorResponse: { error: 'invalid_request', failure: expect.stringMatching(/^not sent/) },
      },
    })
    expect(exchange?.verification?.presentation).toBeUndefined()
  })

  it('ignores client_id in an unsigned request, with a warning', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: ORIGIN,
      parameters: { client_id: 'redirect_uri:https://verifier.medusa.test/response' },
    })

    const inspection = await wallet.dcApi.inspect(request, { origin: ORIGIN })

    expect(inspection.request.verifier.clientId).toBe(`origin:${ORIGIN}`)
    expect(inspection.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dc_api.client_id_ignored', severity: 'warning' }),
    )
  })

  it('reads data alone, and reports the protocol it reads it as, and one that does not fit it', async () => {
    const request = await verifier.dcApiRequest({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, origin: ORIGIN })

    const bare = await wallet.dcApi.inspect(request.data, { origin: ORIGIN })
    const mismatched = await wallet.dcApi.inspect(
      [
        { protocol: 'org-iso-mdoc', data: {} },
        { ...request, protocol: 'openid4vp-v1-signed' },
      ],
      { origin: ORIGIN },
    )

    expect(bare.request.protocol).toBe('openid4vp-v1-unsigned')
    expect(bare.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dc_api.protocol_missing', severity: 'warning' }),
    )
    expect(mismatched.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'vp.dc_api.other_requests', severity: 'info' }),
        expect.objectContaining({ code: 'vp.dc_api.protocol_mismatch', severity: 'error' }),
      ]),
    )
  })

  it('refuses a signed request without expected_origins as invalid_request, with the finding', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: ORIGIN,
      signed: true,
      parameters: { expected_origins: undefined },
    })

    const { error, exchange } = await refused(request)

    expect(error).toBeInstanceOf(PresentationRequestError)
    expect((error as PresentationRequestError).errorCode).toBe('invalid_request')
    expect(exchange?.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dc_api.expected_origins_missing', severity: 'error' }),
    )
    expect(exchange?.verification?.errorResponse).toMatchObject({ error: 'invalid_request' })
  })

  it('refuses a response mode that is not a DC API one, with the finding', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: ORIGIN,
      parameters: { response_mode: 'direct_post', response_uri: 'https://verifier.medusa.test/response' },
    })

    const { error, exchange } = await refused(request)

    expect(error).toBeInstanceOf(PresentationRequestError)
    expect(exchange?.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'vp.dc_api.response_mode', severity: 'error' }),
        expect.objectContaining({ code: 'vp.dc_api.parameter_unused', severity: 'warning' }),
      ]),
    )
    // The error carries them too, as the exchange log keeps them.
    expect((error as PresentationRequestError).findings).toEqual(exchange?.findings)
  })

  describe('a signed request under openid_federation, which Credo cannot verify', () => {
    const CLIENT_ID = `openid_federation:${FAKE_VERIFIER}`

    beforeEach(async () => {
      // No anchor: medusa reads the verifier's metadata from its own Entity Configuration.
      const federation = new FakeFederation(Math.floor(Date.now() / 1000))
      const entity = await fakeEntity(FAKE_VERIFIER)
      federation.configuration(entity, [], { metadata: { openid_credential_verifier: verifier.federationMetadata() } })
      verifier.mount(`${FAKE_VERIFIER}/.well-known/openid-federation`, federation.fetch)
    })

    const federated = (header: Record<string, unknown>) =>
      verifier.dcApiRequest({
        dcqlQuery: FAKE_MDOC_PID_QUERY,
        origin: ORIGIN,
        signed: true,
        clientIdPrefix: 'openid_federation',
        responseMode: 'dc_api.jwt',
        header: { x5c: undefined, ...header },
      })

    // @openid4vc/openid4vp refused it before anything was checked: medusa reports it first, then checks the rest.
    it('reports a Request Object without kid before the library, verifies it with its metadata keys and inspects it', async () => {
      const request = await federated({})
      const inspection = await wallet.dcApi.inspect(JSON.stringify({ digital: { requests: [request] } }), {
        origin: ORIGIN,
      })

      expect(inspection.findings).toContainEqual(
        expect.objectContaining({
          code: 'trust.verifier.federation_kid_missing',
          severity: 'error',
          area: 'trust',
          step: 'request',
          spec: 'OpenID Connect Core 1.0 §10.1, OpenID Federation 1.0 §12.1.1, OpenID4VP 1.0 §5.9.3',
        }),
      )
      expect(inspection.request.verifier).toMatchObject({
        clientIdPrefix: 'openid_federation',
        clientId: CLIENT_ID,
        signer: { method: 'federation', entityId: FAKE_VERIFIER, kid: 'verifier-sig', thumbprint: expect.any(String) },
        trust: { status: 'unknown', reason: 'no OpenID Federation trust anchors configured' },
      })
      // Encrypted to the federation's keys, bound to the origin.
      expect(await verifier.decrypt(String(inspection.response.data.response))).toMatchObject({
        vp_token: inspection.payload.vp_token,
      })
      expect(inspection.audience).toBe(`origin:${ORIGIN}`)
    })

    it('inspects one whose kid names a key of its metadata, verified by medusa', async () => {
      const request = await federated({ kid: 'verifier-sig' })
      const inspection = await wallet.dcApi.inspect(request, { origin: ORIGIN })
      expect(inspection.findings.map(({ code }) => code)).not.toContain('trust.verifier.federation_kid_missing')
      expect(inspection.request.verifier).toMatchObject({
        clientIdPrefix: 'openid_federation',
        signer: { method: 'federation', kid: 'verifier-sig' },
      })
    })
  })

  it('refuses a multi-signed request as invalid_request_object, named', async () => {
    const { error, exchange } = await refused({
      protocol: 'openid4vp-v1-multisigned',
      data: { request: { payload: 'e30', signatures: [{ protected: 'e30', signature: 'AA' }] } },
    })

    expect(error).toBeInstanceOf(UnsupportedPresentationRequestError)
    expect(error).toMatchObject({ feature: 'multisigned_request', errorCode: 'invalid_request_object' })
    expect((error as Error).message).toMatch(/multi-signed Request Object \(JWS JSON Serialization/)
    expect(exchange).toMatchObject({ status: 'failed', error: { name: 'UnsupportedPresentationRequestError' } })
  })

  it('refuses response_type vp_token id_token as SIOPv2, unsupported_response_type', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: ORIGIN,
      parameters: { response_type: 'vp_token id_token' },
    })

    const { error } = await refused(request)

    expect(error).toBeInstanceOf(UnsupportedPresentationRequestError)
    expect(error).toMatchObject({ feature: 'siopv2', errorCode: 'unsupported_response_type' })
  })

  it('checks the rest of a signed request with response_type token before refusing it, naming the value', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      origin: ORIGIN,
      signed: true,
      parameters: { response_type: 'token' },
    })

    const { error, exchange } = await refused(request)

    expect(error).toMatchObject({
      name: 'PresentationRequestError',
      errorCode: 'unsupported_response_type',
      message: 'medusa answers response_type vp_token only, not "token"',
    })
    const codes = (error as PresentationRequestError).findings.map(({ code }) => code)
    // The signature verifies: medusa checked it, since Credo refuses the Request Object.
    expect(codes).toEqual(
      expect.arrayContaining(['vp.request.response_type_unsupported', 'trust.verifier.anchors_not_configured']),
    )
    expect(codes).not.toContain('trust.verifier.signature_invalid')
    expect(exchange?.verification?.request).toMatchObject({
      payload: { response_type: 'token' },
      resolved: { verifier: { clientIdPrefix: 'x509_hash', signer: { method: 'x5c' } } },
      matching: [expect.anything()],
    })
  })

  it('fails as present does when nothing matches, keeping access_denied as the would-be response', async () => {
    const request = await verifier.dcApiRequest({
      dcqlQuery: { credentials: [{ id: 'other', format: 'dc+sd-jwt', meta: { vct_values: ['urn:other'] } }] },
      origin: ORIGIN,
    })

    const { error, exchange } = await refused(request)

    expect(error).toBeInstanceOf(NoMatchingCredentialError)
    expect(exchange?.verification?.errorResponse).toMatchObject({
      error: 'access_denied',
      payload: { error: 'access_denied' },
    })
  })

  it('refuses what is not JSON, and an origin that is not one', async () => {
    const { error } = await refused('{not json')

    expect(error).toBeInstanceOf(PresentationRequestError)
    await expect(wallet.dcApi.inspect({}, { origin: 'https://verifier.medusa.test/path' })).rejects.toBeInstanceOf(
      TypeError,
    )
  })
})

describe('DC API input', () => {
  it('picks the openid4vp request out of what the page passed', () => {
    const request = { protocol: 'openid4vp-v1-unsigned', data: { nonce: 'n' } }
    expect(pickDcApiRequest({ digital: { requests: [request] } })).toMatchObject({ data: { nonce: 'n' } })
    expect(pickDcApiRequest({ requests: [{ protocol: 'org-iso-mdoc', data: {} }, request] })).toMatchObject({
      protocol: 'openid4vp-v1-unsigned',
    })
    expect(pickDcApiRequest({ ...request, data: JSON.stringify(request.data) }).findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dc_api.data_not_object', severity: 'warning' }),
    )
    expect(() => pickDcApiRequest([])).toThrow(PresentationRequestError)
  })

  it('tells a web origin', () => {
    expect(isWebOrigin('https://verifier.example')).toBe(true)
    expect(isWebOrigin('http://localhost:8080')).toBe(true)
    expect(isWebOrigin('https://verifier.example/')).toBe(false)
    expect(isWebOrigin('verifier.example')).toBe(false)
  })
})
