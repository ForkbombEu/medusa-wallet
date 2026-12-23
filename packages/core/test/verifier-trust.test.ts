import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  describeVerifierTrust,
  type Finding,
  openWallet,
  type ResolvedPresentationRequest,
  StrictModeError,
  verifierTrustAnchorProblem,
  verifierTrustedClientIdProblem,
  type Wallet,
  type WalletOptions,
} from '../src/index.js'
import { type FakeEntity, FakeFederation, fakeEntity } from './support/fake-federation.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import {
  FAKE_ATTESTER,
  FAKE_RESPONSE_URI,
  FAKE_SD_JWT_PID_QUERY,
  FAKE_VERIFIER,
  FAKE_VERIFIER_HOST,
  type FakeRequestOptions,
  FakeVerifier,
} from './support/fake-verifier.js'
import { PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * Verifier trust against the FakeVerifier: the x5c chain of a signed request checked apart from issuers (G3), and the
 * verifier_attestation and openid_federation client id prefixes Credo 0.8.0-alpha refuses, verified by medusa (G5).
 * Everything is a finding of area `trust`; strict mode for `trust` refuses the errors.
 */

const ANCHOR = 'https://anchor.medusa.test'

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

// Makes the fake issuer issue an SD-JWT VC PID bound to the proof's key.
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
      },
    })
  issuer.routes[`${FAKE_ISSUER}/token`] = () =>
    Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
  issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
    const body = (await request.json()) as { proofs: { jwt: string[] } }
    const { jwk } = decodeSegment((body.proofs.jwt[0] ?? '').split('.')[0]) as { jwk: unknown }
    const credential = await testIssuer.sdJwtVc(
      { given_name: 'Ada', family_name: 'Lovelace' },
      Kms.PublicJwk.fromUnknown(jwk),
    )
    return Response.json({ credentials: [{ credential }] })
  }
}

const trustFindings = (request: ResolvedPresentationRequest): Array<Pick<Finding, 'code' | 'severity'>> =>
  request.findings.filter(({ area }) => area === 'trust').map(({ code, severity }) => ({ code, severity }))

describe('verifier trust', () => {
  let dir: string
  let issuer: FakeIssuer
  let verifier: FakeVerifier
  let wallet: Wallet | undefined

  async function open(options: Omit<WalletOptions, 'platform'> = {}) {
    await wallet?.close()
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')), ...options })
    return wallet
  }

  async function resolve(options: Omit<FakeRequestOptions, 'dcqlQuery'> & { dcqlQuery?: Record<string, unknown> }) {
    const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, ...options })
    return (wallet as Wallet).presentation.resolveRequest(uri)
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-verifier-trust-test-'))
    issuer = new FakeIssuer()
    issuing(issuer)
    verifier = await FakeVerifier.create({ next: issuer.fetch })
    const opened = await open()
    const offer = await opened.issuance.resolveOffer(issuer.offer('pre-authorized_code'))
    await opened.issuance.receivePreAuthorized(offer)
  })
  afterEach(async () => {
    await wallet?.close()
    wallet = undefined
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  describe('x5c request signers', () => {
    it('reports a HAIP chain as not checked when no verifier trust anchor is configured', async () => {
      const request = await resolve({})
      expect(trustFindings(request)).toEqual([{ code: 'trust.verifier.anchors_not_configured', severity: 'error' }])
      expect(request.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: 'no verifier trust anchors configured',
      })
    })

    it('trusts a chain issued by a configured anchor, PEM or base64', async () => {
      const der = verifier.rootCertificateBase64
      const pem = `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g)?.join('\n')}\n-----END CERTIFICATE-----\n`
      for (const anchor of [der, pem]) {
        await open({ verifierTrustAnchors: [anchor] })
        const request = await resolve({ clientIdPrefix: 'x509_hash' })
        expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: 'CN=Medusa Test Verifier CA, C=NL' })
        expect(trustFindings(request)).toEqual([{ code: 'trust.verifier.trusted', severity: 'info' }])
      }
    })

    it('refuses to open with a verifier trust anchor that is not a certificate', async () => {
      await wallet?.close()
      wallet = undefined
      await expect(
        openWallet({
          platform: verifier.platform(join(dir, 'wallet.db')),
          verifierTrustAnchors: ['not a certificate'],
        }),
      ).rejects.toThrow(/Verifier trust anchor 1 is not a PEM or base64 DER certificate/)
    })

    it('reports a trust anchor inside the x5c (HAIP), trusted or not', async () => {
      const unanchored = await resolve({ chain: 'includes_root' })
      expect(trustFindings(unanchored)).toEqual([
        { code: 'trust.verifier.x5c_includes_anchor', severity: 'warning' },
        { code: 'trust.verifier.anchors_not_configured', severity: 'error' },
      ])
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const anchored = await resolve({ chain: 'includes_root' })
      expect(anchored.verifier.trust.status).toBe('trusted')
      expect(trustFindings(anchored)).toContainEqual({
        code: 'trust.verifier.x5c_includes_anchor',
        severity: 'warning',
      })
      await open({ verifierTrustAnchors: [testIssuer.signerCertificate('issuer').toString('base64')] })
      const untrusted = await resolve({ chain: 'includes_root' })
      expect(untrusted.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: expect.stringContaining('is not a verifier trust anchor'),
      })
      expect(trustFindings(untrusted)).toContainEqual({ code: 'trust.verifier.untrusted', severity: 'error' })
    })

    it('reports a chain the configured anchors do not reach as an error, refused in strict mode for trust', async () => {
      const otherAnchor = testIssuer.signerCertificate('issuer').toString('base64')
      await open({ verifierTrustAnchors: [otherAnchor] })
      const incomplete = await resolve({ clientIdPrefix: 'x509_hash' })
      expect(incomplete.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: expect.stringContaining('neither in the x5c nor a verifier trust anchor'),
      })
      expect(trustFindings(incomplete)).toEqual([{ code: 'trust.verifier.x5c_chain_incomplete', severity: 'error' }])
      expect(incomplete.findings.find(({ code }) => code === 'trust.verifier.x5c_chain_incomplete')).toMatchObject({
        spec: 'OpenID4VP 1.0 §5.9.3',
        step: 'request',
        area: 'trust',
      })
      // A self-signed leaf no anchor trusts: the HAIP finding stays a warning, the chain no anchor reaches an error.
      const selfSigned = await resolve({ chain: 'self_signed' })
      expect(trustFindings(selfSigned)).toEqual([
        { code: 'trust.verifier.x5c_self_signed_leaf', severity: 'warning' },
        { code: 'trust.verifier.untrusted', severity: 'error' },
      ])
      expect(selfSigned.findings.find(({ code }) => code === 'trust.verifier.untrusted')).toMatchObject({
        spec: 'OpenID4VP 1.0 §5.9.3',
      })
      // Presented all the same: a finding never stops a flow outside strict mode.
      await expect((wallet as Wallet).presentation.present(incomplete)).resolves.toMatchObject({ ok: true })

      await open({ verifierTrustAnchors: [otherAnchor], strict: { enabled: true, areas: ['presentation'] } })
      await expect(resolve({ clientIdPrefix: 'x509_hash' })).resolves.toBeDefined()
      await open({ verifierTrustAnchors: [otherAnchor], strict: { enabled: true, areas: ['trust'] } })
      for (const options of [{ clientIdPrefix: 'x509_hash' as const }, { chain: 'self_signed' as const }]) {
        const refused = await resolve(options).catch((error: unknown) => error)
        expect(refused).toBeInstanceOf(StrictModeError)
        expect(refused).toMatchObject({ errorCode: 'invalid_request' })
      }
    })

    it('trusts a pinned leaf with a warning, not as an anchor inside the x5c, and strict mode for trust answers it', async () => {
      await open({ verifierTrustAnchors: [verifier.certificateBase64] })
      const pinned = await resolve({ clientIdPrefix: 'x509_hash' })
      expect(pinned.verifier.trust).toMatchObject({ status: 'trusted', anchor: 'CN=Medusa Test Verifier, C=NL' })
      expect(trustFindings(pinned)).toEqual([
        { code: 'trust.verifier.x5c_leaf_is_anchor', severity: 'warning' },
        { code: 'trust.verifier.trusted', severity: 'info' },
      ])
      expect(pinned.findings.find(({ code }) => code === 'trust.verifier.x5c_leaf_is_anchor')).toMatchObject({
        message: expect.stringContaining(
          '(direct trust, medusa policy): no chain to a CA was checked; a trusted client id is the standard alternative',
        ),
        spec: 'medusa policy',
        step: 'request',
        area: 'trust',
      })

      await open({ verifierTrustAnchors: [verifier.certificateBase64], strict: { enabled: true, areas: ['trust'] } })
      await expect(resolve({ clientIdPrefix: 'x509_hash' })).resolves.toMatchObject({
        verifier: { trust: { status: 'trusted' } },
      })

      // A CA inside the x5c that is an anchor stays the HAIP warning, the leaf pinned or not.
      await open({ verifierTrustAnchors: [verifier.certificateBase64, verifier.rootCertificateBase64] })
      const withRoot = await resolve({ chain: 'includes_root' })
      expect(trustFindings(withRoot)).toContainEqual({
        code: 'trust.verifier.x5c_includes_anchor',
        severity: 'warning',
      })
      expect(trustFindings(withRoot)).not.toContainEqual({
        code: 'trust.verifier.x5c_leaf_is_anchor',
        severity: 'warning',
      })
    })

    it('reports a self-signed leaf (HAIP)', async () => {
      const request = await resolve({ chain: 'self_signed' })
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier.x5c_self_signed_leaf',
        severity: 'warning',
      })
      expect(request.findings.find(({ code }) => code === 'trust.verifier.x5c_self_signed_leaf')).toMatchObject({
        spec: 'OpenID4VC HAIP 1.0 §5',
        step: 'request',
      })
    })

    it('resolves a request signed by an expired or broken chain, reporting it, and refuses it in strict mode for trust', async () => {
      const expired = await resolve({ chain: 'expired' })
      expect(expired.verifier.trust).toMatchObject({ status: 'invalid', reason: expect.stringContaining('expired at') })
      expect(trustFindings(expired)).toContainEqual({ code: 'trust.verifier.x5c_expired', severity: 'error' })
      const broken = await resolve({ chain: 'broken' })
      expect(broken.verifier.trust.status).toBe('invalid')
      expect(trustFindings(broken)).toContainEqual({ code: 'trust.verifier.x5c_chain_broken', severity: 'error' })
      // Presented all the same: a finding never stops a flow outside strict mode.
      await expect((wallet as Wallet).presentation.present(expired)).resolves.toMatchObject({ ok: true })

      await open({ strict: { enabled: true, areas: ['presentation'] } })
      await expect(resolve({ chain: 'expired' })).resolves.toBeDefined()
      await open({ strict: { enabled: true, areas: ['trust'] } })
      const refused = await resolve({ chain: 'expired' }).catch((error: unknown) => error)
      expect(refused).toBeInstanceOf(StrictModeError)
      // §8.5: a Client Identifier Prefix's requirements violated, not a client_metadata conflict (invalid_client).
      expect(refused).toMatchObject({ errorCode: 'invalid_request' })
    })
  })

  describe('verifier_attestation', () => {
    it('verifies the request with the attestation key and trusts its issuer through a verifier anchor', async () => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', responseMode: 'direct_post.jwt' })

      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'verifier_attestation',
        clientId: `verifier_attestation:${FAKE_VERIFIER_HOST}`,
        signer: {
          method: 'verifier_attestation',
          alg: 'ES256',
          attestation: {
            iss: FAKE_ATTESTER,
            sub: FAKE_VERIFIER_HOST,
            redirectUris: [FAKE_RESPONSE_URI],
            chain: [expect.objectContaining({ subject: 'CN=Medusa Test Attester, C=NL' })],
          },
        },
        trust: { status: 'trusted', anchor: 'CN=Medusa Test Verifier CA, C=NL' },
      })
      expect(trustFindings(request)).toEqual([{ code: 'trust.verifier_attestation.trusted', severity: 'info' }])

      const result = await (wallet as Wallet).presentation.present(request)
      expect(result.ok).toBe(true)
      const [received] = verifier.responses
      expect(received?.encrypted).toBe(true)
      const vpToken = received?.payload.vp_token as Record<string, string[]>
      const kbJwt = String(vpToken['pid-sd-jwt']?.[0]).split('~').at(-1)
      expect(decodeSegment(kbJwt?.split('.')[1]).aud).toBe(`verifier_attestation:${FAKE_VERIFIER_HOST}`)
    })

    it('reports an attestation issuer not checked, with no verifier anchor configured, as an error strict mode refuses', async () => {
      const request = await resolve({ clientIdPrefix: 'verifier_attestation' })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier_attestation.anchors_not_configured', severity: 'info' },
        { code: 'trust.verifier_attestation.issuer_not_checked', severity: 'error' },
      ])
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({ strict: { enabled: true, areas: ['trust'] } })
      const refused = await resolve({ clientIdPrefix: 'verifier_attestation' }).catch((error: unknown) => error)
      expect(refused).toBeInstanceOf(StrictModeError)
      expect(refused).toMatchObject({ errorCode: 'invalid_request' })
    })

    it.each<[string, NonNullable<FakeRequestOptions['attestation']>, string]>([
      ['a typ other than verifier-attestation+jwt', { header: { typ: 'JWT' } }, 'typ'],
      ['a sub other than the client id', { claims: { sub: 'someone.else.test' } }, 'sub_mismatch'],
      ['no exp', { claims: { exp: undefined } }, 'exp_missing'],
      ['an exp past the clock skew', { claims: { exp: Math.floor(Date.now() / 1000) - 120 } }, 'expired'],
      ['an nbf in the future', { claims: { nbf: Math.floor(Date.now() / 1000) + 3600 } }, 'not_yet_valid'],
      ['a signature by another key than its x5c', { forgedSignature: true }, 'signature_invalid'],
      ['no x5c or jwk to verify it with', { header: { x5c: undefined } }, 'unverifiable'],
    ])('reports an attestation with %s, and resolves', async (_case, attestation, code) => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
      expect(trustFindings(request)).toContainEqual({ code: `trust.verifier_attestation.${code}`, severity: 'error' })
    })

    it('verifies an attestation that names its key by kid alone with the keys configured for its issuer', async () => {
      const kid = 'attester-1'
      const unrelated = { ...verifier.signingPublicJwk, kid: 'unrelated' }
      const keys = [unrelated, { ...verifier.attesterPublicJwk, kid }]
      await open({
        verifierAttesters: [{ issuer: FAKE_ATTESTER, jwks: { keys } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      const request = await resolve({
        clientIdPrefix: 'verifier_attestation',
        attestation: { header: { x5c: undefined, kid } },
      })
      expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: FAKE_ATTESTER })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
        { code: 'trust.verifier_attestation.trusted', severity: 'info' },
      ])
      expect(
        request.findings.find(({ code }) => code === 'trust.verifier_attestation.key_not_in_header'),
      ).toMatchObject({
        message: expect.stringContaining(`kid ${kid}`),
        spec: 'OpenID4VP 1.0 §12',
      })
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      // A configured issuer wins over the x5c: its keys decide, whatever the chain.
      const withChain = await resolve({ clientIdPrefix: 'verifier_attestation' })
      expect(withChain.verifier.trust).toMatchObject({ status: 'trusted', anchor: FAKE_ATTESTER })
    })

    it('reports an attestation no key configured for its issuer verifies as an error', async () => {
      const keys = [{ ...verifier.signingPublicJwk, kid: 'attester-1' }]
      await open({ verifierAttesters: [{ issuer: FAKE_ATTESTER, jwks: { keys } }] })
      const request = await resolve({
        clientIdPrefix: 'verifier_attestation',
        attestation: { header: { x5c: undefined } },
      })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
        { code: 'trust.verifier_attestation.signature_invalid', severity: 'error' },
      ])
      expect(request.verifier.trust).toMatchObject({
        status: 'invalid',
        reason: `the Verifier Attestation signature does not verify with any key configured for its issuer ${FAKE_ATTESTER}`,
      })
    })

    it('reports an attestation whose header names no key, no key configured for its issuer and none fetched, as unverifiable', async () => {
      const request = await resolve({
        clientIdPrefix: 'verifier_attestation',
        attestation: { header: { x5c: undefined } },
      })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
        { code: 'trust.verifier_attestation.key_fetch_failed', severity: 'info' },
        { code: 'trust.verifier_attestation.unverifiable', severity: 'error' },
      ])
      expect(request.findings.find(({ code }) => code.endsWith('.key_fetch_failed'))).toMatchObject({
        message: `the keys of the Verifier Attestation issuer ${FAKE_ATTESTER} could not be fetched from ${FAKE_ATTESTER}/jwks.json: HTTP 404`,
        spec: 'medusa policy',
      })
      expect(request.verifier.trust).toMatchObject({ status: 'unknown' })
      expect(request.verifier.signer?.attestation?.attesterKey).toBeUndefined()
    })

    describe('with no key configured for its issuer, the keys the attester publishes', () => {
      const kid = 'attester-1'
      const serveKeys = (keys: unknown[], at = `${FAKE_ATTESTER}/jwks.json`) => {
        verifier.routes[at] = () => Response.json({ keys })
      }

      it('verify an attestation that names its key by kid alone, with a warning, and never trust its issuer', async () => {
        serveKeys([
          { ...verifier.signingPublicJwk, kid: 'unrelated' },
          { ...verifier.attesterPublicJwk, kid },
        ])
        const request = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: undefined, kid } },
        })
        expect(trustFindings(request)).toEqual([
          { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
          { code: 'trust.verifier_attestation.key_from_attester', severity: 'warning' },
          { code: 'trust.verifier_attestation.issuer_untrusted', severity: 'error' },
        ])
        expect(request.findings.find(({ code }) => code.endsWith('.key_from_attester'))).toMatchObject({
          message: `the Verifier Attestation is signed by the key ${kid} its issuer publishes at ${FAKE_ATTESTER}/jwks.json: the attester's own key, not one configured as trusted`,
          spec: 'medusa policy',
        })
        expect(request.verifier.trust).toMatchObject({ status: 'unknown' })
        expect(request.verifier.signer?.attestation?.attesterKey).toEqual({
          source: 'fetched',
          kid,
          thumbprint: expect.any(String),
          url: `${FAKE_ATTESTER}/jwks.json`,
        })

        await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })
        // The exchange log keeps the fetch, in the request step.
        const [exchange] = await (wallet as Wallet).exchanges.list({ kind: 'verification' })
        const urls = exchange?.steps
          .filter(({ name }) => name === 'request')
          .flatMap(({ messages }) => messages.map(({ request: sent }) => sent.url))
        expect(urls).toContain(`${FAKE_ATTESTER}/jwks.json`)

        // A fetched key never makes the attester trusted: strict mode for trust refuses it.
        await open({ strict: { enabled: true, areas: ['trust'] } })
        const refused = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: undefined, kid } },
        }).catch((error: unknown) => error)
        expect(refused).toBeInstanceOf(StrictModeError)
      })

      it('report an attestation none of them verifies as signature_invalid', async () => {
        serveKeys([{ ...verifier.signingPublicJwk, kid }])
        const request = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: undefined, kid } },
        })
        expect(trustFindings(request)).toEqual([
          { code: 'trust.verifier_attestation.key_not_in_header', severity: 'info' },
          { code: 'trust.verifier_attestation.signature_invalid', severity: 'error' },
        ])
        expect(request.verifier.trust).toMatchObject({
          status: 'invalid',
          reason: `the Verifier Attestation signature does not verify with any key its issuer ${FAKE_ATTESTER} publishes at ${FAKE_ATTESTER}/jwks.json`,
        })
      })

      it('are fetched over plain http only when insecure http is allowed', async () => {
        const iss = 'http://attester.medusa.test'
        serveKeys([{ ...verifier.attesterPublicJwk, kid }], `${iss}/jwks.json`)
        const attestation = { header: { x5c: undefined, kid }, claims: { iss } }
        const refused = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
        expect(refused.findings.find(({ code }) => code.endsWith('.key_fetch_failed'))?.message).toBe(
          `the keys of the Verifier Attestation issuer ${iss} could not be fetched from ${iss}/jwks.json: it is plain http, which medusa fetches only when insecure http is allowed`,
        )
        expect(trustFindings(refused)).toContainEqual({
          code: 'trust.verifier_attestation.unverifiable',
          severity: 'error',
        })

        await open({ allowInsecureHttp: true })
        const fetched = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
        expect(trustFindings(fetched)).toContainEqual({
          code: 'trust.verifier_attestation.key_from_attester',
          severity: 'warning',
        })
      })

      it('are not fetched for an attestation whose header carries a key, or whose issuer has keys configured', async () => {
        serveKeys([{ ...verifier.attesterPublicJwk, kid }])
        await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
        await resolve({ clientIdPrefix: 'verifier_attestation' })
        await open({ verifierAttesters: [{ issuer: FAKE_ATTESTER, jwks: { keys: [verifier.attesterPublicJwk] } }] })
        await resolve({ clientIdPrefix: 'verifier_attestation', attestation: { header: { x5c: undefined, kid } } })
        expect(verifier.requests.map(({ url }) => url)).not.toContain(`${FAKE_ATTESTER}/jwks.json`)
      })
    })

    describe('with keys configured for its issuer, the key material its header carries as well', () => {
      const configured = () => ({
        verifierAttesters: [{ issuer: FAKE_ATTESTER, jwks: { keys: [{ ...verifier.attesterPublicJwk, kid: 'a-1' }] } }],
      })

      it('reports its x5c chain and that its leaf is the configured key, trust left to the configured keys', async () => {
        await open(configured())
        const request = await resolve({ clientIdPrefix: 'verifier_attestation' })
        expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: FAKE_ATTESTER })
        expect(trustFindings(request)).toEqual([
          { code: 'trust.verifier_attestation.trusted', severity: 'info' },
          { code: 'trust.verifier_attestation.anchors_not_configured', severity: 'info' },
          { code: 'trust.verifier_attestation.header_key_configured', severity: 'info' },
        ])
        expect(request.verifier.signer?.attestation).toMatchObject({
          chain: [expect.objectContaining({ subject: 'CN=Medusa Test Attester, C=NL' })],
          attesterKey: { source: 'configured', kid: 'a-1', thumbprint: expect.any(String) },
        })

        await open({ ...configured(), verifierTrustAnchors: [verifier.rootCertificateBase64] })
        const anchored = await resolve({ clientIdPrefix: 'verifier_attestation' })
        expect(trustFindings(anchored)).toEqual([
          { code: 'trust.verifier_attestation.trusted', severity: 'info' },
          { code: 'trust.verifier_attestation.trusted', severity: 'info' },
          { code: 'trust.verifier_attestation.header_key_configured', severity: 'info' },
        ])
        expect(anchored.findings.filter(({ code }) => code.endsWith('.trusted')).map(({ message }) => message)).toEqual(
          [
            `the Verifier Attestation is signed by the key a-1 configured for its issuer ${FAKE_ATTESTER}`,
            'the Verifier Attestation is signed by a chain up to the verifier trust anchor CN=Medusa Test Verifier CA, C=NL',
          ],
        )
      })

      it('reports an x5c or jwk that is not the key the attestation is signed with as an error, still trusted', async () => {
        await open(configured())
        const x5c = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: [verifier.certificateBase64] } },
        })
        expect(x5c.verifier.trust).toMatchObject({ status: 'trusted', anchor: FAKE_ATTESTER })
        expect(x5c.findings.find(({ code }) => code.endsWith('.header_key_mismatch'))).toMatchObject({
          severity: 'error',
          spec: 'RFC 7515 §4.1.6',
        })

        const jwk = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: undefined, jwk: verifier.signingPublicJwk } },
        })
        expect(jwk.verifier.trust).toMatchObject({ status: 'trusted', anchor: FAKE_ATTESTER })
        expect(trustFindings(jwk)).toEqual([
          { code: 'trust.verifier_attestation.trusted', severity: 'info' },
          { code: 'trust.verifier_attestation.header_key_mismatch', severity: 'error' },
        ])
      })

      it('reports a header key that verifies the attestation when no configured key does', async () => {
        await open({
          verifierAttesters: [
            { issuer: FAKE_ATTESTER, jwks: { keys: [{ ...verifier.signingPublicJwk, kid: 'a-1' }] } },
          ],
        })
        const request = await resolve({
          clientIdPrefix: 'verifier_attestation',
          attestation: { header: { x5c: undefined, jwk: verifier.attesterPublicJwk } },
        })
        expect(request.verifier.trust).toMatchObject({ status: 'invalid' })
        expect(trustFindings(request)).toEqual([
          { code: 'trust.verifier_attestation.signature_invalid', severity: 'error' },
          { code: 'trust.verifier_attestation.header_key_not_configured', severity: 'info' },
        ])
      })
    })

    it('refuses to open with a verifier attester medusa cannot use', async () => {
      await wallet?.close()
      wallet = undefined
      const platform = verifier.platform(join(dir, 'wallet.db'))
      const key = { ...verifier.attesterPublicJwk, kid: 'attester-1' }
      await expect(
        openWallet({
          platform,
          verifierAttesters: [{ issuer: FAKE_ATTESTER, jwks: { keys: [{ ...key, d: 'secret' }] } }],
        }),
      ).rejects.toThrow(
        /Invalid verifier attester 0: the JWKS of https:\/\/attester.medusa.test: key 0 holds private key material/,
      )
      const attester = { issuer: FAKE_ATTESTER, jwks: { keys: [key] } }
      await expect(openWallet({ platform, verifierAttesters: [attester, attester] })).rejects.toThrow(
        /Invalid verifier attester 1: https:\/\/attester.medusa.test is listed twice/,
      )
    })

    it('tolerates an exp within the clock skew', async () => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const exp = Math.floor(Date.now() / 1000) - 10
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', attestation: { claims: { exp } } })
      expect(trustFindings(request)).toEqual([{ code: 'trust.verifier_attestation.trusted', severity: 'info' }])
    })

    it('reports a redirect_uri the attestation does not list as an error, a response_uri as a warning', async () => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const attestation = { claims: { redirect_uris: ['https://elsewhere.test/cb'] } }
      const posted = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
      expect(trustFindings(posted)).toContainEqual({
        code: 'trust.verifier_attestation.response_uri_not_listed',
        severity: 'warning',
      })
      expect(posted.findings.find(({ code }) => code.endsWith('.response_uri_not_listed'))?.spec).toBe('medusa policy')
      expect(trustFindings(posted).map(({ code }) => code)).not.toContain(
        'trust.verifier_attestation.redirect_uri_not_listed',
      )

      const redirected = await resolve({
        clientIdPrefix: 'verifier_attestation',
        attestation,
        parameters: { redirect_uri: 'https://verifier.medusa.test/cb' },
      })
      expect(redirected.findings.find(({ code }) => code.endsWith('.redirect_uri_not_listed'))).toMatchObject({
        severity: 'error',
        spec: 'OpenID4VP 1.0 §5.9.3',
      })
    })

    it('reports an attestation issued in the future as a warning of medusa policy', async () => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const iat = Math.floor(Date.now() / 1000) + 3600
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', attestation: { claims: { iat } } })
      expect(request.findings.find(({ code }) => code === 'trust.verifier_attestation.iat_future')).toMatchObject({
        severity: 'warning',
        spec: 'medusa policy',
      })
    })

    it('reports an attestation issuer no verifier anchor trusts as an error', async () => {
      await open({ verifierTrustAnchors: [testIssuer.signerCertificate('issuer').toString('base64')] })
      const request = await resolve({ clientIdPrefix: 'verifier_attestation' })
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier_attestation.issuer_untrusted',
        severity: 'error',
      })
      // issuer_untrusted carries the error: the attestation's own chain findings stay warnings.
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier_attestation.x5c_chain_incomplete',
        severity: 'warning',
      })
      expect(request.verifier.trust.status).toBe('unknown')
    })

    it('reports a Request Object the attestation cnf key does not verify, refused in strict mode as invalid_request_object', async () => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const attestation = { claims: { cnf: { jwk: { ...verifier.encryptionPublicJwk, alg: 'ES256', use: 'sig' } } } }
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
      expect(trustFindings(request)).toContainEqual({ code: 'trust.verifier.signature_invalid', severity: 'error' })
      expect(request.verifier.trust).toMatchObject({
        status: 'invalid',
        reason: expect.stringContaining('not signed by the cnf key'),
      })
      // The attestation itself is reported all the same.
      expect(request.verifier.signer?.attestation).toMatchObject({ iss: FAKE_ATTESTER })
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({
        verifierTrustAnchors: [verifier.rootCertificateBase64],
        strict: { enabled: true, areas: ['trust'] },
      })
      const refused = await resolve({ clientIdPrefix: 'verifier_attestation', attestation }).catch(
        (caught: unknown) => caught,
      )
      expect(refused).toBeInstanceOf(StrictModeError)
      expect(refused).toMatchObject({ errorCode: 'invalid_request_object' })
    })

    it.each<[string, Omit<FakeRequestOptions, 'dcqlQuery'>, string]>([
      ['a jwt header that is not a JWT', { header: { jwt: 'not a jwt' } }, 'malformed'],
      ['an attestation without cnf', { attestation: { claims: { cnf: undefined } } }, 'cnf_missing'],
    ])('reports %s as unauthenticated, presented all the same', async (_case, options, code) => {
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const request = await resolve({ clientIdPrefix: 'verifier_attestation', ...options })
      expect(trustFindings(request)).toContainEqual({ code: `trust.verifier_attestation.${code}`, severity: 'error' })
      expect(request.findings.find((finding) => finding.code === `trust.verifier_attestation.${code}`)?.spec).toBe(
        'OpenID4VP 1.0 §12',
      )
      expect(request.verifier.trust.status).toBe('invalid')
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({
        verifierTrustAnchors: [verifier.rootCertificateBase64],
        strict: { enabled: true, areas: ['trust'] },
      })
      const refused = await resolve({ clientIdPrefix: 'verifier_attestation', ...options }).catch(
        (caught: unknown) => caught,
      )
      expect(refused).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request' })
    })
  })

  describe('openid_federation', () => {
    let federation: FakeFederation
    let anchor: FakeEntity
    let entity: FakeEntity

    beforeEach(async () => {
      federation = new FakeFederation(Math.floor(Date.now() / 1000))
      anchor = await fakeEntity(ANCHOR)
      entity = await fakeEntity(FAKE_VERIFIER)
      federation.configuration(anchor)
      federation.configuration(entity, [anchor], {
        metadata: { openid_credential_verifier: verifier.federationMetadata() },
      })
      federation.subordinate(anchor, entity)
      verifier.mount(`${FAKE_VERIFIER}/.well-known/openid-federation`, federation.fetch)
      verifier.mount(ANCHOR, federation.fetch)
    })

    const anchored = () => open({ federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }] })

    it('verifies the request with the key its federation metadata lists, and encrypts to its federation keys', async () => {
      await anchored()
      // client_metadata without jwks: the federation's are used, as §5.9.3 has the wallet ignore the request's.
      const request = await resolve({
        clientIdPrefix: 'openid_federation',
        responseMode: 'direct_post.jwt',
        parameters: { client_metadata: { vp_formats_supported: {} } },
      })

      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'openid_federation',
        clientId: `openid_federation:${FAKE_VERIFIER}`,
        signer: { method: 'federation', entityId: FAKE_VERIFIER, kid: 'verifier-sig' },
        trust: { status: 'trusted', anchor: ANCHOR },
      })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.trusted', severity: 'info' },
        { code: 'trust.verifier.client_metadata_ignored', severity: 'info' },
      ])
      expect(request.raw.client_metadata).toEqual(verifier.federationMetadata())

      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })
      expect(verifier.responses[0]?.encrypted).toBe(true)
    })

    it('resolves through the verifier own Entity Configuration when no federation anchor is configured', async () => {
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: 'no OpenID Federation trust anchors configured',
      })
      expect(trustFindings(request)).toContainEqual({ code: 'trust.verifier.anchors_not_configured', severity: 'info' })
    })

    it('trusts the verifier by its client id when no federation anchor vouches for it', async () => {
      const clientId = `openid_federation:${FAKE_VERIFIER}`
      await open({ verifierTrustedClientIds: [clientId] })
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: clientId, clientId: true })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.anchors_not_configured', severity: 'info' },
        { code: 'trust.verifier.client_metadata_ignored', severity: 'info' },
        { code: 'trust.verifier.client_id_trusted', severity: 'info' },
      ])
    })

    it('reports a verifier its anchor has no statement about as not in a known federation', async () => {
      federation.routes.delete(`${ANCHOR}/fetch?sub=${encodeURIComponent(FAKE_VERIFIER)}`)
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust.status).toBe('unknown')
      expect(trustFindings(request)).toContainEqual({ code: 'trust.verifier.not_in_federation', severity: 'warning' })
    })

    it('reports an invalid chain, and refuses it in strict mode for trust', async () => {
      federation.subordinate(anchor, entity, { signer: entity })
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust.status).toBe('invalid')
      expect(trustFindings(request)).toContainEqual({ code: 'trust.verifier.chain_invalid', severity: 'error' })
      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      await expect(resolve({ clientIdPrefix: 'openid_federation' })).rejects.toBeInstanceOf(StrictModeError)
    })

    it('reports a Request Object signed by a key its metadata does not list, refused in strict mode as invalid_request', async () => {
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: 'unknown-key' } })
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier.federation_key_missing',
        severity: 'error',
      })
      expect(request.verifier).toMatchObject({
        signer: { method: 'federation', entityId: FAKE_VERIFIER, kid: 'unknown-key' },
        trust: { status: 'invalid', reason: expect.stringContaining('no key with kid unknown-key') },
      })
      expect(request.verifier.signer?.thumbprint).toBeUndefined()
      // The federation's metadata stands in for the request's all the same.
      expect(request.raw.client_metadata).toEqual(verifier.federationMetadata())
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      const refused = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: 'unknown-key' } }).catch(
        (caught: unknown) => caught,
      )
      expect(refused).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request' })
    })

    // Two keys in its metadata, so OpenID Connect Core 1.0 §10.1 requires a kid: medusa tries each key all the same.
    it('verifies a Request Object that names no kid with the keys of its federation metadata, with an error, refused in strict mode', async () => {
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: undefined } })
      expect(request.findings).toContainEqual(
        expect.objectContaining({
          code: 'trust.verifier.federation_kid_missing',
          severity: 'error',
          area: 'trust',
          spec: 'OpenID Connect Core 1.0 §10.1, OpenID Federation 1.0 §12.1.1, OpenID4VP 1.0 §5.9.3',
        }),
      )
      expect(request.verifier).toMatchObject({
        signer: { method: 'federation', entityId: FAKE_VERIFIER, kid: 'verifier-sig', thumbprint: expect.any(String) },
        trust: { status: 'trusted', anchor: ANCHOR },
      })
      expect(request.raw.client_metadata).toEqual(verifier.federationMetadata())
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      const refused = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: undefined } }).catch(
        (caught: unknown) => caught,
      )
      expect(refused).toMatchObject({
        name: 'StrictModeError',
        errorCode: 'invalid_request',
        findings: [expect.objectContaining({ code: 'trust.verifier.federation_kid_missing' })],
      })
    })

    // One key: no text requires a kid, so a warning, which strict mode answers.
    it('reports a Request Object without kid as a warning when its federation metadata lists one key', async () => {
      federation.configuration(entity, [anchor], {
        metadata: {
          openid_credential_verifier: {
            ...verifier.federationMetadata(),
            jwks: { keys: [verifier.signingPublicJwk] },
          },
        },
      })
      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      const request = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: undefined } })
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier.federation_kid_missing',
        severity: 'warning',
      })
      expect(request.verifier.trust.status).toBe('trusted')
    })

    it('reports a Request Object without kid that no key of its federation metadata verifies', async () => {
      federation.configuration(entity, [anchor], {
        metadata: {
          openid_credential_verifier: {
            ...verifier.federationMetadata(),
            jwks: { keys: [verifier.encryptionPublicJwk] },
          },
        },
      })
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation', header: { kid: undefined } })
      expect(trustFindings(request)).toEqual(
        expect.arrayContaining([
          { code: 'trust.verifier.federation_kid_missing', severity: 'warning' },
          { code: 'trust.verifier.signature_invalid', severity: 'error' },
        ]),
      )
      expect(request.verifier.trust).toMatchObject({
        status: 'invalid',
        reason: expect.stringContaining('signed by none of the 1 key'),
      })
      expect(request.verifier.signer?.kid).toBeUndefined()
    })

    it('reports a Request Object the key its kid names does not verify, refused in strict mode as invalid_request_object', async () => {
      // The metadata lists the encryption key under the signing kid: the Request Object does not verify with it.
      const encryption = { ...verifier.encryptionPublicJwk, kid: 'verifier-sig' }
      federation.configuration(entity, [anchor], {
        metadata: { openid_credential_verifier: { ...verifier.federationMetadata(), jwks: { keys: [encryption] } } },
      })
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(trustFindings(request)).toContainEqual({ code: 'trust.verifier.signature_invalid', severity: 'error' })
      expect(request.verifier.trust.status).toBe('invalid')

      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      const refused = await resolve({ clientIdPrefix: 'openid_federation' }).catch((caught: unknown) => caught)
      expect(refused).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request_object' })
    })

    it('reports a verifier whose federation gives no metadata, its request presented without client_metadata', async () => {
      federation.routes.delete(`${FAKE_VERIFIER}/.well-known/openid-federation`)
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(trustFindings(request)).toContainEqual({
        code: 'trust.verifier.federation_metadata_missing',
        severity: 'error',
      })
      expect(request.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: expect.stringContaining('no metadata'),
      })
      expect(request.raw.client_metadata).toBeUndefined()
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({ strict: { enabled: true, areas: ['trust'] } })
      const refused = await resolve({ clientIdPrefix: 'openid_federation' }).catch((caught: unknown) => caught)
      expect(refused).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request' })
    })

    it('applies the federation metadata policy to the verifier metadata', async () => {
      federation.subordinate(anchor, entity, {
        claims: {
          metadata_policy: {
            openid_credential_verifier: {
              client_name: { value: 'Medusa Federated Verifier' },
              jwks: { essential: true },
            },
          },
        },
      })
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust.status).toBe('trusted')
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.trusted', severity: 'info' },
        { code: 'trust.verifier.metadata_policy_applied', severity: 'info' },
        { code: 'trust.verifier.client_metadata_ignored', severity: 'info' },
      ])
      expect(request.raw.client_metadata).toMatchObject({ client_name: 'Medusa Federated Verifier' })
    })

    it('reports metadata that breaks the federation metadata policy as an invalid chain, refused in strict mode', async () => {
      const policy = { openid_credential_verifier: { client_name: { essential: true } } }
      federation.subordinate(anchor, entity, { claims: { metadata_policy: policy } })
      await anchored()
      const request = await resolve({ clientIdPrefix: 'openid_federation' })
      expect(request.verifier.trust).toMatchObject({
        status: 'invalid',
        reason: expect.stringContaining('client_name: the parameter is essential and absent'),
      })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.chain_invalid', severity: 'error' },
        { code: 'trust.verifier.client_metadata_ignored', severity: 'info' },
      ])
      expect(request.findings.find(({ code }) => code === 'trust.verifier.chain_invalid')?.spec).toBe(
        'OpenID Federation 1.0 §6.1.4',
      )
      await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

      await open({
        federationTrustAnchors: [{ entityId: ANCHOR, jwks: { keys: [anchor.jwk] } }],
        strict: { enabled: true, areas: ['trust'] },
      })
      await expect(resolve({ clientIdPrefix: 'openid_federation' })).rejects.toBeInstanceOf(StrictModeError)
    })
  })

  describe('trusted client ids', () => {
    const clientIdTrusted = { code: 'trust.verifier.client_id_trusted', severity: 'info' }
    const clientIdNotAuthenticated = { code: 'trust.verifier.client_id_not_authenticated', severity: 'warning' }

    it('trusts an x509_hash verifier by its client id with no anchor, and says so', async () => {
      const clientId = verifier.clientId('x509_hash')
      await open({ verifierTrustedClientIds: [clientId] })
      const request = await resolve({ clientIdPrefix: 'x509_hash' })
      expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: clientId, clientId: true })
      expect(describeVerifierTrust(request.verifier.trust)).toBe(`trusted via client id ${clientId}`)
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.anchors_not_configured', severity: 'error' },
        clientIdTrusted,
      ])
      expect(request.findings.find(({ code }) => code === clientIdTrusted.code)).toMatchObject({
        message: expect.stringContaining(clientId),
        spec: 'OpenID4VP 1.0 §5.9.3',
        step: 'request',
        area: 'trust',
      })
    })

    it('leaves the anchors to decide for a client id the list does not hold', async () => {
      await open({
        verifierTrustAnchors: [verifier.rootCertificateBase64],
        verifierTrustedClientIds: [verifier.clientId('x509_hash')],
      })
      const request = await resolve({ clientIdPrefix: 'x509_san_dns' })
      expect(request.verifier.trust).toEqual({
        status: 'trusted',
        anchor: 'CN=Medusa Test Verifier CA, C=NL',
        checkedAt: expect.any(String),
      })
      expect(trustFindings(request)).toEqual([{ code: 'trust.verifier.trusted', severity: 'info' }])
    })

    it('keeps the other trust findings, and strict mode for trust still refuses their errors', async () => {
      const clientId = verifier.clientId('x509_hash')
      await open({ verifierTrustedClientIds: [clientId] })
      const withRoot = await resolve({ clientIdPrefix: 'x509_hash', chain: 'includes_root' })
      expect(withRoot.verifier.trust).toMatchObject({ status: 'trusted', clientId: true })
      expect(trustFindings(withRoot)).toContainEqual({
        code: 'trust.verifier.x5c_includes_anchor',
        severity: 'warning',
      })
      expect(trustFindings(withRoot)).toContainEqual(clientIdTrusted)

      // A chain whose leaf is the listed one but which is broken after it: trusted by the client id, still an error.
      const broken = await resolve({ clientIdPrefix: 'x509_hash', chain: 'broken' })
      expect(broken.verifier.trust).toMatchObject({ status: 'trusted', clientId: true })
      expect(trustFindings(broken)).toContainEqual({ code: 'trust.verifier.x5c_chain_broken', severity: 'error' })
      await open({ verifierTrustedClientIds: [clientId], strict: { enabled: true, areas: ['trust'] } })
      await expect(resolve({ clientIdPrefix: 'x509_hash', chain: 'broken' })).rejects.toBeInstanceOf(StrictModeError)
    })

    it('trusts a listed client id over anchors its chain does not reach, the chain still an error', async () => {
      const clientId = verifier.clientId('x509_hash')
      const otherAnchor = testIssuer.signerCertificate('issuer').toString('base64')
      await open({ verifierTrustAnchors: [otherAnchor], verifierTrustedClientIds: [clientId] })
      const request = await resolve({ clientIdPrefix: 'x509_hash' })
      expect(request.verifier.trust).toMatchObject({ status: 'trusted', anchor: clientId, clientId: true })
      expect(trustFindings(request)).toEqual([
        { code: 'trust.verifier.x5c_chain_incomplete', severity: 'error' },
        clientIdTrusted,
      ])
      await open({
        verifierTrustAnchors: [otherAnchor],
        verifierTrustedClientIds: [clientId],
        strict: { enabled: true, areas: ['trust'] },
      })
      await expect(resolve({ clientIdPrefix: 'x509_hash' })).rejects.toBeInstanceOf(StrictModeError)
    })

    it('never trusts a listed client id whose Request Object signature does not verify', async () => {
      const clientId = verifier.clientId('x509_hash')
      await open({ verifierTrustedClientIds: [clientId] })
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        clientIdPrefix: 'x509_hash',
        delivery: 'by_value',
      })
      const request = new URLSearchParams(uri.split('?')[1]).get('request') ?? ''
      const [header, payload, signature] = request.split('.')
      const altered = `${header}.${payload}.${signature?.startsWith('A') ? 'B' : 'A'}${signature?.slice(1)}`

      const resolved = await (wallet as Wallet).presentation.resolveRequest(
        uri.replace(encodeURIComponent(request), encodeURIComponent(altered)),
      )

      expect(resolved.verifier.trust.status).toBe('invalid')
      expect(trustFindings(resolved)).toContainEqual({ code: 'trust.verifier.signature_invalid', severity: 'error' })
      expect(trustFindings(resolved)).not.toContainEqual(clientIdTrusted)
    })

    it('trusts an x509_san_dns client id only when a verifier trust anchor vouches for its certificate', async () => {
      const clientId = verifier.clientId('x509_san_dns')
      await open({ verifierTrustedClientIds: [clientId] })
      const unanchored = await resolve({ clientIdPrefix: 'x509_san_dns' })
      expect(unanchored.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: 'no verifier trust anchors configured',
      })
      expect(trustFindings(unanchored)).toEqual([
        { code: 'trust.verifier.anchors_not_configured', severity: 'error' },
        clientIdNotAuthenticated,
      ])
      expect(unanchored.findings.find(({ code }) => code === clientIdNotAuthenticated.code)).toMatchObject({
        message: `the client id ${clientId} is in the trusted list, but no verifier trust anchor vouches for the certificate that names it, so the client id is not authenticated`,
        spec: 'OpenID4VP 1.0 §5.9.3',
      })

      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64], verifierTrustedClientIds: [clientId] })
      const anchored = await resolve({ clientIdPrefix: 'x509_san_dns' })
      expect(anchored.verifier.trust).toMatchObject({ status: 'trusted', anchor: clientId, clientId: true })
      expect(trustFindings(anchored)).toEqual([{ code: 'trust.verifier.trusted', severity: 'info' }, clientIdTrusted])
    })

    it('trusts a verifier_attestation client id only when an anchor vouches for the attester, and the attestation binds it', async () => {
      const clientId = verifier.clientId('verifier_attestation')
      await open({ verifierTrustedClientIds: [clientId] })
      const unanchored = await resolve({ clientIdPrefix: 'verifier_attestation' })
      expect(unanchored.verifier.trust.status).toBe('unknown')
      expect(trustFindings(unanchored)).toContainEqual(clientIdNotAuthenticated)
      expect(unanchored.findings.find(({ code }) => code === clientIdNotAuthenticated.code)?.message).toContain(
        'no verifier trust anchor or configured attester key vouches for the Verifier Attestation that names it',
      )

      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64], verifierTrustedClientIds: [clientId] })
      const anchored = await resolve({ clientIdPrefix: 'verifier_attestation' })
      expect(anchored.verifier.trust).toMatchObject({ status: 'trusted', anchor: clientId, clientId: true })
      expect(trustFindings(anchored)).toEqual([
        { code: 'trust.verifier_attestation.trusted', severity: 'info' },
        clientIdTrusted,
      ])

      for (const attestation of [{ claims: { sub: 'someone.else.test' } }, { forgedSignature: true }]) {
        const unbound = await resolve({ clientIdPrefix: 'verifier_attestation', attestation })
        expect(unbound.verifier.trust).not.toMatchObject({ clientId: true })
        expect(trustFindings(unbound)).not.toContainEqual(clientIdTrusted)
        expect(trustFindings(unbound)).not.toContainEqual(clientIdNotAuthenticated)
      }
    })

    it('refuses to open with a client id medusa cannot trust', async () => {
      await wallet?.close()
      wallet = undefined
      const platform = verifier.platform(join(dir, 'wallet.db'))
      await expect(
        openWallet({ platform, verifierTrustedClientIds: ['redirect_uri:https://verifier.medusa.test/cb'] }),
      ).rejects.toThrow(/Verifier trusted client id 1 \(redirect_uri:.*\): a redirect_uri client id cannot be trusted/)
      await expect(openWallet({ platform, verifierTrustedClientIds: ['medusa-test-verifier'] })).rejects.toThrow(
        /no client identifier prefix medusa can trust/,
      )
    })
  })

  it('reports a pre-registered verifier with a signed request, its signature checked with the key it names', async () => {
    const { requestObject } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      delivery: 'by_value',
      parameters: { client_id: 'medusa-test-verifier' },
    })
    const uri = `openid4vp://?${new URLSearchParams({ client_id: 'medusa-test-verifier', request: requestObject ?? '' })}`
    const request = await (wallet as Wallet).presentation.resolveRequest(uri)
    expect(request.verifier).toMatchObject({
      clientIdPrefix: 'pre-registered',
      clientId: 'medusa-test-verifier',
      signer: { method: 'x5c', thumbprint: expect.any(String) },
      trust: { status: 'unknown', reason: expect.stringContaining('pre-registered') },
    })
    expect(trustFindings(request)).toEqual([{ code: 'trust.verifier.pre_registered_unknown', severity: 'error' }])
    await expect((wallet as Wallet).presentation.present(request)).resolves.toMatchObject({ ok: true })

    await open({ strict: { enabled: true, areas: ['trust'] } })
    const refused = await (wallet as Wallet).presentation.resolveRequest(uri).catch((caught: unknown) => caught)
    expect(refused).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request' })
  })
})

describe('verifierTrustAnchorProblem', () => {
  it('accepts a PEM or base64 DER certificate and names what is wrong with anything else', async () => {
    const verifier = await FakeVerifier.create()
    try {
      expect(verifierTrustAnchorProblem(verifier.rootCertificateBase64)).toBeUndefined()
      expect(verifierTrustAnchorProblem('not a certificate')).toMatch(/^not a PEM or base64 DER certificate/)
    } finally {
      await verifier.close()
    }
  })
})

describe('verifierTrustedClientIdProblem', () => {
  it('accepts a full client id with a prefix a signed request authenticates', () => {
    for (const clientId of [
      'x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk',
      'x509_san_dns:verifier.example',
      'decentralized_identifier:did:web:verifier.example',
      'verifier_attestation:verifier.example',
      'openid_federation:https://verifier.example',
    ]) {
      expect(verifierTrustedClientIdProblem(clientId)).toBeUndefined()
    }
  })

  it.each([
    ['', 'empty'],
    [' x509_san_dns:verifier.example', 'contains whitespace'],
    ['verifier.example', 'no client identifier prefix medusa can trust'],
    ['pre-registered:verifier.example', 'no client identifier prefix medusa can trust'],
    ['redirect_uri:https://verifier.example/cb', 'a redirect_uri client id cannot be trusted'],
    ['x509_hash:', 'nothing follows the x509_hash: prefix'],
    ['decentralized_identifier:verifier.example', 'a decentralized_identifier client id is a DID'],
  ])('names what is wrong with %j', (clientId, problem) => {
    expect(verifierTrustedClientIdProblem(clientId)).toContain(problem)
  })
})
