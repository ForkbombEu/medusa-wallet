import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms, MdocDeviceResponse } from '@credo-ts/core'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  type Credential,
  type Exchange,
  NoMatchingCredentialError,
  openWallet,
  PresentationError,
  type PresentationErrorCode,
  PresentationRequestError,
  type ResolvedPresentationRequest,
  type StrictArea,
  StrictModeError,
  type Wallet,
  type WalletOptions,
} from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import {
  FAKE_MDOC_PID_QUERY,
  FAKE_RESPONSE_URI,
  FAKE_SD_JWT_PID_QUERY,
  FAKE_VERIFIER,
  FAKE_VERIFIER_HOST,
  type FakeClientIdPrefix,
  type FakeRequestOptions,
  FakeVerifier,
  type ReceivedResponse,
} from './support/fake-verifier.js'
import { PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * wallet.presentation against the FakeVerifier: credentials received from a FakeIssuer, so they are bound to keys of
 * the wallet's KMS, then presented, or the request declined, under each delivery, client id prefix and response mode.
 */

const SD_JWT_CLAIMS = {
  given_name: 'Ada',
  family_name: 'Lovelace',
  birthdate: '1815-12-10',
  address: { street_address: '12 St James Square', locality: 'London' },
}
const MDOC_CLAIMS = { given_name: 'Ada', family_name: 'Lovelace', birth_date: '1815-12-10' }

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
        ? await testIssuer.mdoc(MDOC_CLAIMS, { holder, signedAt: new Date() })
        : await testIssuer.sdJwtVc(SD_JWT_CLAIMS, holder)
    return Response.json({ credentials: [{ credential }] })
  }
}

/** The parts of an SD-JWT VC presentation: the disclosed claim names and the KB-JWT payload. */
function sdJwtPresentation(presentation: unknown) {
  const parts = String(presentation).split('~')
  const kbJwt = parts.at(-1) ?? ''
  const disclosed = parts
    .slice(1, -1)
    .map((disclosure) => (JSON.parse(Buffer.from(disclosure, 'base64url').toString()) as unknown[])[1])
  return { disclosed, kbJwt: decodeSegment(kbJwt.split('.')[1]) }
}

/** The element identifiers an mdoc presentation discloses. */
function mdocElements(presentation: unknown): string[] {
  const [document] = MdocDeviceResponse.fromBase64Url(String(presentation)).deviceResponse.documents ?? []
  const namespaces = document?.issuerSigned.issuerNamespaces?.issuerNamespaces ?? new Map()
  return [...namespaces.values()].flatMap((items: Array<{ elementIdentifier: string }>) =>
    items.map((item) => item.elementIdentifier),
  )
}

/**
 * The HAIP 1.0 rules the FakeVerifier's default request (`x509_san_dns`, a certificate its root CA issued,
 * `direct_post`) does not meet, a warning each when it is resolved; the encryption rules are left out of a
 * `direct_post` request, which already breaks response_mode. An answer adds the report's summary, HAIP_SUMMARY.
 */
const HAIP_UNMET_BY_DEFAULT = ['haip.response_mode', 'haip.client_id_prefix']
const HAIP_SUMMARY = 'haip.not_met'

/** What every X.509-signed request reports when the wallet has no verifier trust anchors configured. */
const UNCHECKED = 'trust.verifier.anchors_not_configured'

const presentationOf = (received: ReceivedResponse | undefined, queryId: string) =>
  (received?.payload.vp_token as Record<string, unknown[]> | undefined)?.[queryId]?.[0]

describe('presentation', () => {
  let dir: string
  let issuer: FakeIssuer
  let verifier: FakeVerifier
  let wallet: Wallet
  let sdJwt: Credential
  let mdoc: Credential

  async function open(options: Omit<WalletOptions, 'platform'> = {}) {
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')), ...options })
  }

  async function receive(configuration: 'pid-sd-jwt' | 'pid-mdoc'): Promise<Credential> {
    const offer = issuer
      .offer('pre-authorized_code')
      .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent(configuration))
    const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))
    if (!credential) throw new Error('no credential received')
    return credential
  }

  // Receipts leave issuance exchanges: the tests look at verification ones only.
  const verifications = () => wallet.exchanges.list({ kind: 'verification' })

  async function resolve(options: FakeRequestOptions) {
    const { uri, payload } = await verifier.request(options)
    return { uri, payload, request: await wallet.presentation.resolveRequest(uri) }
  }

  // Builds a by-value request URI around a Request Object signed with other parameters than FakeVerifier's.
  async function byValue(parameters: Record<string, unknown>, options: Partial<FakeRequestOptions> = {}) {
    const { requestObject, payload } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      delivery: 'by_value',
      ...options,
      parameters,
    })
    const query = new URLSearchParams({ client_id: String(payload.client_id), request: requestObject ?? '' })
    return `openid4vp://?${query}`
  }

  // The payload of the Request Object a by-value URI carries.
  const decodedRequest = (uri: string) => ({
    payload: decodeSegment(new URLSearchParams(uri.split('?')[1]).get('request')?.split('.')[1]),
  })

  // The same URI, its Request Object's signature altered.
  function tampered(uri: string) {
    const request = new URLSearchParams(uri.split('?')[1]).get('request') ?? ''
    const [header, payload, signature] = request.split('.')
    const altered = `${header}.${payload}.${signature?.startsWith('A') ? 'B' : 'A'}${signature?.slice(1)}`
    return uri.replace(encodeURIComponent(request), encodeURIComponent(altered))
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-presentation-test-'))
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

  describe('resolveRequest', () => {
    it('reports the verifier, its signer, the delivery, the queries and what matches them, and stores nothing', async () => {
      const { uri, payload, request } = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        clientIdPrefix: 'x509_san_dns',
      })

      expect(request.verifier).toEqual({
        clientIdPrefix: 'x509_san_dns',
        clientId: `x509_san_dns:${FAKE_VERIFIER_HOST}`,
        signer: {
          method: 'x5c',
          alg: 'ES256',
          chain: [
            {
              subject: 'CN=Medusa Test Verifier, C=NL',
              issuer: 'CN=Medusa Test Verifier CA, C=NL',
              notBefore: expect.any(String),
              notAfter: expect.any(String),
              sanDnsNames: [FAKE_VERIFIER_HOST],
              sanUris: [],
              der: verifier.certificateBase64,
            },
          ],
          thumbprint: expect.any(String),
        },
        trust: { status: 'unknown', reason: 'no verifier trust anchors configured', checkedAt: expect.any(String) },
      })
      expect(request).toMatchObject({
        responseMode: 'direct_post',
        responseUri: FAKE_RESPONSE_URI,
        requestDelivery: { type: 'by_reference', requestUri: expect.stringContaining(`${FAKE_VERIFIER}/request/`) },
        nonce: payload.nonce,
        state: payload.state,
        queries: [
          {
            id: 'pid-sd-jwt',
            format: 'dc+sd-jwt',
            meta: { vct_values: [PID_VCT] },
            claims: [{ path: ['given_name'] }, { path: ['family_name'] }],
            multiple: false,
            requireCryptographicHolderBinding: true,
            required: true,
          },
        ],
        unmatched: [],
        // direct_post, where HAIP expects direct_post.jwt, and no anchors to check the chain against: facts.
        findings: [
          expect.objectContaining({ code: UNCHECKED, severity: 'error', area: 'trust', step: 'request' }),
          expect.objectContaining({ code: 'vp.response.unencrypted', severity: 'info' }),
          ...HAIP_UNMET_BY_DEFAULT.map((code) =>
            expect.objectContaining({ code, severity: 'warning', area: 'presentation', step: 'request' }),
          ),
        ],
        raw: { client_id: `x509_san_dns:${FAKE_VERIFIER_HOST}`, nonce: payload.nonce },
      })
      expect(request.matches['pid-sd-jwt']).toEqual([
        { credentialId: sdJwt.id, disclosedPaths: expect.arrayContaining([['given_name'], ['family_name']]) },
      ])
      expect(request.matches['pid-sd-jwt']?.[0]?.disclosedPaths).not.toContainEqual(['birthdate'])
      expect(JSON.parse(JSON.stringify(request))).toEqual(request)
      expect(request.requestDelivery).toEqual({
        type: 'by_reference',
        requestUri: new URLSearchParams(uri.split('?')[1]).get('request_uri'),
        requestUriMethod: 'get',
      })
      expect(await verifications()).toEqual([])
    })

    it('reports a DID signer, and an unsigned request', async () => {
      const did = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, clientIdPrefix: 'decentralized_identifier' })
      const plain = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, delivery: 'plain' })

      expect(did.request.verifier).toMatchObject({
        clientIdPrefix: 'decentralized_identifier',
        signer: { method: 'did', alg: 'ES256', didUrl: expect.stringMatching(/^did:jwk:.+#0$/) },
        trust: { status: 'unknown', reason: expect.stringContaining('signed by a DID') },
      })
      expect(plain.request.verifier).toEqual({
        clientIdPrefix: 'redirect_uri',
        clientId: `redirect_uri:${FAKE_RESPONSE_URI}`,
        trust: { status: 'unknown', reason: 'the request is not signed', checkedAt: expect.any(String) },
      })
      expect(plain.request.requestDelivery).toEqual({ type: 'plain' })
    })

    it('reports the verifier trusted by a verifier trust anchor, apart from the policy credentials are verified with', async () => {
      await wallet.close()
      const issuerCertificate = testIssuer.signerCertificate('issuer').toString('base64')
      await open({ verifierTrustAnchors: [verifier.rootCertificateBase64] })
      const trusted = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, clientIdPrefix: 'x509_hash' })
      await wallet.close()
      // The policy received credentials are verified with vouches for no verifier.
      await open({
        trust: { certificates: [verifier.rootCertificateBase64] },
        verifierTrustAnchors: [issuerCertificate],
      })
      const untrusted = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, clientIdPrefix: 'x509_hash' })

      expect(trusted.request.verifier.trust).toEqual({
        status: 'trusted',
        anchor: 'CN=Medusa Test Verifier CA, C=NL',
        checkedAt: expect.any(String),
      })
      expect(trusted.request.findings).toContainEqual(
        expect.objectContaining({ code: 'trust.verifier.trusted', severity: 'info', area: 'trust' }),
      )
      expect(untrusted.request.verifier.trust).toMatchObject({
        status: 'unknown',
        reason: expect.stringContaining('neither in the x5c nor a verifier trust anchor'),
      })
      expect(untrusted.request.findings).toContainEqual(
        expect.objectContaining({ code: 'trust.verifier.x5c_chain_incomplete', severity: 'error' }),
      )
    })

    it('reports an unmatched query with why each credential of its type falls short', async () => {
      const { request } = await resolve({
        dcqlQuery: {
          credentials: [
            {
              id: 'pid',
              format: 'dc+sd-jwt',
              meta: { vct_values: [PID_VCT] },
              claims: [{ path: ['nationality'] }],
            },
            { id: 'mdl', format: 'mso_mdoc', meta: { doctype_value: 'org.iso.18013.5.1.mDL' } },
          ],
        },
      })

      expect(request.matches).toEqual({ pid: [], mdl: [] })
      expect(request.unmatched).toEqual([
        {
          queryId: 'pid',
          reasons: [expect.stringMatching(new RegExp(`^credential ${sdJwt.id}: claim \\["nationality"\\]`))],
        },
        { queryId: 'mdl', reasons: [] },
      ])
    })

    it('marks the queries a required credential set needs, over request_uri_method=post', async () => {
      const { request } = await resolve({
        dcqlQuery: {
          credentials: [...FAKE_SD_JWT_PID_QUERY.credentials, ...FAKE_MDOC_PID_QUERY.credentials],
          credential_sets: [{ options: [['pid-sd-jwt'], ['pid-mdoc']] }, { options: [['pid-mdoc']], required: false }],
        },
        requestUriMethod: 'post',
      })

      expect(request.credentialSets).toEqual([
        { options: [['pid-sd-jwt'], ['pid-mdoc']], required: true, satisfiable: [true, true] },
        { options: [['pid-mdoc']], required: false, satisfiable: [true] },
      ])
      expect(request.queries.map(({ id, required }) => [id, required])).toEqual([
        ['pid-sd-jwt', false],
        ['pid-mdoc', false],
      ])
      expect(request.requestDelivery).toMatchObject({ type: 'by_reference', requestUriMethod: 'post' })
      expect(request.findings).toEqual([
        expect.objectContaining({ code: 'vp.request_object.not_encrypted', severity: 'info' }),
        expect.objectContaining({ code: UNCHECKED }),
        expect.objectContaining({ code: 'vp.response.unencrypted' }),
        ...HAIP_UNMET_BY_DEFAULT.map((code) => expect.objectContaining({ code })),
      ])
    })

    it('discloses no selectively disclosable claim of an SD-JWT VC for a query that names none (OpenID4VP 1.0 §6.4.1)', async () => {
      const { request } = await resolve({
        dcqlQuery: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [PID_VCT] } }] },
      })

      const paths = request.matches.pid?.[0]?.disclosedPaths ?? []
      expect(paths).toContainEqual(['vct'])
      expect(paths.map(([name]) => name)).not.toContain('given_name')
      await wallet.presentation.present(request)
      expect(sdJwtPresentation(presentationOf(verifier.responses.at(-1), 'pid')).disclosed).toEqual([])
    })

    it('decodes transaction_data, with the queries the wallet can answer', async () => {
      const entry = { type: 'payment', credential_ids: ['pid-sd-jwt'], amount: '42 EUR' }
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, transactionData: [entry] })

      expect(request.transactionData).toEqual([
        {
          type: 'payment',
          queryIds: ['pid-sd-jwt'],
          matchedQueryIds: ['pid-sd-jwt'],
          decoded: entry,
          encoded: Buffer.from(JSON.stringify(entry)).toString('base64url'),
        },
      ])
    })

    it('refuses a ResolvedPresentationRequest that is not its own', async () => {
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })
      const copy = structuredClone(request) as ResolvedPresentationRequest

      await expect(wallet.presentation.present(copy)).rejects.toBeInstanceOf(TypeError)
      await expect(wallet.presentation.decline(copy)).rejects.toBeInstanceOf(TypeError)
    })
  })

  describe('resolution failures', () => {
    async function expectRefused(uri: string, errorCode: string, message?: RegExp) {
      const error = await wallet.presentation.resolveRequest(uri).then(
        () => undefined,
        (error: unknown) => error,
      )
      expect(error).toBeInstanceOf(PresentationRequestError)
      const refused = error as PresentationRequestError
      expect(refused.errorCode).toBe(errorCode)
      if (message) expect(refused.message).toMatch(message)
      expect(refused.sentErrorResponse).toBeUndefined()
      const exchange = await wallet.exchanges.get(refused.exchangeId ?? '')
      expect(exchange).toMatchObject({
        kind: 'verification',
        status: 'failed',
        request: uri,
        credentialIds: [],
        error: { name: 'PresentationRequestError', message: refused.message },
      })
      expect(exchange?.steps.map(({ name }) => name)).toEqual(['request'])
      expect(verifier.responses).toEqual([])
      return { error: refused, exchange }
    }

    it('refuses a request_uri that answers 404 as invalid_request, with what it answered', async () => {
      const uri = `openid4vp://?${new URLSearchParams({
        client_id: verifier.clientId('x509_san_dns'),
        request_uri: `${FAKE_VERIFIER}/request/gone`,
      })}`
      const { error } = await expectRefused(uri, 'invalid_request')
      expect(error.response).toBe('not found')
    })

    it('refuses a request_uri_method neither get nor post as invalid_request_uri_method', async () => {
      const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })
      await expectRefused(`${uri}&request_uri_method=put`, 'invalid_request_uri_method')
    })

    // SIOPv2 and code are refused named: unsupported-requests.test.ts.
    it('refuses a response_type other than vp_token as unsupported_response_type', async () => {
      await expectRefused(await byValue({ response_type: 'token' }), 'unsupported_response_type')
    })

    it('refuses a request with a scope and no DCQL query as invalid_scope', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'plain',
        parameters: { dcql_query: undefined, scope: 'pid' },
      })
      await expectRefused(uri, 'invalid_scope')
    })

    it('refuses transaction_data naming no query of the request as invalid_transaction_data', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        transactionData: [{ type: 'payment', credential_ids: ['not-a-query'] }],
      })
      await expectRefused(uri, 'invalid_transaction_data')
    })

    // medusa collects every finding: a failure later in the resolution keeps what was found before it.
    it('carries what was found before transaction_data naming no query fails the resolution', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        parameters: { exp: Math.floor(Date.now() / 1000) - 60 },
        transactionData: [{ type: 'payment', credential_ids: ['not-a-query'] }],
      })
      const { error, exchange } = await expectRefused(uri, 'invalid_transaction_data')

      expect(error.findings.map(({ code, severity }) => ({ code, severity }))).toEqual(
        expect.arrayContaining([
          { code: 'vp.request_object.expired', severity: 'error' },
          { code: UNCHECKED, severity: 'error' },
        ]),
      )
      expect(error.findings).toContainEqual(
        expect.objectContaining({ code: UNCHECKED, step: 'request', area: 'trust' }),
      )
      expect(error.findings).toEqual(exchange?.findings)
    })

    it('carries what was found before a DCQL query Credo refuses fails the resolution', async () => {
      const [mdocQuery] = FAKE_MDOC_PID_QUERY.credentials
      const { uri } = await verifier.request({
        dcqlQuery: { credentials: [{ ...mdocQuery, meta: { doctype_value: [PID_DOCTYPE] } }] },
        header: { typ: 'JWT' },
      })
      const { error, exchange } = await expectRefused(uri, 'invalid_request')

      expect(error.findings.map(({ code }) => code)).toEqual(
        expect.arrayContaining(['vp.request_object.typ', UNCHECKED, 'vp.dcql.doctype_value_not_string']),
      )
      expect(error.findings).toEqual(exchange?.findings)
    })

    it('carries no findings when the request could not be read at all', async () => {
      const uri = `openid4vp://?${new URLSearchParams({
        client_id: verifier.clientId('x509_san_dns'),
        request_uri: `${FAKE_VERIFIER}/request/gone`,
      })}`
      const { error } = await expectRefused(uri, 'invalid_request')
      expect(error.findings).toEqual([])
    })

    it('cannot tell the verifier when the request names no response_uri it could read', async () => {
      const uri = `openid4vp://?${new URLSearchParams({
        client_id: verifier.clientId('x509_san_dns'),
        request_uri: `${FAKE_VERIFIER}/request/gone`,
      })}`

      const error = (await wallet.presentation
        .resolveRequest(uri, { notifyVerifier: true })
        .catch((caught: unknown) => caught)) as PresentationRequestError

      expect(error.sentErrorResponse).toEqual({
        error: 'invalid_request',
        failure: 'the request could not be read: no response_uri known',
      })
      expect(verifier.responses).toEqual([])
    })

    it.each(['direct_post', 'direct_post.jwt'] as const)(
      'tells the verifier by %s when asked, in the same exchange',
      async (responseMode) => {
        const { uri, payload } = await verifier.request({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          responseMode,
          transactionData: [{ type: 'payment', credential_ids: ['not-a-query'] }],
        })

        const error = (await wallet.presentation
          .resolveRequest(uri, { notifyVerifier: true })
          .catch((caught: unknown) => caught)) as PresentationRequestError

        expect(error).toBeInstanceOf(PresentationRequestError)
        expect(error.sentErrorResponse).toEqual({
          error: 'invalid_transaction_data',
          errorDescription: expect.stringContaining('Could not resolve the authorization request'),
          verifierResponse: { status: 200, body: {} },
        })
        expect(verifier.responses).toEqual([
          {
            form: expect.any(Object),
            payload: { error: 'invalid_transaction_data', error_description: expect.any(String), state: payload.state },
            encrypted: responseMode === 'direct_post.jwt',
          },
        ])
        const exchange = await wallet.exchanges.get(error.exchangeId ?? '')
        expect(exchange?.steps.map(({ name }) => name)).toEqual(['request', 'presentation'])
        const [message] = exchange?.steps[1]?.messages ?? []
        expect(message?.request).toMatchObject({ method: 'POST', url: FAKE_RESPONSE_URI })
        if (responseMode === 'direct_post.jwt') {
          expect(JSON.parse(message?.request.plaintext ?? '{}')).toMatchObject({ error: 'invalid_transaction_data' })
        }
      },
    )
  })

  describe('requests that do not authenticate their verifier', () => {
    /**
     * Reported as an `error` finding of `area`, the request resolved and, unless `presents` is false, presented all the
     * same; refused in strict mode for `area` with `strictCode`.
     */
    async function expectReported(
      uri: string,
      { code, area, strictCode }: { code: string; area: StrictArea; strictCode: PresentationErrorCode },
    ) {
      const request = await wallet.presentation.resolveRequest(uri)
      expect(request.findings).toContainEqual(
        expect.objectContaining({ code, severity: 'error', area, step: 'request' }),
      )

      await wallet.close()
      await open({ strict: { enabled: true, areas: [area] } })
      const refused = await wallet.presentation.resolveRequest(uri).catch((caught: unknown) => caught)
      expect(refused).toBeInstanceOf(StrictModeError)
      expect(refused).toMatchObject({ errorCode: strictCode })
      expect((refused as StrictModeError).findings).toContainEqual(expect.objectContaining({ code }))
      expect(await wallet.exchanges.get((refused as StrictModeError).exchangeId ?? '')).toMatchObject({
        status: 'failed',
        error: { name: 'StrictModeError', code: strictCode },
      })
      await wallet.close()
      await open()
      return wallet.presentation.resolveRequest(uri)
    }

    const kbJwtOf = (received: ReceivedResponse | undefined) =>
      sdJwtPresentation(presentationOf(received, 'pid-sd-jwt')).kbJwt

    it('presents to a verifier whose Request Object signature does not verify, refused in strict mode as invalid_request_object', async () => {
      const uri = tampered(await byValue({}))
      const request = await expectReported(uri, {
        code: 'trust.verifier.signature_invalid',
        area: 'trust',
        strictCode: 'invalid_request_object',
      })
      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'x509_san_dns',
        clientId: `x509_san_dns:${FAKE_VERIFIER_HOST}`,
        signer: { method: 'x5c', thumbprint: expect.any(String) },
        trust: { status: 'invalid', reason: expect.stringContaining('does not verify with the key of its x5c leaf') },
      })
      expect(request.findings.find(({ code }) => code === 'trust.verifier.signature_invalid')?.spec).toBe(
        'RFC 9101 §6.2',
      )

      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: `x509_san_dns:${FAKE_VERIFIER_HOST}` })
    })

    it('reports a DID Request Object whose signature does not verify', async () => {
      const uri = tampered(await byValue({}, { clientIdPrefix: 'decentralized_identifier' }))
      const request = await expectReported(uri, {
        code: 'trust.verifier.signature_invalid',
        area: 'trust',
        strictCode: 'invalid_request_object',
      })
      expect(request.verifier).toMatchObject({ signer: { method: 'did' }, trust: { status: 'invalid' } })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it.each<[string, Record<string, unknown>, FakeRequestOptions['clientIdPrefix']]>([
      ['an x509_hash that is not the hash of its certificate', { client_id: 'x509_hash:not-the-hash' }, 'x509_hash'],
      [
        'an x509_san_dns name its certificate does not carry',
        { client_id: 'x509_san_dns:elsewhere.medusa.test' },
        'x509_san_dns',
      ],
      [
        'a decentralized_identifier its signer is not',
        { client_id: 'decentralized_identifier:did:example:elsewhere' },
        'decentralized_identifier',
      ],
    ])(
      'presents under %s, the client id as sent, refused in strict mode as invalid_request',
      async (_case, parameters, clientIdPrefix) => {
        const uri = await byValue(parameters, { ...(clientIdPrefix && { clientIdPrefix }) })
        const request = await expectReported(uri, {
          code: 'trust.verifier.client_id_mismatch',
          area: 'trust',
          strictCode: 'invalid_request',
        })
        expect(request.verifier).toMatchObject({ clientId: parameters.client_id, trust: { status: 'invalid' } })
        expect(request.findings.find(({ code }) => code === 'trust.verifier.client_id_mismatch')?.spec).toBe(
          'OpenID4VP 1.0 §5.9.3',
        )

        await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
        expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: parameters.client_id })
      },
    )

    it('presents under a redirect_uri client id that is not the response_uri', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'plain',
        parameters: { client_id: 'redirect_uri:https://elsewhere.medusa.test/response' },
      })
      const request = await expectReported(uri, {
        code: 'trust.verifier.client_id_mismatch',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it('presents under a verifier_attestation client id without a Verifier Attestation', async () => {
      const uri = await byValue({ client_id: `verifier_attestation:${FAKE_VERIFIER_HOST}` })
      const request = await expectReported(uri, {
        code: 'trust.verifier_attestation.missing',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.verifier).toMatchObject({
        signer: { method: 'verifier_attestation', alg: 'ES256' },
        trust: { status: 'invalid', reason: expect.stringContaining('no Verifier Attestation JWT') },
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it.each<[string, Record<string, unknown>, Record<string, unknown>, string]>([
      ['an expired Request Object', { exp: Math.floor(Date.now() / 1000) - 60 }, {}, 'vp.request_object.expired'],
      [
        'a Request Object not valid yet',
        { nbf: Math.floor(Date.now() / 1000) + 3600 },
        {},
        'vp.request_object.not_yet_valid',
      ],
      ['a Request Object typ other than oauth-authz-req+jwt', {}, { typ: 'JWT' }, 'vp.request_object.typ'],
    ])(
      'presents to %s, whoever signed it, refused in strict mode as invalid_request_object',
      async (_case, parameters, header, code) => {
        const request = await expectReported(await byValue(parameters, { header }), {
          code,
          area: 'presentation',
          strictCode: 'invalid_request_object',
        })
        expect(request.verifier.trust.status).not.toBe('invalid')
        await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      },
    )

    it.each(['by_value', 'by_reference'] as const)(
      'presents %s under the Request Object client_id when the request names another, refused in strict mode as invalid_request',
      async (delivery) => {
        const { uri, payload } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, delivery })
        const outer = new URL(uri)
        outer.searchParams.set('client_id', 'x509_hash:not-the-signed-one')
        const request = await expectReported(outer.toString(), {
          code: 'vp.request.client_id_mismatch',
          area: 'presentation',
          strictCode: 'invalid_request',
        })
        expect(request.findings.find(({ code }) => code === 'vp.request.client_id_mismatch')).toMatchObject({
          message: expect.stringContaining(`"x509_hash:not-the-signed-one" is not the Request Object's`),
          spec: 'OpenID4VP 1.0 §5, RFC 9101 §5',
        })
        expect(request.verifier).toMatchObject({ clientId: payload.client_id, trust: { status: 'unknown' } })

        await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
        expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: payload.client_id })
      },
    )

    /** A warning: reported, and answered in strict mode for its area too. */
    async function expectWarned(uri: string, code: string) {
      const request = await wallet.presentation.resolveRequest(uri)
      expect(request.findings).toContainEqual(
        expect.objectContaining({ code, severity: 'warning', area: 'trust', step: 'request' }),
      )
      await wallet.close()
      await open({ strict: { enabled: true, areas: ['trust'] } })
      await expect(wallet.presentation.resolveRequest(uri)).resolves.toMatchObject({
        findings: expect.arrayContaining([expect.objectContaining({ code })]),
      })
      await wallet.close()
      await open()
      return wallet.presentation.resolveRequest(uri)
    }

    it('presents to a signed request under client id prefix redirect_uri, with a warning strict mode answers', async () => {
      // §5.9.3: such a request "cannot be signed", which is no MUST.
      const request = await expectWarned(
        await byValue({ client_id: `redirect_uri:${FAKE_RESPONSE_URI}` }),
        'trust.verifier.redirect_uri_signed',
      )
      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'redirect_uri',
        signer: { method: 'x5c', thumbprint: expect.any(String) },
        trust: { status: 'unknown' },
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: `redirect_uri:${FAKE_RESPONSE_URI}` })
    })

    it('presents under a client id prefix medusa does not answer, with a warning strict mode answers', async () => {
      // OpenID4VP 1.0 has no x509_san_uri: a draft 24 request (no vp_formats_supported) is the one that names it.
      const uri = await byValue({ client_id: `x509_san_uri:${FAKE_RESPONSE_URI}`, client_metadata: undefined })
      const request = await expectWarned(uri, 'trust.verifier.client_id_prefix_unsupported')
      expect(request.findings).toContainEqual(expect.objectContaining({ spec: 'OpenID4VP 1.0 §5.9.2' }))
      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'x509_san_uri',
        clientId: `x509_san_uri:${FAKE_RESPONSE_URI}`,
        signer: { method: 'x5c' },
        trust: { status: 'unknown', reason: expect.stringContaining('x509_san_uri') },
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it('presents under an x509_san_dns client id whose Request Object carries no x5c, unauthenticated', async () => {
      const uri = await byValue({}, { header: { x5c: undefined } })
      const request = await expectReported(uri, {
        code: 'trust.verifier.x5c_missing',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.verifier).toMatchObject({
        clientId: `x509_san_dns:${FAKE_VERIFIER_HOST}`,
        trust: { status: 'invalid', reason: expect.stringContaining('carries no x5c') },
      })
      expect(request.verifier.signer).toBeUndefined()
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it('presents under an x509_san_dns client id whose x5c leaf cannot be read, unauthenticated', async () => {
      const uri = await byValue({}, { header: { x5c: ['bm90IGEgY2VydGlmaWNhdGU'] } })
      const request = await expectReported(uri, {
        code: 'trust.verifier.x5c_leaf_unreadable',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.verifier).toMatchObject({
        signer: { method: 'x5c', chain: [] },
        trust: { status: 'invalid', reason: expect.stringContaining('cannot be read') },
      })
      expect(request.verifier.signer?.thumbprint).toBeUndefined()
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    // @openid4vc/openid4vp refuses a Request Object without kid: medusa reports it, a warning without metadata
    // to say whether one is required, and checks the rest.
    it('presents under an openid_federation client id whose Request Object names no kid', async () => {
      const uri = await byValue({ client_id: `openid_federation:${FAKE_VERIFIER}` })
      const request = await expectReported(uri, {
        code: 'trust.verifier.federation_metadata_missing',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.findings).toContainEqual(
        expect.objectContaining({ code: 'trust.verifier.federation_kid_missing', severity: 'warning' }),
      )
      expect(request.verifier).toMatchObject({ signer: { method: 'federation', entityId: FAKE_VERIFIER } })
      // §5.9.3: the request's client_metadata is never used, even when the federation gives none.
      expect(request.raw.client_metadata).toBeUndefined()
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    const ORIGIN_CLIENT_ID = 'origin:https://verifier.medusa.test'

    it('presents under client id prefix origin outside the DC API, which §5.9.3 has the wallet refuse', async () => {
      const request = await expectReported(await byValue({ client_id: ORIGIN_CLIENT_ID }), {
        code: 'trust.verifier.origin_outside_dc_api',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.findings.find(({ code }) => code === 'trust.verifier.origin_outside_dc_api')?.spec).toBe(
        'OpenID4VP 1.0 §5.9.3',
      )
      expect(request.verifier).toMatchObject({
        clientIdPrefix: 'origin',
        clientId: ORIGIN_CLIENT_ID,
        signer: { method: 'x5c', thumbprint: expect.any(String) },
        trust: { status: 'unknown', reason: expect.stringContaining('outside the DC API') },
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: ORIGIN_CLIENT_ID })
    })

    it('presents an mdoc by direct_post.jwt under client id prefix origin, bound to that client id', async () => {
      const uri = await byValue(
        { client_id: ORIGIN_CLIENT_ID },
        { dcqlQuery: FAKE_MDOC_PID_QUERY, responseMode: 'direct_post.jwt' },
      )
      const request = await wallet.presentation.resolveRequest(uri)

      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })

      const [received] = verifier.responses
      expect(received?.encrypted).toBe(true)
      const { payload } = decodedRequest(uri)
      const [key] = (payload.client_metadata as { jwks: { keys: unknown[] } }).jwks.keys
      const verified = (clientId: string) =>
        MdocDeviceResponse.fromBase64Url(String(presentationOf(received, 'pid-mdoc'))).verify(
          testIssuer.credo.context,
          {
            trustedCertificates: [testIssuer.signerCertificate()],
            sessionTranscriptOptions: {
              type: 'openId4Vp',
              clientId,
              responseUri: FAKE_RESPONSE_URI,
              verifierGeneratedNonce: String(payload.nonce),
              encryptionJwk: Kms.PublicJwk.fromUnknown(key),
            },
          },
        )
      await expect(verified(ORIGIN_CLIENT_ID)).resolves.toMatchObject({ documents: [{ documentIndex: 0 }] })
      await expect(verified('x509_hash:https://verifier.medusa.test')).rejects.toThrow()
    })

    it.each(['direct_post', 'direct_post.jwt'] as const)(
      'declines a request under client id prefix origin by %s',
      async (responseMode) => {
        const uri = await byValue({ client_id: ORIGIN_CLIENT_ID }, { responseMode })

        const result = await wallet.presentation.decline(await wallet.presentation.resolveRequest(uri))

        expect(result).toMatchObject({ error: 'access_denied', verifierResponse: { status: 200 } })
        expect(verifier.responses).toMatchObject([
          { payload: { error: 'access_denied' }, encrypted: responseMode === 'direct_post.jwt' },
        ])
      },
    )

    it('presents to an unsigned request under client id prefix origin outside the DC API', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'plain',
        parameters: { client_id: ORIGIN_CLIENT_ID },
      })
      const request = await expectReported(uri, {
        code: 'trust.verifier.origin_outside_dc_api',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.verifier).toEqual({
        clientIdPrefix: 'origin',
        clientId: ORIGIN_CLIENT_ID,
        trust: { status: 'unknown', reason: expect.stringContaining('origin'), checkedAt: expect.any(String) },
      })
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
    })

    it('reports every other finding of a request under client id prefix origin, in the request and its exchange', async () => {
      const uri = tampered(
        await byValue(
          { client_id: ORIGIN_CLIENT_ID, exp: Math.floor(Date.now() / 1000) - 60 },
          {
            header: { typ: 'JWT' },
            transactionData: [{ type: 'payment', credential_ids: ['pid-sd-jwt'] }],
          },
        ),
      )
      const request = await wallet.presentation.resolveRequest(uri)
      const codes = [
        'trust.verifier.origin_outside_dc_api',
        'trust.verifier.signature_invalid',
        'vp.request_object.expired',
        'vp.request_object.typ',
        'vp.transaction_data.unknown_type',
      ]
      expect(request.findings.map(({ code }) => code)).toEqual(expect.arrayContaining(codes))
      expect(request.verifier.trust).toMatchObject({ status: 'invalid' })

      const result = await wallet.presentation.present(request)
      expect(result).toMatchObject({ ok: true })
      const exchange = await wallet.exchanges.get(result.exchangeId)
      expect(exchange?.findings.map(({ code }) => code)).toEqual(expect.arrayContaining(codes))
    })

    it('presents to a pre-registered verifier, which medusa knows none of', async () => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'plain',
        parameters: { client_id: 'medusa-test-verifier' },
      })
      const request = await expectReported(uri, {
        code: 'trust.verifier.pre_registered_unknown',
        area: 'trust',
        strictCode: 'invalid_request',
      })
      expect(request.verifier).toEqual({
        clientIdPrefix: 'pre-registered',
        clientId: 'medusa-test-verifier',
        trust: { status: 'unknown', reason: expect.stringContaining('pre-registered'), checkedAt: expect.any(String) },
      })
      expect(request.findings.find(({ code }) => code === 'trust.verifier.pre_registered_unknown')?.spec).toBe(
        'OpenID4VP 1.0 §5.9.2',
      )
      await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      expect(kbJwtOf(verifier.responses[0])).toMatchObject({ aud: 'medusa-test-verifier' })
    })

    it('reports a direct_post.jwt request whose client_metadata gives no key to encrypt to, and cannot present it', async () => {
      const { uri, payload } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'by_value',
        responseMode: 'direct_post.jwt',
      })
      const { jwks: _, ...withoutKeys } = payload.client_metadata as Record<string, unknown>
      const bare = await byValue({ client_metadata: withoutKeys }, { responseMode: 'direct_post.jwt' })
      expect(uri).not.toBe(bare)
      const request = await expectReported(bare, {
        code: 'vp.client_metadata.encryption_key_missing',
        area: 'presentation',
        strictCode: 'invalid_request',
      })
      expect(request.findings.find(({ code }) => code === 'vp.client_metadata.encryption_key_missing')).toMatchObject({
        message: expect.stringContaining('no key to encrypt a direct_post.jwt response to'),
        spec: 'OpenID4VP 1.0 §8.3',
      })

      const error = await wallet.presentation.present(request).catch((caught: unknown) => caught)
      expect(error).toBeInstanceOf(PresentationError)
      expect(error).toMatchObject({
        errorCode: 'invalid_request',
        message: expect.stringContaining('no key to encrypt a direct_post.jwt response to'),
      })
      expect(verifier.responses).toEqual([])
    })
  })

  describe('present', () => {
    const cells: Array<[NonNullable<FakeRequestOptions['delivery']>, FakeClientIdPrefix]> = [
      ['plain', 'redirect_uri'],
      ['by_value', 'x509_san_dns'],
      ['by_value', 'x509_hash'],
      ['by_value', 'decentralized_identifier'],
      ['by_reference', 'x509_san_dns'],
      ['by_reference', 'x509_hash'],
      ['by_reference', 'decentralized_identifier'],
    ]

    for (const responseMode of ['direct_post', 'direct_post.jwt'] as const) {
      it.each(cells)(`presents an SD-JWT VC ${responseMode}, %s under %s`, async (delivery, clientIdPrefix) => {
        const { uri, payload, request } = await resolve({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          delivery,
          clientIdPrefix,
          responseMode,
        })

        const result = await wallet.presentation.present(request)

        expect(result).toEqual({
          exchangeId: expect.any(String),
          ok: true,
          verifierResponse: { status: 200, body: {} },
          presentedCredentialIds: [sdJwt.id],
          choice: {
            credentials: {
              'pid-sd-jwt': {
                credentialId: sdJwt.id,
                disclosedPaths: request.matches['pid-sd-jwt']?.[0]?.disclosedPaths,
              },
            },
          },
          findings: expect.any(Array),
        })
        const received = verifier.responses.at(-1)
        expect(received?.encrypted).toBe(responseMode === 'direct_post.jwt')
        expect(received?.payload.state).toBe(payload.state)
        const { disclosed, kbJwt } = sdJwtPresentation(presentationOf(received, 'pid-sd-jwt'))
        expect(disclosed.sort()).toEqual(['family_name', 'given_name'])
        expect(kbJwt).toMatchObject({ aud: verifier.clientId(clientIdPrefix), nonce: payload.nonce })

        const exchange = await wallet.exchanges.get(result.exchangeId)
        expect(exchange).toMatchObject({
          kind: 'verification',
          status: 'succeeded',
          request: uri,
          counterparty: verifier.clientId(clientIdPrefix),
          credentialIds: [sdJwt.id],
          verifierTrust: request.verifier.trust,
        })
        expect(exchange?.error).toBeUndefined()
        expect(exchange?.steps.map(({ name }) => name)).toEqual(['request', 'presentation'])
        const posted = exchange?.steps[1]?.messages.at(-1)
        expect(posted?.request).toMatchObject({ method: 'POST', url: FAKE_RESPONSE_URI })
        expect(posted?.response?.status).toBe(200)
        if (responseMode === 'direct_post.jwt') {
          expect(posted?.request.body).toMatch(/^response=/)
          expect(JSON.parse(posted?.request.plaintext ?? '{}')).toMatchObject({ state: payload.state })
        } else {
          expect(posted?.request.plaintext).toBeUndefined()
        }
      })
    }

    it.each(['direct_post', 'direct_post.jwt'] as const)('presents an mdoc %s', async (responseMode) => {
      const { request } = await resolve({ dcqlQuery: FAKE_MDOC_PID_QUERY, clientIdPrefix: 'x509_hash', responseMode })

      expect(request.matches['pid-mdoc']).toEqual([
        {
          credentialId: mdoc.id,
          disclosedPaths: [
            [PID_DOCTYPE, 'given_name'],
            [PID_DOCTYPE, 'family_name'],
          ],
        },
      ])
      const result = await wallet.presentation.present(request)

      expect(result.presentedCredentialIds).toEqual([mdoc.id])
      expect(mdocElements(presentationOf(verifier.responses.at(-1), 'pid-mdoc')).sort()).toEqual([
        'family_name',
        'given_name',
      ])
    })

    it('discloses what the choice adds, and follows the choice of credential', async () => {
      const { request } = await resolve({
        dcqlQuery: {
          credentials: [...FAKE_SD_JWT_PID_QUERY.credentials, ...FAKE_MDOC_PID_QUERY.credentials],
        },
      })

      const result = await wallet.presentation.present(request, {
        choice: {
          credentials: {
            'pid-sd-jwt': { credentialId: sdJwt.id, disclosedPaths: [['given_name'], ['family_name'], ['address']] },
            'pid-mdoc': { credentialId: mdoc.id, disclosedPaths: [[PID_DOCTYPE]] },
          },
        },
      })

      const received = verifier.responses.at(-1)
      expect(sdJwtPresentation(presentationOf(received, 'pid-sd-jwt')).disclosed.sort()).toEqual([
        'address',
        'family_name',
        'given_name',
      ])
      expect(mdocElements(presentationOf(received, 'pid-mdoc')).sort()).toEqual([
        'birth_date',
        'family_name',
        'given_name',
      ])
      expect(result.presentedCredentialIds).toEqual([sdJwt.id, mdoc.id])
    })

    it('presents a newer credential first, and an older one when chosen', async () => {
      const newer = await receive('pid-sd-jwt')
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      expect(request.matches['pid-sd-jwt']?.map(({ credentialId }) => credentialId)).toEqual([newer.id, sdJwt.id])
      const result = await wallet.presentation.present(request, {
        choice: { credentials: { 'pid-sd-jwt': { credentialId: sdJwt.id } } },
      })
      expect(result.presentedCredentialIds).toEqual([sdJwt.id])
    })

    it.each<[string, Record<string, { credentialId: string; disclosedPaths?: Array<Array<string | number>> }>, RegExp]>(
      [
        ['an empty choice', {}, /presents no credential/],
        ['a query the request does not have', { other: { credentialId: 'x' } }, /no query other/],
        ['a credential that is not a candidate', { 'pid-sd-jwt': { credentialId: 'not-held' } }, /does not satisfy/],
        [
          'a claim the credential lacks',
          { 'pid-sd-jwt': { credentialId: 'SD', disclosedPaths: [['given_name'], ['family_name'], ['nationality']] } },
          /has no claim \["nationality"\]/,
        ],
        [
          'paths that do not cover the claim set',
          { 'pid-sd-jwt': { credentialId: 'SD', disclosedPaths: [['given_name']] } },
          /do not cover a claim set/,
        ],
      ],
    )('refuses %s, telling the verifier nothing', async (_name, credentials, message) => {
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })
      const choice = {
        credentials: Object.fromEntries(
          Object.entries(credentials).map(([queryId, selection]) => [
            queryId,
            { ...selection, credentialId: selection.credentialId === 'SD' ? sdJwt.id : selection.credentialId },
          ]),
        ),
      }

      const error = (await wallet.presentation
        .present(request, { choice, notifyVerifier: true })
        .catch((caught: unknown) => caught)) as PresentationError

      expect(error).toBeInstanceOf(PresentationError)
      expect(error).toMatchObject({ response: undefined, errorCode: undefined, sentErrorResponse: undefined })
      expect(error.message).toMatch(message)
      expect(verifier.responses).toEqual([])
      expect(await wallet.exchanges.get(error.exchangeId ?? '')).toMatchObject({
        status: 'failed',
        credentialIds: [],
        error: { name: 'PresentationError' },
      })
    })

    it('refuses a choice that does not satisfy the request', async () => {
      const { request } = await resolve({
        dcqlQuery: { credentials: [...FAKE_SD_JWT_PID_QUERY.credentials, ...FAKE_MDOC_PID_QUERY.credentials] },
      })

      await expect(
        wallet.presentation.present(request, { choice: { credentials: { 'pid-mdoc': { credentialId: mdoc.id } } } }),
      ).rejects.toThrow(/does not answer the queries pid-sd-jwt/)
    })

    it('fails with PresentationError carrying the answer when the verifier refuses', async () => {
      verifier.refuse(400, { error: 'invalid_request', error_description: 'refused by the test' })
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      const error = (await wallet.presentation.present(request).catch((caught: unknown) => caught)) as PresentationError

      const response = { status: 400, body: { error: 'invalid_request', error_description: 'refused by the test' } }
      expect(error).toBeInstanceOf(PresentationError)
      expect(error).toMatchObject({ response, errorCode: undefined })
      const exchange = await wallet.exchanges.get(error.exchangeId ?? '')
      expect(exchange).toMatchObject({
        status: 'failed',
        credentialIds: [sdJwt.id],
        error: { name: 'PresentationError', detail: response },
      })
    })

    it('logs each answer to one request as an exchange of its own', async () => {
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, requestUriMethod: 'post' })

      const first = await wallet.presentation.present(request)
      const second = await wallet.presentation.decline(request)

      expect(first.exchangeId).not.toBe(second.exchangeId)
      const exchanges = await verifications()
      expect(exchanges.map(({ id }) => id).sort()).toEqual([first.exchangeId, second.exchangeId].sort())
      for (const exchange of exchanges) {
        expect(exchange.steps.map(({ name }) => name)).toEqual(['request', 'presentation'])
        // Each starts from the findings of the request; only the presentation was answered without redirect_uri.
        expect(exchange.findings.map(({ code }) => code)).toEqual([
          'vp.request_object.not_encrypted',
          UNCHECKED,
          'vp.response.unencrypted',
          ...HAIP_UNMET_BY_DEFAULT,
          ...(exchange.id === first.exchangeId ? ['vp.response.no_redirect_uri'] : []),
          HAIP_SUMMARY,
        ])
      }
    })

    describe('no credential satisfies the request', () => {
      const unknownType = {
        credentials: [{ id: 'diploma', format: 'dc+sd-jwt', meta: { vct_values: ['urn:example:diploma'] } }],
      }

      it('fails with NoMatchingCredentialError, telling the verifier nothing by default', async () => {
        const { request } = await resolve({ dcqlQuery: unknownType })

        const error = (await wallet.presentation.present(request).catch((caught: unknown) => caught)) as Exchange
        expect(error).toBeInstanceOf(NoMatchingCredentialError)
        expect(error).toMatchObject({ queryIds: ['diploma'], errorCode: 'access_denied', sentErrorResponse: undefined })
        expect(verifier.responses).toEqual([])
        expect(
          await wallet.exchanges.get((error as unknown as NoMatchingCredentialError).exchangeId ?? ''),
        ).toMatchObject({
          status: 'failed',
          error: { name: 'NoMatchingCredentialError' },
        })
      })

      it.each(['direct_post', 'direct_post.jwt'] as const)(
        'sends access_denied by %s with notifyVerifier',
        async (responseMode) => {
          const { request, payload } = await resolve({ dcqlQuery: unknownType, responseMode })

          const error = (await wallet.presentation
            .present(request, { notifyVerifier: true })
            .catch((caught: unknown) => caught)) as NoMatchingCredentialError

          expect(error).toBeInstanceOf(NoMatchingCredentialError)
          // As a decline: the verifier cannot tell that the wallet holds nothing that matches (§15.4.1).
          expect(error.sentErrorResponse).toEqual({
            error: 'access_denied',
            verifierResponse: { status: 200, body: {} },
          })
          expect(verifier.responses.map(({ payload: sent, encrypted }) => ({ sent, encrypted }))).toEqual([
            {
              sent: { error: 'access_denied', state: payload.state },
              encrypted: responseMode === 'direct_post.jwt',
            },
          ])
        },
      )

      it('answers vp_formats_not_supported for a format medusa does not present', async () => {
        const { request } = await resolve({
          dcqlQuery: { credentials: [{ id: 'vc', format: 'jwt_vc_json', meta: { type_values: [['Diploma']] } }] },
        })

        await expect(wallet.presentation.present(request, { notifyVerifier: true })).rejects.toMatchObject({
          name: 'NoMatchingCredentialError',
          errorCode: 'vp_formats_not_supported',
          sentErrorResponse: { error: 'vp_formats_not_supported' },
        })
        expect(verifier.responses.map(({ payload }) => payload.error)).toEqual(['vp_formats_not_supported'])
      })
    })

    describe('transaction_data', () => {
      const payment = { type: 'payment', credential_ids: ['pid-sd-jwt'], amount: '42 EUR' }

      it('signs its hash into the KB-JWT of the SD-JWT VC that answers its query', async () => {
        const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, transactionData: [payment] })

        await wallet.presentation.present(request)

        const { kbJwt } = sdJwtPresentation(presentationOf(verifier.responses.at(-1), 'pid-sd-jwt'))
        const encoded = request.transactionData?.[0]?.encoded ?? ''
        const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(encoded))).toString(
          'base64url',
        )
        expect(kbJwt).toMatchObject({ transaction_data_hashes: [hash], transaction_data_hashes_alg: 'sha-256' })
      })

      it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
        ['an mdoc', FAKE_MDOC_PID_QUERY, { type: 'payment', credential_ids: ['pid-mdoc'] }],
        [
          'a query without holder binding',
          {
            credentials: [{ ...FAKE_SD_JWT_PID_QUERY.credentials[0], require_cryptographic_holder_binding: false }],
          },
          payment,
        ],
      ])(
        'refuses it on %s as invalid_transaction_data, telling the verifier when asked',
        async (_name, dcqlQuery, entry) => {
          const { request } = await resolve({ dcqlQuery, transactionData: [entry] })

          const quiet = (await wallet.presentation
            .present(request)
            .catch((caught: unknown) => caught)) as PresentationError
          expect(quiet).toBeInstanceOf(PresentationError)
          expect(quiet).toMatchObject({ errorCode: 'invalid_transaction_data', response: undefined })
          expect(verifier.responses).toEqual([])

          const told = (await wallet.presentation
            .present(request, { notifyVerifier: true })
            .catch((caught: unknown) => caught)) as PresentationError
          expect(told.sentErrorResponse).toMatchObject({
            error: 'invalid_transaction_data',
            verifierResponse: { status: 200 },
          })
          expect(verifier.responses.map(({ payload }) => payload.error)).toEqual(['invalid_transaction_data'])
        },
      )
    })
  })

  describe('verification log', () => {
    // The wallet's own keys never reach the log: no private JWK member anywhere.
    const expectNoPrivateKey = (exchange: Exchange | undefined) => expect(JSON.stringify(exchange)).not.toMatch(/"d":/)

    it('records the request object, the verifier, the matching and the presentation sent, decoded', async () => {
      const { uri, payload, requestObject, request } = await (async () => {
        const made = await verifier.request({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          clientIdPrefix: 'x509_hash',
          responseMode: 'direct_post.jwt',
        })
        return { ...made, request: await wallet.presentation.resolveRequest(made.uri) }
      })()

      const result = await wallet.presentation.present(request)

      const exchange = await wallet.exchanges.get(result.exchangeId)
      const log = exchange?.verification
      expect(log?.request).toMatchObject({
        parameters: { client_id: payload.client_id, request_uri: expect.any(String) },
        requestObject: { jwt: requestObject, header: { typ: 'oauth-authz-req+jwt', x5c: expect.any(Array) } },
        payload: { nonce: payload.nonce, client_metadata: payload.client_metadata, dcql_query: payload.dcql_query },
        resolved: { verifier: request.verifier, responseMode: 'direct_post.jwt', matches: request.matches },
        matching: [{ queryId: 'pid-sd-jwt', candidates: [sdJwt.id], rejected: expect.any(Array) }],
      })
      expect(log?.request.requestObject?.chain).toBeUndefined()
      expect(log?.request.resolved).not.toHaveProperty('raw')

      const [presented] = log?.presentation?.vpToken?.['pid-sd-jwt'] ?? []
      expect(presented?.format).toBe('dc+sd-jwt')
      if (presented?.format !== 'dc+sd-jwt') throw new Error('not an SD-JWT VC')
      expect(presented.encoded).toBe(presentationOf(verifier.responses.at(-1), 'pid-sd-jwt'))
      expect(presented.disclosures.map(({ name }) => name).sort()).toEqual(['family_name', 'given_name'])
      expect(
        presented.disclosures.every(({ digest }) =>
          (presented.issuerSigned.payload._sd as string[]).includes(digest ?? ''),
        ),
      ).toBe(true)
      expect(presented.keyBinding?.payload).toMatchObject({ aud: verifier.clientId('x509_hash'), nonce: payload.nonce })
      expect(log?.presentation).toMatchObject({
        choice: result.choice,
        payload: { state: payload.state, vp_token: { 'pid-sd-jwt': [presented.encoded] } },
        encryption: {
          alg: 'ECDH-ES',
          enc: expect.any(String),
          header: { epk: { kty: 'EC', crv: 'P-256' } },
          verifierJwk: { kty: 'EC', crv: 'P-256' },
          verifierJwkThumbprint: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
        },
      })
      expect(log?.presentation?.encryption?.verifierJwk).not.toHaveProperty('d')
      expect(log).toMatchObject({ verifierResponse: { status: 200, body: {} } })
      expect(log?.errorResponse).toBeUndefined()
      expect(exchange?.request).toBe(uri)
      expectNoPrivateKey(exchange)
    })

    it('records an mdoc DeviceResponse, decoded', async () => {
      const { request } = await resolve({ dcqlQuery: FAKE_MDOC_PID_QUERY, clientIdPrefix: 'x509_hash' })

      const result = await wallet.presentation.present(request)

      const log = (await wallet.exchanges.get(result.exchangeId))?.verification
      const [presented] = log?.presentation?.vpToken?.['pid-mdoc'] ?? []
      expect(presented).toMatchObject({
        format: 'mso_mdoc',
        version: '1.0',
        status: 0,
        documents: [
          {
            docType: PID_DOCTYPE,
            issuerSigned: { [PID_DOCTYPE]: { given_name: 'Ada', family_name: 'Lovelace' } },
            deviceAuth: 'deviceSignature',
          },
        ],
      })
      expect(log?.presentation?.encryption).toBeUndefined()
    })

    it('records where each transaction_data hash went', async () => {
      const payment = { type: 'payment', credential_ids: ['pid-sd-jwt'], amount: '42 EUR' }
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, transactionData: [payment] })

      const result = await wallet.presentation.present(request)

      const { kbJwt } = sdJwtPresentation(presentationOf(verifier.responses.at(-1), 'pid-sd-jwt'))
      const log = (await wallet.exchanges.get(result.exchangeId))?.verification
      expect(log?.request.resolved?.transactionData?.[0]?.decoded).toMatchObject(payment)
      expect(log?.presentation?.transactionData).toEqual([
        {
          index: 0,
          type: 'payment',
          queryId: 'pid-sd-jwt',
          credentialId: sdJwt.id,
          hashAlgorithm: 'sha-256',
          hash: (kbJwt.transaction_data_hashes as string[])[0],
        },
      ])
    })

    it('records why each credential is not a candidate', async () => {
      const { request } = await resolve({
        dcqlQuery: {
          credentials: [
            { id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [PID_VCT] }, claims: [{ path: ['nationality'] }] },
          ],
        },
      })

      const error = (await wallet.presentation
        .present(request)
        .catch((caught: unknown) => caught)) as NoMatchingCredentialError
      const exchange = await wallet.exchanges.get(error.exchangeId ?? '')

      expect(exchange?.error).toMatchObject({ name: 'NoMatchingCredentialError', code: 'access_denied' })
      expect(exchange?.verification?.request.matching).toEqual([
        {
          queryId: 'pid',
          candidates: [],
          rejected: expect.arrayContaining([
            { credentialId: sdJwt.id, reasons: [expect.stringMatching(/^claim \["nationality"\]/)] },
            { credentialId: mdoc.id, reasons: [expect.stringMatching(/^its format or type does not match/)] },
          ]),
        },
      ])
      expect(exchange?.verification?.errorResponse).toBeUndefined()
    })

    it.each(['direct_post', 'direct_post.jwt'] as const)('records a decline by %s', async (responseMode) => {
      verifier.answer = () => Response.json({ redirect_uri: 'https://verifier.medusa.test/done' })
      const { payload, request } = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        clientIdPrefix: 'x509_hash',
        responseMode,
      })

      const result = await wallet.presentation.decline(request, { errorDescription: 'not today' })

      const exchange = await wallet.exchanges.get(result.exchangeId)
      expect(exchange?.error).toBeUndefined()
      expect(exchange?.verification).toMatchObject({
        errorResponse: {
          error: 'access_denied',
          errorDescription: 'not today',
          payload: { error: 'access_denied', error_description: 'not today', state: payload.state },
          verifierResponse: { status: 200 },
        },
        verifierResponse: { status: 200, body: { redirect_uri: 'https://verifier.medusa.test/done' } },
        redirectUri: 'https://verifier.medusa.test/done',
      })
      expect(exchange?.verification?.presentation).toBeUndefined()
      if (responseMode === 'direct_post.jwt') {
        expect(exchange?.verification?.errorResponse?.encryption).toMatchObject({
          alg: 'ECDH-ES',
          verifierJwkThumbprint: expect.any(String),
        })
      } else {
        expect(exchange?.verification?.errorResponse?.encryption).toBeUndefined()
      }
      expectNoPrivateKey(exchange)
    })

    it('records a refusal by the verifier with the code its answer carries', async () => {
      verifier.refuse(400, { error: 'invalid_request', error_description: 'nonce reused' })
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      const error = (await wallet.presentation.present(request).catch((caught: unknown) => caught)) as PresentationError

      const exchange = await wallet.exchanges.get(error.exchangeId ?? '')
      expect(exchange?.error).toMatchObject({ name: 'PresentationError', code: 'invalid_request' })
      expect(exchange?.verification).toMatchObject({
        presentation: { choice: expect.any(Object), vpToken: { 'pid-sd-jwt': [expect.any(Object)] } },
        verifierResponse: { status: 400, body: { error: 'invalid_request', error_description: 'nonce reused' } },
      })
    })

    it('records what a request that failed to resolve said, unverified, and the error response sent', async () => {
      const { requestObject, payload } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery: 'by_value',
        clientIdPrefix: 'x509_hash',
        transactionData: [{ type: 'payment', credential_ids: ['not-a-query'] }],
      })
      const refused = requestObject ?? ''
      const uri = `openid4vp://?${new URLSearchParams({ client_id: String(payload.client_id), request: refused })}`

      const error = (await wallet.presentation
        .resolveRequest(uri, { notifyVerifier: true })
        .catch((caught: unknown) => caught)) as PresentationRequestError

      const exchange = await wallet.exchanges.get(error.exchangeId ?? '')
      expect(exchange?.error).toMatchObject({ name: 'PresentationRequestError', code: 'invalid_transaction_data' })
      const log = exchange?.verification
      expect(log?.request).toMatchObject({
        parameters: { client_id: payload.client_id, request: refused },
        requestObject: {
          jwt: refused,
          header: { x5c: expect.any(Array) },
          chain: [{ subject: expect.any(String), der: expect.any(String) }],
        },
        payload: { nonce: payload.nonce, dcql_query: payload.dcql_query },
      })
      expect(log?.request.resolved).toBeUndefined()
      expect(log?.errorResponse).toMatchObject({
        error: 'invalid_transaction_data',
        payload: { error: 'invalid_transaction_data', state: payload.state },
        verifierResponse: { status: 200 },
      })
    })
  })

  describe('decline', () => {
    it.each(['direct_post', 'direct_post.jwt'] as const)(
      'sends access_denied by %s, and logs it',
      async (responseMode) => {
        const { uri, payload, request } = await resolve({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          clientIdPrefix: 'x509_hash',
          responseMode,
        })

        const result = await wallet.presentation.decline(request)

        expect(result).toEqual({
          exchangeId: expect.any(String),
          error: 'access_denied',
          verifierResponse: { status: 200, body: {} },
        })
        expect(verifier.responses).toEqual([
          {
            form: expect.any(Object),
            payload: { error: 'access_denied', state: payload.state },
            encrypted: responseMode === 'direct_post.jwt',
          },
        ])
        const exchange = await wallet.exchanges.get(result.exchangeId)
        expect(exchange).toMatchObject({
          kind: 'verification',
          status: 'succeeded',
          request: uri,
          counterparty: verifier.clientId('x509_hash'),
          credentialIds: [],
        })
        expect(exchange?.steps.map(({ name }) => name)).toEqual(['request', 'presentation'])
      },
    )

    it('sends the code and description given, and the redirect_uri the verifier answers', async () => {
      verifier.answer = () => Response.json({ redirect_uri: 'https://verifier.medusa.test/done' })
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, responseMode: 'direct_post.jwt' })

      const result = await wallet.presentation.decline(request, {
        error: 'invalid_request',
        errorDescription: 'declined by the test',
      })

      expect(result).toMatchObject({
        error: 'invalid_request',
        errorDescription: 'declined by the test',
        redirectUri: 'https://verifier.medusa.test/done',
      })
      expect(verifier.responses[0]?.payload).toMatchObject({
        error: 'invalid_request',
        error_description: 'declined by the test',
      })
    })

    it('fails with PresentationError carrying the answer when the verifier refuses the error response', async () => {
      verifier.refuse(400, { error: 'invalid_request' })
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      const error = (await wallet.presentation.decline(request).catch((caught: unknown) => caught)) as PresentationError

      expect(error).toBeInstanceOf(PresentationError)
      expect(error.response).toEqual({ status: 400, body: { error: 'invalid_request' } })
      expect(error.sentErrorResponse).toMatchObject({
        error: 'access_denied',
        failure: 'the verifier answered HTTP 400',
      })
      expect(await wallet.exchanges.get(error.exchangeId ?? '')).toMatchObject({ status: 'failed' })
    })

    it('refuses a code that is not an OpenID4VP error code', async () => {
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      await expect(wallet.presentation.decline(request, { error: 'nope' as never })).rejects.toThrow(
        'nope is not an OpenID4VP 1.0 §8.5 error code',
      )
      expect(verifier.responses).toEqual([])
    })
  })

  describe('checks Credo skips', () => {
    const codes = (request: ResolvedPresentationRequest) => request.findings.map(({ code }) => code)
    const found = (request: ResolvedPresentationRequest, code: string) =>
      request.findings.find((finding) => finding.code === code)

    it('reports a Request Object aud that is not the static discovery value, and one missing (§5.8)', async () => {
      const mismatch = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        parameters: { aud: 'https://wallet.example' },
      })
      expect(found(mismatch.request, 'vp.request_object.aud_mismatch')).toEqual({
        code: 'vp.request_object.aud_mismatch',
        severity: 'error',
        message: expect.stringContaining('"https://wallet.example", not https://self-issued.me/v2'),
        spec: 'OpenID4VP 1.0 §5.8',
        step: 'request',
        area: 'presentation',
      })
      const missing = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { aud: undefined } })
      expect(found(missing.request, 'vp.request_object.aud_missing')?.severity).toBe('warning')
      const listed = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        parameters: { aud: ['https://other.example', 'https://self-issued.me/v2'] },
      })
      expect(codes(listed.request).filter((code) => code.includes('aud'))).toEqual([])
    })

    it('reports a Request Object iat that is missing or in the future', async () => {
      const missing = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { iat: undefined } })
      expect(found(missing.request, 'vp.request_object.iat_missing')).toMatchObject({
        severity: 'warning',
        spec: 'RFC 7519 §4.1.6',
      })
      const future = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        parameters: { iat: Math.floor(Date.now() / 1000) + 3600 },
      })
      expect(found(future.request, 'vp.request_object.iat_future')?.severity).toBe('warning')
      // A plain request has no Request Object to check.
      const plain = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, delivery: 'plain' })
      expect(codes(plain.request).filter((code) => code.startsWith('vp.request_object.'))).toEqual([])
    })

    it('reports a state that is not URL safe, and no state when a query needs no holder binding (§5.3)', async () => {
      const unsafe = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { state: 'a b/c' } })
      expect(found(unsafe.request, 'vp.request.state_not_url_safe')).toMatchObject({
        severity: 'error',
        spec: 'OpenID4VP 1.0 §5.3',
      })
      const [query] = FAKE_SD_JWT_PID_QUERY.credentials
      const unbound = { credentials: [{ ...query, require_cryptographic_holder_binding: false }] }
      const stateless = await resolve({ dcqlQuery: unbound, parameters: { state: undefined } })
      expect(found(stateless.request, 'vp.request.state_missing')).toMatchObject({
        severity: 'error',
        message: expect.stringContaining('pid-sd-jwt'),
      })
      // Bound queries need no state.
      const bound = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { state: undefined } })
      expect(codes(bound.request).filter((code) => code.startsWith('vp.request.state'))).toEqual([])
    })

    it('reports a redirect_uri beside the response_uri (§8.2)', async () => {
      const { request } = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        parameters: { redirect_uri: `${FAKE_VERIFIER}/callback` },
      })
      expect(found(request, 'vp.request.redirect_uri_with_response_uri')).toMatchObject({
        severity: 'error',
        spec: 'OpenID4VP 1.0 §8.2',
      })
    })

    it('reports a request_uri served with another content type than application/oauth-authz-req+jwt', async () => {
      const { uri, requestObject } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })
      const requestUri = new URL(uri).searchParams.get('request_uri') ?? ''
      verifier.routes[requestUri] = () =>
        new Response(requestObject, { headers: { 'content-type': 'application/jwt' } })

      const request = await wallet.presentation.resolveRequest(uri)

      expect(found(request, 'vp.request_object.content_type')).toMatchObject({
        severity: 'error',
        message: expect.stringContaining('"application/jwt", not application/oauth-authz-req+jwt'),
      })
      // FakeVerifier's own answer has the right type.
      expect(codes((await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })).request)).not.toContain(
        'vp.request_object.content_type',
      )
    })

    it('reports transaction_data of a type medusa does not support, and still signs it (§5.1, §8.4)', async () => {
      const entry = { type: 'payment', credential_ids: ['pid-sd-jwt'], amount: '10 EUR' }
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, transactionData: [entry] })
      expect(found(request, 'vp.transaction_data.unknown_type')).toMatchObject({
        severity: 'error',
        message: expect.stringContaining('type "payment", which medusa does not support, nor its fields amount'),
        spec: 'OpenID4VP 1.0 §5.1, §8.4',
      })

      await wallet.presentation.present(request)
      const kbJwt = sdJwtPresentation(presentationOf(verifier.responses.at(-1), 'pid-sd-jwt')).kbJwt
      expect(kbJwt.transaction_data_hashes).toHaveLength(1)
    })

    it('reports claim ids a query repeats (§6.3), and a meta missing or not for the format (§6.1)', async () => {
      const [query] = FAKE_SD_JWT_PID_QUERY.credentials
      const repeated = await resolve({
        dcqlQuery: {
          credentials: [
            {
              ...query,
              claims: [
                { id: 'name', path: ['given_name'] },
                { id: 'name', path: ['family_name'] },
              ],
            },
          ],
        },
      })
      expect(found(repeated.request, 'vp.dcql.duplicate_claim_id')).toMatchObject({
        severity: 'error',
        message: 'the query pid-sd-jwt names the claim id name more than once',
      })
      const foreign = await resolve({
        dcqlQuery: { credentials: [{ ...query, meta: { doctype_value: 'eu.europa.ec.eudi.pid.1' } }] },
      })
      expect(found(foreign.request, 'vp.dcql.meta_not_applicable')).toMatchObject({
        severity: 'error',
        message: expect.stringMatching(/lacks vct_values and has doctype_value, not defined for the format$/),
      })
    })

    it('reports a response encryption key without alg (§8.3), and one an earlier request used', async () => {
      const first = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, responseMode: 'direct_post.jwt' })
      expect(codes(first.request)).toEqual([UNCHECKED, 'haip.client_id_prefix'])
      // The same request resolved again (inspect, then present) is not a reuse.
      expect(codes(await wallet.presentation.resolveRequest(first.uri))).toEqual([UNCHECKED, 'haip.client_id_prefix'])
      const second = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, responseMode: 'direct_post.jwt' })
      expect(found(second.request, 'vp.client_metadata.key_reused')).toMatchObject({
        severity: 'warning',
        message: expect.stringContaining('was used in another request'),
      })
      expect(found(second.request, 'haip.ephemeral_key')).toMatchObject({ severity: 'warning', step: 'request' })

      const metadata = first.payload.client_metadata as { jwks: { keys: Array<Record<string, unknown>> } }
      const { alg: _, ...withoutAlg } = metadata.jwks.keys[0] ?? {}
      const bare = await resolve({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        responseMode: 'direct_post.jwt',
        parameters: { client_metadata: { ...metadata, jwks: { keys: [withoutAlg] } } },
      })
      expect(found(bare.request, 'vp.client_metadata.jwk_alg_missing')).toMatchObject({
        severity: 'error',
        spec: 'OpenID4VP 1.0 §8.3',
      })
    })

    it('reports an unencrypted response mode as a fact, where HAIP expects direct_post.jwt', async () => {
      const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })
      expect(found(request, 'vp.response.unencrypted')).toMatchObject({
        severity: 'info',
        spec: 'OpenID4VC HAIP 1.0 §5',
      })
    })

    it("reports a verifier's 200 without redirect_uri, and algorithms its vp_formats_supported leaves out", async () => {
      const { request } = await resolve({
        dcqlQuery: FAKE_MDOC_PID_QUERY,
        parameters: {
          client_metadata: {
            vp_formats_supported: { mso_mdoc: { issuerauth_alg_values: [-35], deviceauth_alg_values: [-7] } },
          },
        },
      })

      const result = await wallet.presentation.present(request)

      const presented = result.findings.filter((finding) => finding.step === 'presentation')
      expect(presented).toEqual([
        {
          code: 'vp.formats.alg_not_supported',
          severity: 'warning',
          message:
            "the credential presented for pid-mdoc uses the issuer's ES256 (issuerauth_alg_values), which the verifier's vp_formats_supported does not list",
          spec: 'OpenID4VP 1.0 Appendix B.2.2',
          step: 'presentation',
          area: 'presentation',
        },
        expect.objectContaining({ code: 'vp.response.no_redirect_uri', severity: 'info' }),
        // The rules the request breaks were reported when it was resolved.
        expect.objectContaining({ code: HAIP_SUMMARY, severity: 'info' }),
      ])
      const [exchange] = await verifications()
      expect(exchange?.findings).toEqual(result.findings)

      verifier.answer = () => Response.json({ redirect_uri: `${FAKE_VERIFIER}/done` })
      const redirected = await wallet.presentation.present(
        (await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })).request,
      )
      expect(redirected.findings.map(({ code }) => code)).toEqual([
        UNCHECKED,
        'vp.response.unencrypted',
        ...HAIP_UNMET_BY_DEFAULT,
        HAIP_SUMMARY,
      ])
    })

    describe('in strict mode for presentation', () => {
      beforeEach(async () => {
        await wallet.close()
        wallet = await openWallet({
          platform: verifier.platform(join(dir, 'wallet.db')),
          strict: { enabled: true, areas: ['presentation'] },
        })
      })

      it('refuses a request with an error finding, telling the verifier nothing unless asked', async () => {
        const { uri } = await verifier.request({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { state: 'a b' } })

        const error = await wallet.presentation.resolveRequest(uri).catch((caught: unknown) => caught)

        expect(error).toBeInstanceOf(StrictModeError)
        expect(error).toMatchObject({
          errorCode: 'invalid_request',
          findings: [expect.objectContaining({ code: 'vp.request.state_not_url_safe' })],
        })
        expect((error as StrictModeError).sentErrorResponse).toBeUndefined()
        expect(verifier.responses).toEqual([])
        const [exchange] = await verifications()
        expect(exchange).toMatchObject({
          id: (error as StrictModeError).exchangeId,
          status: 'failed',
          error: { name: 'StrictModeError', code: 'invalid_request' },
        })
      })

      it('sends the Error Response with notifyVerifier, the code of the Request Object finding', async () => {
        const { uri, payload } = await verifier.request({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          parameters: { aud: 'https://wallet.example' },
        })

        const error = await wallet.presentation
          .resolveRequest(uri, { notifyVerifier: true })
          .catch((caught: unknown) => caught)

        expect(error).toMatchObject({ name: 'StrictModeError', errorCode: 'invalid_request_object' })
        expect((error as StrictModeError).sentErrorResponse).toMatchObject({
          error: 'invalid_request_object',
          verifierResponse: { status: 200 },
        })
        expect(verifier.responses.at(-1)?.payload).toMatchObject({
          error: 'invalid_request_object',
          state: payload.state,
        })
      })

      it('answers a request with warnings and info only', async () => {
        const { request } = await resolve({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { aud: undefined } })
        expect(codes(request)).toEqual([
          UNCHECKED,
          'vp.request_object.aud_missing',
          'vp.response.unencrypted',
          ...HAIP_UNMET_BY_DEFAULT,
        ])
        await expect(wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
      })
    })
  })
})

// The browser platform keeps its keys in WebCrypto: the ephemeral ECDH-ES key of a `direct_post.jwt` response too.
describe('presentation on the browser platform', () => {
  let issuer: FakeIssuer
  let verifier: FakeVerifier
  let wallet: Wallet
  const held: Record<string, Credential> = {}

  beforeEach(async () => {
    issuer = new FakeIssuer()
    issuing(issuer)
    verifier = await FakeVerifier.create({ next: issuer.fetch })
    const platform = browserPlatform({ indexedDB: new IDBFactory() })
    wallet = await openWallet({
      platform: { ...platform, dependencies: { ...platform.dependencies, fetch: verifier.fetch } },
    })
    for (const configuration of ['pid-sd-jwt', 'pid-mdoc']) {
      const offer = issuer
        .offer('pre-authorized_code')
        .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent(configuration))
      const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))
      if (credential) held[configuration] = credential
    }
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
  })

  it.each<[string, Record<string, unknown>, string]>([
    ['an SD-JWT VC', FAKE_SD_JWT_PID_QUERY, 'pid-sd-jwt'],
    ['an mdoc', FAKE_MDOC_PID_QUERY, 'pid-mdoc'],
  ])('presents %s by direct_post.jwt', async (_name, dcqlQuery, queryId) => {
    const { uri, payload } = await verifier.request({
      dcqlQuery,
      clientIdPrefix: 'x509_hash',
      responseMode: 'direct_post.jwt',
    })
    const request = await wallet.presentation.resolveRequest(uri)

    const result = await wallet.presentation.present(request)

    expect(result.presentedCredentialIds).toEqual([held[queryId]?.id])
    const received = verifier.responses.at(-1)
    expect(received?.encrypted).toBe(true)
    expect(received?.payload.state).toBe(payload.state)
    expect(presentationOf(received, queryId)).toEqual(expect.any(String))
  })

  it('declines by direct_post.jwt, and tells the verifier when nothing matches', async () => {
    const { uri, payload } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      clientIdPrefix: 'x509_hash',
      responseMode: 'direct_post.jwt',
    })
    await wallet.presentation.decline(await wallet.presentation.resolveRequest(uri))
    const unmatched = await verifier.request({
      dcqlQuery: {
        credentials: [{ id: 'diploma', format: 'dc+sd-jwt', meta: { vct_values: ['urn:example:diploma'] } }],
      },
      responseMode: 'direct_post.jwt',
    })
    await expect(
      wallet.presentation.present(await wallet.presentation.resolveRequest(unmatched.uri), { notifyVerifier: true }),
    ).rejects.toMatchObject({ sentErrorResponse: { error: 'access_denied', verifierResponse: { status: 200 } } })

    expect(
      verifier.responses.map(({ payload: sent, encrypted }) => ({ error: sent.error, state: sent.state, encrypted })),
    ).toEqual([
      { error: 'access_denied', state: payload.state, encrypted: true },
      { error: 'access_denied', state: unmatched.payload.state, encrypted: true },
    ])
  })
})
