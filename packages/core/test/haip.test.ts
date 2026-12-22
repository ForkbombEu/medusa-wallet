import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import {
  type DecodedPresentation,
  type Exchange,
  formatProfileSummary,
  openWallet,
  PresentationRequestError,
  type ProfileReport,
  type ResolvedPresentationRequest,
  StrictModeError,
  type Wallet,
} from '../src/index.js'
import { haipFindings, haipReport, isHaipRequestUri } from '../src/presentation/haip.js'
import { FakeIssuer } from './support/fake-issuer.js'
import {
  FAKE_MDOC_PID_QUERY,
  FAKE_SD_JWT_PID_QUERY,
  FAKE_VERIFIER,
  type FakeRequestOptions,
  FakeVerifier,
} from './support/fake-verifier.js'
import { issuePids, receivePid } from './support/pid-wallet.js'
import { TestIssuer } from './support/test-issuer.js'

/*
 * The HAIP 1.0 report of a verification exchange (presentation/haip.ts): against the FakeVerifier, a request that
 * follows HAIP's OpenID4VP rules and requests that break them, then the rules one by one on a resolved request.
 */

const BOTH_PIDS = { credentials: [...FAKE_SD_JWT_PID_QUERY.credentials, ...FAKE_MDOC_PID_QUERY.credentials] }

/** A request HAIP 1.0 accepts: signed by a CA-issued certificate, by reference, x509_hash, direct_post.jwt. */
const HAIP_REQUEST: FakeRequestOptions = {
  dcqlQuery: BOTH_PIDS,
  clientIdPrefix: 'x509_hash',
  responseMode: 'direct_post.jwt',
  delivery: 'by_reference',
}

const unmet = (report: ProfileReport | undefined) => report?.items.filter(({ met }) => !met).map(({ rule }) => rule)

// Each test opens a wallet and a verifier of its own and receives its credentials, which takes seconds under load.
vi.setConfig({ testTimeout: 30_000 })

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

describe('HAIP 1.0 report', () => {
  let dir: string
  let verifier: FakeVerifier
  let wallet: Wallet

  async function setUp({ certificateAuthority = true, strict = false, verifierTrustAnchors = [] as string[] } = {}) {
    dir = await mkdtemp(join(tmpdir(), 'medusa-haip-test-'))
    const issuer = new FakeIssuer()
    issuePids(issuer, testIssuer)
    verifier = await FakeVerifier.create({ next: issuer.fetch, certificateAuthority })
    wallet = await openWallet({
      platform: verifier.platform(join(dir, 'wallet.db')),
      ...(strict && { strict: { enabled: true, areas: ['presentation'] } }),
      verifierTrustAnchors,
    })
    await receivePid(wallet, issuer, 'pid-sd-jwt')
    await receivePid(wallet, issuer, 'pid-mdoc')
  }

  async function exchangeOf(id: string): Promise<Exchange> {
    const exchange = await wallet.exchanges.get(id)
    if (!exchange) throw new Error(`no exchange ${id}`)
    return exchange
  }

  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('reports a presentation that follows every rule as met, with one info finding', async () => {
    await setUp()
    verifier.answer = () => Response.json({ redirect_uri: `${FAKE_VERIFIER}/done` })
    const request = await wallet.presentation.resolveRequest((await verifier.request(HAIP_REQUEST)).uri)

    const result = await wallet.presentation.present(request)

    const exchange = await exchangeOf(result.exchangeId)
    expect(exchange.profiles?.haip).toEqual({
      met: true,
      items: [
        expect.objectContaining({ rule: 'response_type', met: true, spec: 'OpenID4VC HAIP 1.0 §5' }),
        expect.objectContaining({ rule: 'dcql_query', met: true }),
        expect.objectContaining({
          rule: 'request_uri_signed',
          met: true,
          spec: 'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §5.10',
        }),
        expect.objectContaining({ rule: 'response_mode', met: true }),
        expect.objectContaining({ rule: 'client_id_prefix', met: true }),
        expect.objectContaining({
          rule: 'x5c_leaf_not_self_signed',
          met: true,
          detail: 'the leaf certificate CN=Medusa Test Verifier, C=NL is issued by CN=Medusa Test Verifier CA, C=NL',
        }),
        expect.objectContaining({ rule: 'x5c_no_trust_anchor', met: true }),
        expect.objectContaining({ rule: 'signing_alg', met: true, spec: 'OpenID4VC HAIP 1.0 §7' }),
        expect.objectContaining({ rule: 'credential_formats', met: true }),
        expect.objectContaining({ rule: 'encryption_enc_values', met: true }),
        expect.objectContaining({ rule: 'ephemeral_key', met: true }),
        expect.objectContaining({
          rule: 'response_encryption',
          met: true,
          detail: expect.stringMatching(/^encrypted with ECDH-ES on P-256 and A(128|256)GCM$/),
        }),
        expect.objectContaining({
          rule: 'holder_binding',
          met: true,
          detail: '2 holder-bound presentations, each with its KB-JWT or DeviceAuth',
        }),
        expect.objectContaining({ rule: 'redirect_uri', met: true }),
      ],
    })
    const haip = result.findings.filter(({ code }) => code.startsWith('haip.'))
    expect(haip).toEqual([
      {
        code: 'haip.met',
        severity: 'info',
        message: 'the exchange met all 14 OpenID4VP rules of HAIP 1.0 checked',
        spec: 'OpenID4VC HAIP 1.0 §5',
        step: 'presentation',
        area: 'presentation',
      },
    ])
    expect(exchange.findings).toEqual(result.findings)
    expect(formatProfileSummary('HAIP 1.0', exchange.profiles?.haip as ProfileReport)).toBe('HAIP 1.0: met (14/14)')
  })

  it('reports each rule a request breaks as a warning, and presents all the same', async () => {
    await setUp({ certificateAuthority: false })
    const request = await wallet.presentation.resolveRequest(
      (
        await verifier.request({
          dcqlQuery: FAKE_SD_JWT_PID_QUERY,
          clientIdPrefix: 'x509_san_dns',
          delivery: 'by_value',
        })
      ).uri,
    )

    const result = await wallet.presentation.present(request)

    const exchange = await exchangeOf(result.exchangeId)
    expect(exchange.profiles?.haip?.met).toBe(false)
    expect(unmet(exchange.profiles?.haip)).toEqual([
      'request_uri_signed',
      'response_mode',
      'client_id_prefix',
      'x5c_leaf_not_self_signed',
      'x5c_no_trust_anchor',
    ])
    // Each rule once, when the request was resolved; the answer adds the summary.
    expect(result.findings.filter(({ code }) => code.startsWith('haip.'))).toEqual([
      {
        code: 'haip.request_uri_signed',
        severity: 'warning',
        message: 'HAIP 1.0: a signed Request Object passed by value, not by request_uri',
        spec: 'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §5.10',
        step: 'request',
        area: 'presentation',
      },
      expect.objectContaining({ code: 'haip.response_mode', severity: 'warning' }),
      expect.objectContaining({
        code: 'haip.client_id_prefix',
        message: 'HAIP 1.0: client id prefix x509_san_dns, not x509_hash',
      }),
      expect.objectContaining({ code: 'haip.x5c_leaf_not_self_signed', severity: 'warning' }),
      expect.objectContaining({ code: 'haip.x5c_no_trust_anchor', severity: 'warning' }),
      expect.objectContaining({
        code: 'haip.not_met',
        severity: 'info',
        message:
          'the exchange met 5 of 10 OpenID4VP rules of HAIP 1.0 checked; not request_uri_signed, response_mode, client_id_prefix, x5c_leaf_not_self_signed, x5c_no_trust_anchor',
      }),
    ])
    // direct_post: response_mode is not met, so the encryption rules are left out, not counted twice.
    expect(exchange.profiles?.haip?.items.map(({ rule }) => rule)).not.toContain('response_encryption')
    expect(verifier.responses).toHaveLength(1)
    expect(formatProfileSummary('HAIP 1.0', exchange.profiles?.haip as ProfileReport)).toBe(
      'HAIP 1.0: not met (5/10): request_uri_signed, response_mode, client_id_prefix, x5c_leaf_not_self_signed, x5c_no_trust_anchor',
    )
  })

  it('reports a trust anchor in x5c, and never refuses, not even in strict mode', async () => {
    await setUp({ strict: true })
    const { uri } = await verifier.request({
      ...HAIP_REQUEST,
      header: { x5c: [verifier.certificateBase64, verifier.rootCertificateBase64] },
    })
    const request = await wallet.presentation.resolveRequest(uri)

    const result = await wallet.presentation.present(request)

    const exchange = await exchangeOf(result.exchangeId)
    expect(unmet(exchange.profiles?.haip)).toEqual(['x5c_no_trust_anchor'])
    expect(exchange.profiles?.haip?.items.find(({ rule }) => rule === 'x5c_no_trust_anchor')?.detail).toBe(
      'x5c includes the trust anchor CN=Medusa Test Verifier CA, C=NL',
    )
    expect(exchange.status).toBe('succeeded')
    // No HAIP error: the only one is that no verifier trust anchor is configured to validate the chain against.
    expect(result.findings.filter(({ severity }) => severity === 'error').map(({ code }) => code)).toEqual([
      'trust.verifier.anchors_not_configured',
    ])
  })

  it('reports a chain the configured anchors do not reach as a trust error, apart from the HAIP rules it meets', async () => {
    await setUp({ verifierTrustAnchors: [testIssuer.signerCertificate('issuer').toString('base64')] })
    const request = await wallet.presentation.resolveRequest((await verifier.request(HAIP_REQUEST)).uri)

    const result = await wallet.presentation.present(request)

    const exchange = await exchangeOf(result.exchangeId)
    expect(unmet(exchange.profiles?.haip)).toEqual([])
    // OpenID4VP 1.0 §5.9.3 has the wallet validate the trust chain: no anchor reaching it is an error, HAIP or not.
    expect(result.findings.filter(({ severity }) => severity === 'error').map(({ code }) => code)).toEqual([
      'trust.verifier.x5c_chain_incomplete',
    ])
  })

  describe('a request declared HAIP by haip-vp://', () => {
    const declared = (uri: string) => uri.replace(/^openid4vp:/, 'haip-vp:')

    async function anchoredRequest() {
      return declared(
        (
          await verifier.request({
            ...HAIP_REQUEST,
            header: { x5c: [verifier.certificateBase64, verifier.rootCertificateBase64] },
          })
        ).uri,
      )
    }

    it('reports a rule the request breaks as an error when it is resolved, once, and presents outside strict mode', async () => {
      await setUp()
      const request = await wallet.presentation.resolveRequest(await anchoredRequest())

      expect(request.findings.filter(({ code }) => code.startsWith('haip.'))).toEqual([
        {
          code: 'haip.x5c_no_trust_anchor',
          severity: 'error',
          message: 'HAIP 1.0, declared by haip-vp://: x5c includes the trust anchor CN=Medusa Test Verifier CA, C=NL',
          spec: 'OpenID4VC HAIP 1.0 §5',
          step: 'request',
          area: 'presentation',
        },
      ])

      const result = await wallet.presentation.present(request)

      const exchange = await exchangeOf(result.exchangeId)
      expect(exchange.status).toBe('succeeded')
      expect(verifier.responses).toHaveLength(1)
      expect(
        exchange.findings
          .filter(({ code }) => code.startsWith('haip.'))
          .map(({ code, severity, step }) => [code, severity, step]),
      ).toEqual([
        ['haip.x5c_no_trust_anchor', 'error', 'request'],
        ['haip.not_met', 'info', 'presentation'],
      ])
    })

    it('is refused by strict mode for presentation before anything is sent', async () => {
      await setUp({ strict: true })

      const error = await wallet.presentation.resolveRequest(await anchoredRequest()).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(StrictModeError)
      expect((error as StrictModeError).findings.map(({ code }) => code)).toEqual(['haip.x5c_no_trust_anchor'])
      expect(unmet((error as StrictModeError).profiles?.haip)).toEqual(['x5c_no_trust_anchor'])
      expect(verifier.responses).toHaveLength(0)
    })

    it('is presented in strict mode when it follows every rule', async () => {
      await setUp({ strict: true })
      const request = await wallet.presentation.resolveRequest(declared((await verifier.request(HAIP_REQUEST)).uri))

      const result = await wallet.presentation.present(request)

      const exchange = await exchangeOf(result.exchangeId)
      expect(exchange.profiles?.haip?.met).toBe(true)
      expect(exchange.findings.filter(({ code }) => code.startsWith('haip.')).map(({ code }) => code)).toEqual([
        'haip.met',
      ])
    })
  })

  it('profiles a decline: what was sent is an Error Response, so holder binding is left out', async () => {
    await setUp()
    const request = await wallet.presentation.resolveRequest((await verifier.request(HAIP_REQUEST)).uri)

    const declined = await wallet.presentation.decline(request)

    const exchange = await exchangeOf(declined.exchangeId)
    expect(exchange.profiles?.haip?.met).toBe(true)
    expect(exchange.profiles?.haip?.items.find(({ rule }) => rule === 'holder_binding')).toBeUndefined()
    expect(exchange.findings.map(({ code }) => code)).toContain('haip.met')
  })

  it('profiles a presentation the verifier refused, and leaves the resolved request its own report', async () => {
    await setUp()
    verifier.refuse()
    const request = await wallet.presentation.resolveRequest((await verifier.request(HAIP_REQUEST)).uri)

    const error = await wallet.presentation.present(request).catch((caught: { exchangeId?: string }) => caught)

    const exchange = await exchangeOf(error.exchangeId ?? '')
    expect(exchange.status).toBe('failed')
    expect(exchange.profiles?.haip?.met).toBe(true)
    expect(request.findings.map(({ code }) => code).filter((code) => code.startsWith('haip.'))).toEqual([])
    const rules = (report: ProfileReport | undefined) => report?.items.map(({ rule }) => rule)
    expect(rules(request.profiles?.haip)).not.toContain('response_encryption')
    expect(rules(exchange.profiles?.haip)).toContain('response_encryption')
  })

  it('checks the rules a request decides alone when it is resolved, answered or not', async () => {
    await setUp()
    const { uri } = await verifier.request({
      ...HAIP_REQUEST,
      clientIdPrefix: 'x509_san_dns',
      parameters: {
        client_metadata: { ...verifier.federationMetadata(), encrypted_response_enc_values_supported: ['A128GCM'] },
      },
    })
    const request = await wallet.presentation.resolveRequest(uri)

    expect(unmet(request.profiles?.haip)).toEqual(['client_id_prefix', 'encryption_enc_values'])
    expect(
      request.findings
        .filter(({ code }) => code.startsWith('haip.'))
        .map(({ code, severity, step }) => [code, severity, step]),
    ).toEqual([
      ['haip.client_id_prefix', 'warning', 'request'],
      ['haip.encryption_enc_values', 'warning', 'request'],
    ])
  })

  it('keeps the request report on an exchange that fails before anything is sent', async () => {
    await setUp()
    const { uri } = await verifier.request({
      ...HAIP_REQUEST,
      dcqlQuery: { credentials: [{ id: 'other', format: 'dc+sd-jwt', meta: { vct_values: ['urn:other'] } }] },
    })
    const request = await wallet.presentation.resolveRequest(uri)
    const error = await wallet.presentation.present(request).catch((caught: { exchangeId?: string }) => caught)
    const exchange = await exchangeOf(error.exchangeId ?? '')
    expect(verifier.responses).toHaveLength(0)
    expect(exchange.profiles).toEqual(request.profiles)
    expect(exchange.findings.map(({ code }) => code)).not.toContain('haip.met')
  })

  describe('a request that fails to resolve', () => {
    async function failure(options: FakeRequestOptions, scheme = 'openid4vp:', strict = false) {
      await setUp({ strict })
      const { uri } = await verifier.request(options)
      const error = await wallet.presentation
        .resolveRequest(uri.replace(/^openid4vp:/, scheme))
        .catch((caught: unknown) => caught)
      expect(error).toBeInstanceOf(PresentationRequestError)
      const failed = error as PresentationRequestError
      return { failed, exchange: await exchangeOf(failed.exchangeId ?? '') }
    }
    const haipOf = (findings: readonly { code: string; severity: string; step?: string }[]) =>
      findings.filter(({ code }) => code.startsWith('haip.')).map(({ code, severity, step }) => [code, severity, step])

    it.each([
      ['openid4vp:', 'warning'],
      ['haip-vp:', 'error'],
    ])('carries the rules it breaks on the error and in the log (%s, %s)', async (scheme, severity) => {
      const { failed, exchange } = await failure(
        {
          ...HAIP_REQUEST,
          clientIdPrefix: 'x509_san_dns',
          delivery: 'by_value',
          parameters: { transaction_data: ['not transaction data'] },
        },
        scheme,
      )

      expect(failed.errorCode).toBe('invalid_transaction_data')
      expect(haipOf(failed.findings)).toEqual([
        ['haip.request_uri_signed', severity, 'request'],
        ['haip.client_id_prefix', severity, 'request'],
      ])
      expect(exchange.findings).toEqual(failed.findings)
      expect(exchange.profiles).toEqual(failed.profiles)
      // Its encryption keys were compared with no earlier request's: nothing says they are new.
      expect(failed.profiles?.haip?.items.map(({ rule }) => rule)).toEqual([
        'response_type',
        'dcql_query',
        'request_uri_signed',
        'response_mode',
        'client_id_prefix',
        'x5c_leaf_not_self_signed',
        'x5c_no_trust_anchor',
        'signing_alg',
        'credential_formats',
        'encryption_enc_values',
      ])
    })

    it('has the response_type of a request refused for it, each rule once', async () => {
      const { failed } = await failure({ ...HAIP_REQUEST, parameters: { response_type: 'token' } })
      expect(failed.errorCode).toBe('unsupported_response_type')
      expect(haipOf(failed.findings)).toEqual([['haip.response_type', 'warning', 'request']])
      expect(unmet(failed.profiles?.haip)).toEqual(['response_type'])
    })

    it('has no report when nothing could be read of the request', async () => {
      await setUp()
      const error = await wallet.presentation.resolveRequest('openid4vp://?foo=bar').catch((caught: unknown) => caught)
      expect((error as PresentationRequestError).profiles).toBeUndefined()
      expect(haipOf((error as PresentationRequestError).findings)).toEqual([])
    })
  })
})

describe('haipReport', () => {
  const signer = {
    method: 'x5c' as const,
    alg: 'ES256',
    thumbprint: 't',
    chain: [
      {
        subject: 'CN=leaf',
        issuer: 'CN=ca',
        notBefore: '',
        notAfter: '',
        sanDnsNames: [],
        sanUris: [],
        der: '',
      },
    ],
  }
  const query = (id: string, format: string, extra: Record<string, unknown> = {}) => ({
    id,
    format,
    meta: {},
    multiple: false,
    requireCryptographicHolderBinding: true,
    required: true,
    ...extra,
  })
  const request = (overrides: Partial<ResolvedPresentationRequest> = {}): ResolvedPresentationRequest => ({
    verifier: {
      clientIdPrefix: 'x509_hash',
      clientId: 'x509_hash:abc',
      signer,
      trust: { status: 'unknown', reason: 'test', checkedAt: '' },
    },
    responseMode: 'direct_post.jwt',
    responseUri: 'https://verifier.example/response',
    requestDelivery: { type: 'by_reference', requestUri: 'https://verifier.example/request', requestUriMethod: 'get' },
    nonce: 'n',
    queries: [query('pid', 'dc+sd-jwt')],
    matches: {},
    unmatched: [],
    findings: [],
    raw: {
      response_type: 'vp_token',
      dcql_query: { credentials: [] },
      client_metadata: { encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'] },
    },
    ...overrides,
  })
  const encryption = {
    alg: 'ECDH-ES',
    enc: 'A128GCM',
    header: { alg: 'ECDH-ES', enc: 'A128GCM', epk: { crv: 'P-256' } },
  }
  const sdJwt = (bound: boolean): DecodedPresentation => ({
    format: 'dc+sd-jwt',
    encoded: '',
    issuerSigned: { header: {}, payload: {} },
    disclosures: [],
    ...(bound && { keyBinding: { header: { alg: 'ES256' }, payload: {} } }),
  })
  const ruleOf = (report: ProfileReport, rule: string) => report.items.find((entry) => entry.rule === rule)

  it('meets every rule for a HAIP request answered as HAIP has it', () => {
    const report = haipReport({ request: request(), sent: 'presentation', encryption, vpToken: { pid: [sdJwt(true)] } })
    expect(unmet(report)).toEqual([])
    expect(haipFindings(report).map(({ code, severity }) => [code, severity])).toEqual([['haip.met', 'info']])
  })

  it('makes each rule not met an error when the request declared HAIP by haip-vp://', () => {
    const report: ProfileReport = {
      met: false,
      items: [
        { rule: 'response_mode', met: false, spec: 'OpenID4VC HAIP 1.0 §5.1', detail: 'response_mode direct_post' },
        { rule: 'dcql_query', met: true, spec: 'OpenID4VC HAIP 1.0 §5', detail: 'the request carries a dcql_query' },
      ],
    }
    expect(haipFindings(report).map(({ code, severity }) => [code, severity])).toEqual([
      ['haip.not_met', 'info'],
      ['haip.response_mode', 'warning'],
    ])
    expect(haipFindings(report, true).map(({ code, severity }) => [code, severity])).toEqual([
      ['haip.not_met', 'info'],
      ['haip.response_mode', 'error'],
    ])
    expect(isHaipRequestUri(' HAIP-VP://?request_uri=x')).toBe(true)
    expect(isHaipRequestUri('openid4vp://?request_uri=x')).toBe(false)
    expect(isHaipRequestUri(undefined)).toBe(false)
  })

  it('reports a response_type other than vp_token, no dcql_query, enc values not both listed and a reused key', () => {
    const report = haipReport({
      request: request({ raw: { response_type: 'vp_token id_token', scope: 'pid', client_metadata: {} } }),
      sent: 'presentation',
      encryption,
      vpToken: { pid: [sdJwt(true)] },
      findings: [
        {
          code: 'vp.client_metadata.key_reused',
          severity: 'warning',
          message: '',
          area: 'presentation',
          step: 'request',
        },
      ],
    })
    expect(unmet(report)).toEqual(['response_type', 'dcql_query', 'encryption_enc_values', 'ephemeral_key'])
    expect(ruleOf(report, 'encryption_enc_values')?.detail).toBe(
      'encrypted_response_enc_values_supported is absent (A128GCM by default), without A128GCM and A256GCM',
    )
  })

  it('names what is wrong with the response encryption', () => {
    const report = haipReport({
      request: request(),
      sent: 'presentation',
      encryption: { alg: 'ECDH-ES+A128KW', enc: 'A256CBC-HS512', header: { epk: { crv: 'P-384' } } },
      vpToken: { pid: [sdJwt(true)] },
    })
    expect(ruleOf(report, 'response_encryption')).toMatchObject({
      met: false,
      detail:
        'encrypted with alg ECDH-ES+A128KW, not ECDH-ES, curve P-384, not P-256, enc A256CBC-HS512, not A128GCM or A256GCM',
    })
  })

  it('reports a holder-bound query presented without its KB-JWT, a foreign format and a non-aki authority', () => {
    const report = haipReport({
      request: request({
        queries: [
          query('pid', 'dc+sd-jwt', { trustedAuthorities: [{ type: 'etsi_tl', values: ['https://tl.example'] }] }),
          query('vc', 'jwt_vc_json', { requireCryptographicHolderBinding: false }),
        ],
      }),
      sent: 'presentation',
      encryption,
      vpToken: { pid: [sdJwt(false)] },
    })
    expect(unmet(report)).toEqual(['credential_formats', 'trusted_authorities', 'holder_binding'])
    expect(ruleOf(report, 'holder_binding')?.detail).toBe('no KB-JWT or DeviceAuth in the presentation for pid')
    expect(ruleOf(report, 'trusted_authorities')?.detail).toBe(
      'the query pid names trusted_authorities of type etsi_tl, where HAIP has aki',
    )
  })

  it('reports an unsigned request, a request signed with a DID key, another algorithm and a redirect_uri not https', () => {
    const unsigned = haipReport({
      request: request({
        verifier: { clientIdPrefix: 'redirect_uri', clientId: 'redirect_uri:x', trust: request().verifier.trust },
        requestDelivery: { type: 'plain' },
      }),
      sent: 'error_response',
      encryption,
      redirectUri: 'wallet://done',
    })
    const { chain: _, ...didSigner } = signer
    const did = haipReport({
      request: request({ verifier: { ...request().verifier, signer: { ...didSigner, method: 'did', alg: 'EdDSA' } } }),
      sent: 'error_response',
      encryption,
    })

    expect(unmet(unsigned)).toEqual(['request_uri_signed', 'client_id_prefix', 'redirect_uri'])
    expect(ruleOf(unsigned, 'request_uri_signed')?.detail).toBe('the request is not signed (plain)')
    // Nothing to judge: no signature for signing_alg, no x5c certificate for the x5c rules.
    expect(ruleOf(unsigned, 'signing_alg')).toBeUndefined()
    expect(unmet(did)).toEqual(['signing_alg'])
    expect(ruleOf(did, 'x5c_leaf_not_self_signed')).toBeUndefined()
    expect(ruleOf(did, 'x5c_no_trust_anchor')).toBeUndefined()
  })
})
