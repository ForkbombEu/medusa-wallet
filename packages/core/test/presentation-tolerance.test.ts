import { createHash } from 'node:crypto'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { type Finding, StrictModeError, type WalletOptions } from '../src/index.js'
import type { FakeRequestOptions } from './support/fake-verifier.js'
import { PresentationWallet, sdJwtPresentation } from './support/presentation-wallet.js'
import { PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * What `@openid4vc/openid4vp` 0.11 under Credo 0.8 refuses a whole request for and 0.6, under Credo 0.7.5, took: medusa
 * reports it and presents all the same, signing over what the verifier sent (`src/presentation/tolerance.ts`). Only
 * strict mode refuses, and only for an `error`.
 */

vi.setConfig({ testTimeout: 30_000 })

const ORIGIN = 'https://verifier.medusa.test'
const NOT_DER = Buffer.from('not a certificate').toString('base64')
const QUERY = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [PID_VCT] } }] }
const TRANSACTION = { type: 'urn:medusa:payment', credential_ids: ['pid'] }
const STRICT = { strict: { enabled: true, areas: ['presentation'] } } as const

const encode = (value: unknown) => Buffer.from(JSON.stringify(value))
const severities = (findings: readonly Finding[] | undefined, code: string) =>
  (findings ?? []).filter((finding) => finding.code === code).map(({ severity }) => severity)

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
  await current.receive('pid-sd-jwt')
  return current
}

type Options = Omit<FakeRequestOptions, 'dcqlQuery'>
type Case = [name: string, code: string, severity: 'warning' | 'error', (holder: PresentationWallet) => Options]

/** A request answered encrypted, its key with `change` over it and `rest` beside it. */
const withKey =
  (change: Record<string, unknown>, rest: Record<string, unknown>[] = []) =>
  ({ verifier }: PresentationWallet): Options => ({
    responseMode: 'direct_post.jwt',
    parameters: { client_metadata: { jwks: { keys: [{ ...verifier.encryptionPublicJwk, ...change }, ...rest] } } },
  })
const withMetadata = (parameters: Record<string, unknown>) => (): Options => ({
  parameters: { client_metadata: parameters },
})
const withTransactionData = (entry: string) => (): Options => ({ parameters: { transaction_data: [entry] } })

const cases: Case[] = [
  ['an empty nonce', 'vp.request.nonce_empty', 'error', () => ({ parameters: { nonce: '' } })],
  ['an empty scope', 'vp.request.empty_parameter', 'warning', () => ({ parameters: { scope: '' } })],
  [
    'an empty scope, plain',
    'vp.request.empty_parameter',
    'warning',
    () => ({ delivery: 'plain', parameters: { scope: '' } }),
  ],
  ['an empty wallet_nonce', 'vp.request.empty_parameter', 'warning', () => ({ parameters: { wallet_nonce: '' } })],
  [
    'a verifier_info without format',
    'vp.request.verifier_info_invalid',
    'error',
    () => ({
      parameters: {
        verifier_info: [
          { format: '', data: 'x' },
          { format: 'jwt', data: 'x' },
        ],
      },
    }),
  ],
  [
    'a verifier_attestations without format',
    'vp.request.verifier_info_invalid',
    'warning',
    () => ({ parameters: { verifier_attestations: [{ format: '', data: 'x' }] } }),
  ],
  [
    'a jwks_uri over http',
    'vp.client_metadata.jwks_uri_not_https',
    'warning',
    withMetadata({ jwks_uri: 'http://verifier.medusa.test/jwks' }),
  ],
  [
    'an empty JARM algorithm',
    'vp.client_metadata.alg_invalid',
    'warning',
    withMetadata({ authorization_signed_response_alg: '' }),
  ],
  ['an encryption key whose x5c is not DER', 'vp.client_metadata.jwk_malformed', 'error', withKey({ x5c: [NOT_DER] })],
  ['an encryption key with an empty use', 'vp.client_metadata.jwk_malformed', 'warning', withKey({ use: '' })],
  [
    'another key with an empty kid',
    'vp.client_metadata.jwk_malformed',
    'error',
    withKey({}, [{ kty: 'EC', crv: 'P-256', use: 'sig', kid: '' }]),
  ],
  ['an encryption key with an empty alg', 'vp.client_metadata.jwk_malformed', 'error', withKey({ alg: '' })],
  [
    'an encryption key with an empty alg, answered in clear',
    'vp.client_metadata.jwk_malformed',
    'warning',
    (holder) => ({ ...withKey({ alg: '' })(holder), responseMode: 'direct_post' }),
  ],
  [
    'a signature key with an empty alg',
    'vp.client_metadata.jwk_malformed',
    'warning',
    withKey({}, [{ kty: 'EC', crv: 'P-256', use: 'sig', kid: 'other', alg: '' }]),
  ],
  [
    'another key with an empty crv',
    'vp.client_metadata.jwk_malformed',
    'error',
    withKey({}, [{ kty: 'EC', crv: '', use: 'sig', kid: 'other', x: 'AA', y: 'AA' }]),
  ],
  [
    'another key with an empty x',
    'vp.client_metadata.jwk_malformed',
    'error',
    withKey({}, [{ kty: 'EC', crv: 'P-256', use: 'sig', kid: 'other', x: '', y: 'AA' }]),
  ],
  [
    'transaction_data in padded base64',
    'vp.transaction_data.malformed',
    'error',
    withTransactionData(encode({ ...TRANSACTION, note: '>>>???' }).toString('base64')),
  ],
  [
    'transaction_data in padded base64url',
    'vp.transaction_data.malformed',
    'error',
    withTransactionData(`${encode({ ...TRANSACTION, a: 1 }).toString('base64url')}==`),
  ],
  [
    'transaction_data with an empty type',
    'vp.transaction_data.malformed',
    'error',
    withTransactionData(encode({ ...TRANSACTION, type: '' }).toString('base64url')),
  ],
  [
    'transaction_data that is not UTF-8',
    'vp.transaction_data.malformed',
    'error',
    withTransactionData(
      Buffer.concat([
        Buffer.from('{"type":"t","credential_ids":["pid"],"n":"'),
        Buffer.from([0xe9]),
        Buffer.from('"}'),
      ]).toString('base64url'),
    ),
  ],
]

describe('a request the library refuses', () => {
  it.each(cases)('with %s is answered and reported', async (_name, code, severity, options) => {
    const holder = await open()
    const { uri, payload } = await holder.request({ dcqlQuery: QUERY, ...options(holder) })

    const request = await holder.wallet.presentation.resolveRequest(uri)
    const result = await holder.wallet.presentation.present(request)

    expect(severities(result.findings, code)).toEqual([severity])
    // The request as the verifier sent it, in the log too.
    for (const [name, value] of Object.entries(payload)) expect(request.raw[name]).toEqual(value)
    expect((await holder.wallet.exchanges.get(result.exchangeId))?.status).toBe('succeeded')
    const [response] = holder.verifier.responses
    const [presentation] = (response?.payload.vp_token as Record<string, string[]> | undefined)?.pid ?? []
    const { kbJwt } = sdJwtPresentation(presentation)
    expect(kbJwt.nonce).toBe(payload.nonce)
    const [entry] = (payload.transaction_data ?? []) as string[]
    if (entry !== undefined) {
      expect(kbJwt.transaction_data_hashes).toEqual([createHash('sha256').update(entry).digest('base64url')])
    }
  })

  it.each(cases)('with %s is refused in strict mode only for an error', async (_name, code, severity, options) => {
    // Its unknown type is an error of its own.
    const strict = code.startsWith('vp.transaction_data.') || severity === 'error'
    const holder = await open(STRICT)
    const { uri } = await holder.request({ dcqlQuery: QUERY, ...options(holder) })

    const attempt = holder.wallet.presentation.resolveRequest(uri)

    if (strict) await expect(attempt).rejects.toBeInstanceOf(StrictModeError)
    else await expect(attempt).resolves.toBeDefined()
    const [exchange] = await holder.wallet.exchanges.list({ kind: 'verification' })
    const findings = strict ? exchange?.findings : (await attempt).findings
    expect(severities(findings, code)).toEqual([severity])
    expect(holder.verifier.responses).toEqual([])
  })

  it('answers one by reference whose own client_id is empty, with both findings', async () => {
    const holder = await open()
    const { uri } = await holder.request({ dcqlQuery: QUERY })

    const request = await holder.wallet.presentation.resolveRequest(uri.replace(/client_id=[^&]*/, 'client_id='))

    expect(severities(request.findings, 'vp.request.client_id_mismatch')).toEqual(['error'])
    expect(severities(request.findings, 'vp.request.empty_parameter')).toEqual(['error'])
    await expect(holder.wallet.presentation.present(request)).resolves.toMatchObject({ ok: true })
  })

  it('names the text that requires what is empty in an encryption key, once each', async () => {
    const holder = await open()
    const { uri } = await holder.request({ dcqlQuery: QUERY, ...withKey({ kid: '', alg: '' })(holder) })

    const { findings } = await holder.wallet.presentation.resolveRequest(uri)

    const ofKey = findings.filter(({ code }) => code.startsWith('vp.client_metadata.jwk_'))
    expect(ofKey.map(({ severity, spec }) => [severity, spec]).sort()).toEqual([
      ['error', 'OpenID4VP 1.0 §5.1'],
      ['error', 'OpenID4VP 1.0 §8.3'],
    ])
  })

  it('declines one with a malformed encryption key, encrypted', async () => {
    const holder = await open()
    const { uri } = await holder.request({ dcqlQuery: QUERY, ...withKey({ x5c: [NOT_DER] })(holder) })

    await holder.wallet.presentation.decline(await holder.wallet.presentation.resolveRequest(uri))

    expect(holder.verifier.responses).toEqual([
      expect.objectContaining({ encrypted: true, payload: expect.objectContaining({ error: 'access_denied' }) }),
    ])
  })

  it('keeps what it found of the verifier when transaction_data holds nothing readable', async () => {
    const holder = await open()
    const { uri } = await holder.request({ dcqlQuery: QUERY, ...withTransactionData('%%%')() })

    const error = await holder.wallet.presentation.resolveRequest(uri).catch((caught: unknown) => caught)

    expect(error).toMatchObject({ errorCode: 'invalid_transaction_data' })
    const { findings } = error as { findings: Finding[] }
    expect(severities(findings, 'vp.transaction_data.malformed')).toEqual(['error'])
    expect(severities(findings, 'trust.verifier.anchors_not_configured')).toEqual(['error'])
  })

  it('reads the x5c of an x509_hash request in base64url or not at all, and reports instead of failing', async () => {
    const holder = await open()
    const x5c = [Buffer.from(holder.verifier.certificateBase64, 'base64').toString('base64url')]
    const readable = await holder.request({ dcqlQuery: QUERY, clientIdPrefix: 'x509_hash', header: { x5c } })
    const { findings } = await holder.wallet.presentation.resolveRequest(readable.uri)
    expect(severities(findings, 'trust.verifier.client_id_mismatch')).toEqual([])

    const broken = await holder.request({ dcqlQuery: QUERY, clientIdPrefix: 'x509_hash', header: { x5c: ['%%%'] } })
    const request = await holder.wallet.presentation.resolveRequest(broken.uri)
    expect(severities(request.findings, 'trust.verifier.x5c_leaf_unreadable')).toEqual(['error'])
    expect(severities(request.findings, 'trust.verifier.client_id_mismatch')).toEqual(['error'])
  })
})

describe('a Request Object with a critical extension', () => {
  const header = { crit: ['urn:medusa:x'], 'urn:medusa:x': 1 }
  const CODE = 'vp.request_object.crit_unsupported'

  it('counts as not verified, whatever its signature, and is named', async () => {
    const holder = await open()
    const { uri } = await holder.request({ dcqlQuery: QUERY, header })

    const request = await holder.wallet.presentation.resolveRequest(uri)

    expect(severities(request.findings, CODE)).toEqual(['error'])
    expect(severities(request.findings, 'trust.verifier.signature_invalid')).toEqual(['error'])
    expect(request.verifier.trust.status).toBe('invalid')
  })

  it.each(['presentation', 'trust'] as const)('is refused in strict mode for %s', async (area) => {
    const holder = await open({ strict: { enabled: true, areas: [area] } })
    const { uri } = await holder.request({ dcqlQuery: QUERY, header })

    await expect(holder.wallet.presentation.resolveRequest(uri)).rejects.toBeInstanceOf(StrictModeError)
  })

  it('is inspected over the DC API with the same findings', async () => {
    const holder = await open()
    const request = await holder.verifier.dcApiRequest({ dcqlQuery: QUERY, origin: ORIGIN, signed: true, header })

    const { findings, request: inspected } = await holder.wallet.dcApi.inspect(request, { origin: ORIGIN })

    expect(severities(findings, CODE)).toEqual(['error'])
    expect(severities(findings, 'trust.verifier.signature_invalid')).toEqual(['error'])
    expect(inspected.verifier.trust.status).toBe('invalid')
  })
})

describe('a DC API request the library refuses', () => {
  type DcOptions = Omit<Parameters<PresentationWallet['verifier']['dcApiRequest']>[0], 'dcqlQuery' | 'origin'>
  const dcCases: [string, string | undefined, (holder: PresentationWallet) => DcOptions][] = [
    ['unsigned, with an empty nonce', 'vp.request.nonce_empty', () => ({ parameters: { nonce: '' } })],
    ['signed, with an empty nonce', 'vp.request.nonce_empty', () => ({ signed: true, parameters: { nonce: '' } })],
    [
      'unsigned, with a key whose x5c is not DER',
      'vp.client_metadata.jwk_malformed',
      (holder) => ({
        responseMode: 'dc_api.jwt',
        parameters: withKey({ x5c: [NOT_DER] })(holder).parameters ?? {},
      }),
    ],
    [
      'unsigned, with an encryption key with an empty alg',
      'vp.client_metadata.jwk_malformed',
      (holder) => ({ responseMode: 'dc_api.jwt', parameters: withKey({ alg: '' })(holder).parameters ?? {} }),
    ],
    [
      'with padded transaction_data',
      'vp.transaction_data.malformed',
      () => ({
        parameters: { transaction_data: [`${encode({ ...TRANSACTION, a: 1 }).toString('base64url')}==`] },
      }),
    ],
    ['signed, with an empty kid', undefined, () => ({ signed: true, header: { kid: '' } })],
    ['signed, with an empty jti', undefined, () => ({ signed: true, parameters: { jti: '' } })],
    [
      'signed, with a base64url x5c',
      undefined,
      (holder) => ({
        signed: true,
        header: { x5c: [Buffer.from(holder.verifier.certificateBase64, 'base64').toString('base64url')] },
      }),
    ],
  ]

  it.each(dcCases)('%s, is inspected in full', async (_name, code, options) => {
    const holder = await open()
    const given = options(holder)
    const request = await holder.verifier.dcApiRequest({ dcqlQuery: QUERY, origin: ORIGIN, ...given })

    const inspection = await holder.wallet.dcApi.inspect(request, { origin: ORIGIN })

    if (code) expect(severities(inspection.findings, code)).toEqual(['error'])
    // Its signature verifies, whoever checked it.
    expect(severities(inspection.findings, 'trust.verifier.signature_invalid')).toEqual([])
    if (given.signed)
      expect(severities(inspection.findings, 'trust.verifier.anchors_not_configured')).toEqual(['error'])
    const [presentation] = (inspection.payload.vp_token as Record<string, string[]>).pid ?? []
    const { kbJwt } = sdJwtPresentation(presentation)
    expect(kbJwt.nonce).toBe(request.payload.nonce)
    const [entry] = (request.payload.transaction_data ?? []) as string[]
    if (entry !== undefined) {
      expect(kbJwt.transaction_data_hashes).toEqual([createHash('sha256').update(entry).digest('base64url')])
    }
  })

  it.each(dcCases.filter(([, code]) => code !== undefined))(
    '%s, is refused in strict mode',
    async (_name, code, options) => {
      const holder = await open(STRICT)
      const request = await holder.verifier.dcApiRequest({ dcqlQuery: QUERY, origin: ORIGIN, ...options(holder) })

      const error = await holder.wallet.dcApi.inspect(request, { origin: ORIGIN }).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(StrictModeError)
      expect(severities((error as StrictModeError).findings, code ?? '')).toEqual(['error'])
    },
  )
})
