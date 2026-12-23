import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms, type X509Certificate, X509KeyUsage } from '@credo-ts/core'
import { nodePlatform } from '@medusa-wallet/node'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { createAgent, type MedusaAgent } from '../src/agent.js'
import { decodeJws } from '../src/federation/jws.js'
import { levelFindings, type ProofTypeMetadata, providerAttestationFindings } from '../src/keys/attestation-findings.js'
import { encodeStatusList, TestIssuer } from './support/test-issuer.js'

const PROVIDER = 'https://wallet-provider.medusa.test/key-attestation/jwk-set'
const LIST = 'https://status.medusa.test/list/1'
const DAY = 24 * 60 * 60 * 1000
const base64Url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const seconds = (ms = 0) => Math.floor((Date.now() + ms) / 1000)

// Attestations a wallet provider with a CA signs, right but for what each test changes.
describe('what a wallet provider attestation is found with', () => {
  let dir: string
  let agent: MedusaAgent
  let lists: TestIssuer
  let answerList: () => Response | Promise<Response>
  let keyId: string
  let jwk: Record<string, unknown>
  /** Certificates by name, base64 DER. */
  let certificates: Record<'leaf' | 'expired' | 'future' | 'otherKey' | 'selfSigned' | 'root' | 'otherRoot', string>

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-attestation-findings-'))
    const platform = nodePlatform({ path: join(dir, 'wallet.db') })
    const fetch = (async () => answerList()) as unknown as typeof globalThis.fetch
    agent = createAgent({ platform: { ...platform, dependencies: { ...platform.dependencies, fetch } } })
    await agent.initialize()
    lists = await TestIssuer.create()
    const createKey = async () => {
      const created = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      return { ...created, key: Kms.PublicJwk.fromPublicJwk(created.publicJwk) }
    }
    const signing = await createKey()
    keyId = signing.keyId
    jwk = { ...signing.publicJwk }
    const createRoot = async (commonName: string) => {
      const { key } = await createKey()
      const root = await agent.x509.createCertificate({
        authorityKey: key,
        issuer: { commonName, countryName: 'NL' },
        extensions: { basicConstraints: { ca: true }, keyUsage: { usages: [X509KeyUsage.KeyCertSign] } },
      })
      return { key, root }
    }
    const { key: rootKey, root } = await createRoot('Test Provider CA')
    const { root: otherRoot } = await createRoot('Another CA')
    const issue = (subjectPublicKey: Kms.PublicJwk, from: number, to: number) =>
      agent.x509.createCertificate({
        authorityKey: rootKey,
        subjectPublicKey,
        issuer: root.subject,
        subject: { commonName: 'Test Provider', countryName: 'NL' },
        validity: { notBefore: new Date(Date.now() + from * DAY), notAfter: new Date(Date.now() + to * DAY) },
        extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
      })
    const selfSigned = await agent.x509.createCertificate({
      authorityKey: signing.key,
      issuer: { commonName: 'Self-signed Provider', countryName: 'NL' },
      extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
    })
    const base64 = (certificate: X509Certificate) => certificate.toString('base64')
    certificates = {
      leaf: base64(await issue(signing.key, -1, 30)),
      expired: base64(await issue(signing.key, -30, -1)),
      future: base64(await issue(signing.key, 1, 30)),
      otherKey: base64(await issue((await createKey()).key, -1, 30)),
      selfSigned: base64(selfSigned),
      root: base64(root),
      otherRoot: base64(otherRoot),
    }
  })
  afterAll(async () => {
    await agent.shutdown()
    await lists.close()
    await rm(dir, { recursive: true, force: true })
  })
  beforeEach(() => {
    answerList = () => {
      throw new Error('no status list expected')
    }
  })

  interface Changes {
    header?: Record<string, unknown>
    payload?: Record<string, unknown>
    /** Changes the signature once made. */
    signature?: string
  }

  async function sign({ header = {}, payload = {}, signature }: Changes): Promise<string> {
    const input = [
      base64Url({ typ: 'key-attestation+jwt', alg: 'ES256', x5c: [certificates.leaf], ...header }),
      base64Url({
        iat: seconds(),
        exp: seconds(DAY),
        attested_keys: [jwk],
        key_storage: ['iso_18045_high'],
        user_authentication: ['iso_18045_high'],
        ...payload,
      }),
    ].join('.')
    const data = new TextEncoder().encode(input)
    const signed = await agent.kms.sign({ keyId, algorithm: 'ES256', data, expectedPublicJwk: null })
    return `${input}.${signature ?? Buffer.from(signed.signature).toString('base64url')}`
  }

  async function found(changes: Changes = {}, metadata?: ProofTypeMetadata) {
    const findings = await providerAttestationFindings(agent, PROVIDER, decodeJws(await sign(changes)), metadata)
    // All warnings, on the issuance step, naming the provider: no finding blames the issuer or refuses in strict mode.
    for (const finding of findings) {
      expect(finding).toMatchObject({ severity: 'warning', step: 'issuance', area: 'issuance' })
      expect(finding.message).toContain(PROVIDER)
    }
    return findings.map(({ code, message, spec }) => ({
      code: code.replace('vci.key_attestation.', ''),
      message,
      spec,
    }))
  }

  it('is nothing for one that follows the specifications', async () => {
    const metadata = {
      proof_signing_alg_values_supported: ['ES256'],
      key_attestations_required: { key_storage: ['iso_18045_high'], user_authentication: ['iso_18045_high'] },
    }

    expect(await found({}, metadata)).toEqual([])
    expect(await found({ payload: { certification: 'https://provider.example/certification' } })).toEqual([])
    expect(await found({ payload: { exp: undefined, status: {} } })).toEqual([])
  })

  const D1 = 'OpenID4VCI 1.0 Appendix D.1'
  const HAIP = 'OpenID4VC HAIP 1.0 §4.5.1'
  const RFC_5280 = 'RFC 5280 §6.1'

  it.each<[string, () => Changes, [code: string, message: string, spec: string][]]>([
    ['a broken signature', () => ({ signature: 'A'.repeat(86) }), [['signature_invalid', 'x5c leaf', D1]]],
    ['a signature of another length', () => ({ signature: 'AAAA' }), [['signature_invalid', 'x5c leaf', D1]]],
    [
      'a certificate of another key',
      () => ({ header: { x5c: [certificates.otherKey] } }),
      [['signature_invalid', 'does not verify with the key of its x5c leaf', D1]],
    ],
    ['no alg', () => ({ header: { alg: undefined } }), [['alg_invalid', 'has no alg', D1]]],
    ['alg none', () => ({ header: { alg: 'none' } }), [['alg_invalid', '"none"', D1]]],
    ['a MAC', () => ({ header: { alg: 'HS256' } }), [['alg_invalid', '"HS256"', D1]]],
    [
      'an alg its key does not fit',
      () => ({ header: { alg: 'ES384' } }),
      [['signature_unverified', 'is on P-256, not P-384', D1]],
    ],
    [
      'an alg medusa does not support',
      () => ({ header: { alg: 'EdDSA' } }),
      [['signature_unverified', 'unsupported signature algorithm EdDSA', D1]],
    ],
    [
      'a jwk instead of x5c, which verifies',
      () => ({ header: { x5c: undefined, jwk } }),
      [['x5c_missing', 'no x5c, only jwk', HAIP]],
    ],
    [
      'a kid alone',
      () => ({ header: { x5c: undefined, kid: 'key-1' } }),
      [
        ['x5c_missing', 'no x5c, only kid', HAIP],
        ['signature_unverified', 'carries no key medusa can use', D1],
      ],
    ],
    [
      'an unreadable certificate',
      () => ({ header: { x5c: ['AAAA'] } }),
      [
        ['x5c_invalid', 'a certificate 1 that cannot be read', RFC_5280],
        ['signature_unverified', 'its x5c holds no usable key', D1],
      ],
    ],
    [
      'an x5c that is not an array',
      () => ({ header: { x5c: certificates.leaf } }),
      [
        ['x5c_invalid', 'not a non-empty array', 'RFC 7515 §4.1.6'],
        ['signature_unverified', 'no usable key', D1],
      ],
    ],
    [
      'an expired certificate',
      () => ({ header: { x5c: [certificates.expired] } }),
      [['x5c_expired', 'which expired at', RFC_5280]],
    ],
    [
      'a certificate not valid yet',
      () => ({ header: { x5c: [certificates.future] } }),
      [['x5c_not_yet_valid', 'not valid before', RFC_5280]],
    ],
    [
      'a self-signed signing certificate',
      () => ({ header: { x5c: [certificates.selfSigned] } }),
      [['x5c_self_signed', 'Self-signed Provider', HAIP]],
    ],
    [
      'its trust anchor in x5c',
      () => ({ header: { x5c: [certificates.leaf, certificates.root] } }),
      [['x5c_trust_anchor_included', 'Test Provider CA', HAIP]],
    ],
    [
      'a chain that is not linked',
      () => ({ header: { x5c: [certificates.leaf, certificates.otherRoot] } }),
      [
        ['x5c_chain_broken', 'is not signed by the next certificate', RFC_5280],
        ['x5c_trust_anchor_included', 'Another CA', HAIP],
      ],
    ],
    ['no iat', () => ({ payload: { iat: undefined } }), [['iat_missing', 'has no iat', D1]]],
    ['an iat to come', () => ({ payload: { iat: seconds(DAY) } }), [['iat_future', 'in the future', `${D1}, F.4`]]],
    ['an iat of text', () => ({ payload: { iat: 'now' } }), [['claim_malformed', 'iat that is not an integer', D1]]],
    ['a fraction as exp', () => ({ payload: { exp: 1.5 } }), [['claim_malformed', 'exp that is not an integer', D1]]],
    [
      'levels that are not arrays',
      () => ({ payload: { key_storage: 'high', user_authentication: [] } }),
      [
        ['claim_malformed', 'key_storage that is not a non-empty array of strings: "high"', D1],
        ['claim_malformed', 'user_authentication that is not a non-empty array of strings: []', D1],
      ],
    ],
    [
      'a certification that is no URL',
      () => ({ payload: { certification: 'yes' } }),
      [['claim_malformed', 'certification that is not a URL', D1]],
    ],
    ['a status of text', () => ({ payload: { status: 'ok' } }), [['claim_malformed', 'not a JSON object', D1]]],
  ])('names %s', async (_name, changes, expected) => {
    expect(await found(changes())).toEqual(
      expected.map(([code, message, spec]) => ({ code, message: expect.stringContaining(message), spec })),
    )
  })

  it('names an alg the issuer does not list for the proof type', async () => {
    expect(await found({}, { proof_signing_alg_values_supported: ['ES384', 'EdDSA'] })).toEqual([
      {
        code: 'alg_not_offered',
        message: expect.stringContaining('is signed with ES256, and the issuer lists only ES384, EdDSA'),
        spec: 'OpenID4VCI 1.0 Appendix F.1, F.3',
      },
    ])
  })

  it('names each claimed level the issuer accepts none of, for any attester', async () => {
    const required = { key_storage: ['iso_18045_high'], user_authentication: ['iso_18045_high', 'iso_18045_moderate'] }
    const spec = 'OpenID4VCI 1.0 §12.2.4'
    const payload = { key_storage: ['iso_18045_basic'], user_authentication: undefined }

    expect(await found({ payload }, { key_attestations_required: required })).toEqual([
      {
        code: 'key_storage_not_accepted',
        message: expect.stringContaining(
          'claims key_storage iso_18045_basic, and the issuer accepts only iso_18045_high',
        ),
        spec,
      },
      {
        code: 'user_authentication_not_accepted',
        message: expect.stringContaining('claims no user_authentication, and the issuer accepts only'),
        spec,
      },
    ])
    expect(levelFindings('it', { payload }, {})).toEqual([])
    expect(levelFindings('it', { payload }, undefined)).toEqual([])
    expect(levelFindings('it', { payload: { user_authentication: ['iso_18045_moderate'] } }, required)).toHaveLength(1)
  })

  describe('its status', () => {
    const TS3 = 'EUDI TS3 1.5.2'
    const reference = { status_list: { idx: 1, uri: LIST } }
    const longEnough = () => seconds(60 * DAY)

    async function listing(value: number, claims: Record<string, unknown> = {}, header: Record<string, unknown> = {}) {
      const payload = {
        sub: LIST,
        iat: seconds(),
        exp: seconds(DAY),
        status_list: { bits: 2, lst: await encodeStatusList([0, value], 2) },
        ...claims,
      }
      const token = await lists.statusListToken({ payload, header })
      answerList = () => new Response(token, { headers: { 'content-type': 'application/statuslist+jwt' } })
    }

    it('is nothing while the lists say VALID', async () => {
      await listing(0)

      expect(
        await found({
          payload: { status: reference, key_storage_status: { status: reference, exp: longEnough() } },
        }),
      ).toEqual([])
    })

    it.each([
      [1, 'INVALID (1)'],
      [2, 'SUSPENDED (2)'],
    ])('names a status of %i', async (value, name) => {
      await listing(value)

      expect(
        await found({
          payload: { status: reference, key_storage_status: { status: reference, exp: longEnough() } },
        }),
      ).toEqual([
        {
          code: 'status_not_valid',
          message: `the status of the key attestation of the wallet provider ${PROVIDER} is ${name} in ${LIST} at index 1`,
          spec: D1,
        },
        {
          code: 'status_not_valid',
          message: expect.stringContaining(`the key_storage_status of the key attestation`),
          spec: `${TS3} §2.3.2`,
        },
      ])
    })

    it('names a list that cannot be reached, answers an error, or breaks a rule', async () => {
      const payload = { status: reference }
      expect(await found({ payload })).toMatchObject([
        { code: 'status_unknown', message: expect.stringContaining('could not be fetched: no status list expected') },
      ])
      answerList = () => new Response('gone', { status: 404 })
      expect(await found({ payload })).toMatchObject([
        { code: 'status_unknown', message: expect.stringContaining('HTTP 404') },
      ])
      await listing(0, { exp: seconds(-DAY), sub: 'https://other.example/' })
      expect(await found({ payload })).toMatchObject([
        { code: 'status_list_invalid', message: expect.stringMatching(/not the key attestation's uri.*expired at/) },
      ])
      await listing(1, {}, { x5c: undefined })
      expect(await found({ payload })).toMatchObject([
        { code: 'status_unknown', message: expect.stringContaining('(the list, not verified, says INVALID (1))') },
      ])
    })

    it('names a reference that is malformed, and a key storage status kept for too short a time', async () => {
      expect(await found({ payload: { status: { status_list: { idx: -1, uri: LIST } } } })).toMatchObject([
        { code: 'status_malformed', spec: D1 },
      ])
      expect(await found({ payload: { key_storage_status: 'ok' } })).toMatchObject([
        { code: 'status_malformed', message: expect.stringContaining('without a status object') },
        { code: 'status_malformed', message: expect.stringContaining('without a numeric exp') },
      ])
      await listing(0)
      expect(
        await found({ payload: { key_storage_status: { status: reference, exp: seconds(30 * DAY) } } }),
      ).toMatchObject([{ code: 'status_period_short', spec: `${TS3} §2.4.2` }])
    })
  })
})
