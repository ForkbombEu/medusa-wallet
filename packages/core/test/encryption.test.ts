import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms, TypedArrayEncoder } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { type Exchange, IssuanceError, openWallet, StrictModeError, type Wallet } from '../src/index.js'
import { planEncryption } from '../src/issuance/encryption.js'
import { concatKdf, decryptJwe, encryptJwe, generateEncryptionKey } from '../src/issuance/jwe.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

const ISSUER_KID = 'issuer-encryption-key'
const CREDENTIAL_ENDPOINT = `${FAKE_ISSUER}/credential`

let testIssuer: TestIssuer
let issuerKey: Record<string, unknown>

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
  issuerKey = await testIssuer.encryptionKey(ISSUER_KID)
})
afterAll(async () => {
  await testIssuer.close()
})

const header = (jwe: string) =>
  JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(jwe.split('.')[0] ?? ''))) as Record<
    string,
    unknown
  >

describe('JWE', () => {
  // RFC 7518 Appendix C: the key ECDH-ES derives for A128GCM, with apu "Alice" and apv "Bob".
  it('derives the content encryption key of RFC 7518 Appendix C', async () => {
    const z = new Uint8Array([
      158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106, 72,
      246, 218, 167, 121, 140, 254, 144, 196,
    ])
    const key = await concatKdf(
      z,
      'A128GCM',
      TypedArrayEncoder.fromUtf8String('Alice'),
      TypedArrayEncoder.fromUtf8String('Bob'),
    )

    expect(TypedArrayEncoder.toBase64Url(key)).toBe('VqqN6vgjbSBcIijNcacQGg')
  })

  it('decrypts what it encrypts, with the given header parameters', async () => {
    const { privateKey, publicJwk } = await generateEncryptionKey()

    const jwe = await encryptJwe('{"a":1}', publicJwk, 'A128GCM', { kid: 'k-1' })

    expect(jwe.split('.')).toHaveLength(5)
    expect(header(jwe)).toMatchObject({ alg: 'ECDH-ES', enc: 'A128GCM', kid: 'k-1', epk: { kty: 'EC', crv: 'P-256' } })
    expect(await decryptJwe(jwe, privateKey)).toMatchObject({ plaintext: '{"a":1}', header: { kid: 'k-1' } })
  })

  it('interoperates with Credo on Askar both ways', async () => {
    const toAskar = await encryptJwe('to the issuer', issuerKey as never, 'A256GCM', { kid: ISSUER_KID })
    expect(await testIssuer.decrypt(toAskar)).toBe('to the issuer')

    const { privateKey, publicJwk } = await generateEncryptionKey()
    const fromAskar = await testIssuer.encrypt('to the wallet', { ...publicJwk, kid: 'wallet' }, 'A256GCM')
    expect((await decryptJwe(fromAskar, privateKey)).plaintext).toBe('to the wallet')
  })

  it('refuses a JWE sent to another key, or with another algorithm', async () => {
    const mine = await generateEncryptionKey()
    const other = await generateEncryptionKey()
    const jwe = await encryptJwe('secret', other.publicJwk, 'A256GCM')

    await expect(decryptJwe(jwe, mine.privateKey)).rejects.toThrow()
    const [, ...rest] = jwe.split('.')
    const rsa = TypedArrayEncoder.toBase64Url(TypedArrayEncoder.fromUtf8String('{"alg":"RSA-OAEP","enc":"A256GCM"}'))
    await expect(decryptJwe([rsa, ...rest].join('.'), mine.privateKey)).rejects.toThrow(/RSA-OAEP/)
  })
})

const requestEncryption = (overrides: Record<string, unknown> = {}) => ({
  jwks: { keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', kid: ISSUER_KID, alg: 'ECDH-ES', use: 'enc' }] },
  enc_values_supported: ['A128GCM', 'A256GCM'],
  encryption_required: false,
  ...overrides,
})
const responseEncryption = (overrides: Record<string, unknown> = {}) => ({
  alg_values_supported: ['ECDH-ES'],
  enc_values_supported: ['A256GCM'],
  encryption_required: false,
  ...overrides,
})
const metadata = (fields: Record<string, unknown>) => ({ credential_endpoint: CREDENTIAL_ENDPOINT, ...fields })

describe('planEncryption', () => {
  it('encrypts nothing unless asked or required', () => {
    expect(planEncryption(metadata({}), false)).toBeUndefined()
    expect(
      planEncryption(
        metadata({
          credential_request_encryption: requestEncryption(),
          credential_response_encryption: responseEncryption(),
        }),
        false,
      ),
    ).toBeUndefined()
  })

  it('encrypts the request and asks for an encrypted response when asked, preferring A256GCM', () => {
    const plan = planEncryption(
      metadata({
        credential_request_encryption: requestEncryption(),
        credential_response_encryption: responseEncryption(),
      }),
      true,
    )

    expect(plan).toMatchObject({
      credentialEndpoint: CREDENTIAL_ENDPOINT,
      request: { jwk: { kid: ISSUER_KID }, enc: 'A256GCM' },
      response: { enc: 'A256GCM' },
    })
  })

  it('follows what the issuer requires', () => {
    const responseRequired = planEncryption(
      metadata({
        credential_request_encryption: requestEncryption(),
        credential_response_encryption: responseEncryption({ encryption_required: true }),
      }),
      false,
    )
    expect(responseRequired?.response).toEqual({ enc: 'A256GCM' })

    const requestRequired = planEncryption(
      metadata({ credential_request_encryption: requestEncryption({ encryption_required: true }) }),
      false,
    )
    expect(requestRequired?.request.enc).toBe('A256GCM')
    expect(requestRequired?.response).toBeUndefined()
  })

  it('fails when the issuer cannot do what is needed', () => {
    const both = (request: Record<string, unknown>, response: Record<string, unknown>) =>
      metadata({ credential_request_encryption: request, credential_response_encryption: response })

    expect(() => planEncryption(metadata({}), true)).toThrow(/no credential_response_encryption/)
    expect(() => planEncryption(metadata({ credential_response_encryption: responseEncryption() }), true)).toThrow(
      /no credential_request_encryption/,
    )
    expect(() =>
      planEncryption(
        metadata({ credential_response_encryption: responseEncryption({ encryption_required: true }) }),
        false,
      ),
    ).toThrow(IssuanceError)
    expect(() =>
      planEncryption(
        both(requestEncryption({ jwks: { keys: [{ kty: 'RSA', kid: 'r' }] } }), responseEncryption()),
        true,
      ),
    ).toThrow(/no key medusa can encrypt to/)
    expect(() =>
      planEncryption(both(requestEncryption({ enc_values_supported: ['A256CBC-HS512'] }), responseEncryption()), true),
    ).toThrow(/none of the enc values/)
    expect(() =>
      planEncryption(both(requestEncryption(), responseEncryption({ alg_values_supported: ['ECDH-ES+A256KW'] })), true),
    ).toThrow(/does not support ECDH-ES/)
  })
})

describe('encrypted issuance', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-encryption-test-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  // The fake issuer's metadata, plus the encryption parameters of `fields`.
  function advertise(fields: Record<string, unknown>) {
    const key = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
    const original = issuer.routes[key]
    issuer.routes[key] = async (request) => {
      const plain = (await (await original?.(request))?.json()) as Record<string, unknown>
      return Response.json({ ...plain, ...fields })
    }
  }

  // Decrypts the credential request and issues an SD-JWT VC bound to its proof, encrypted when the wallet asked.
  function issueEncrypted({ inClear = false, kid }: { inClear?: boolean; kid?: string } = {}) {
    issuer.routes[CREDENTIAL_ENDPOINT] = async (request) => {
      const body = JSON.parse(await testIssuer.decrypt(await request.text())) as {
        proofs?: { jwt?: string[] }
        credential_response_encryption?: { jwk: Record<string, unknown>; enc: 'A256GCM' }
      }
      const { jwk } = header(body.proofs?.jwt?.[0] ?? '') as { jwk: unknown }
      const credential = await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk))
      const response = JSON.stringify({ credentials: [{ credential }] })
      const encryption = body.credential_response_encryption
      if (!encryption || inClear) return new Response(response, { headers: { 'content-type': 'application/json' } })
      const to = kid === undefined ? encryption.jwk : { ...encryption.jwk, kid }
      return new Response(await testIssuer.encrypt(response, to, encryption.enc), {
        headers: { 'content-type': 'application/jwt' },
      })
    }
  }

  const receive = async (encrypt?: boolean) =>
    wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')), {
      ...(encrypt !== undefined && { encrypt }),
    })
  const credentialMessage = (exchange: Exchange | undefined) =>
    exchange?.steps
      .find((step) => step.name === 'issuance')
      ?.messages.find((message) => message.request.url === CREDENTIAL_ENDPOINT)

  it('encrypts the request, decrypts the response, and logs both as sent with their plaintext', async () => {
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption(),
    })
    issueEncrypted()

    const [credential] = await receive(true)

    expect(credential?.type).toBe('urn:eudi:pid:1')
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    const message = credentialMessage(exchange)
    expect(message?.request.headers['content-type']).toBe('application/jwt')
    expect(header(message?.request.body ?? '')).toMatchObject({ alg: 'ECDH-ES', enc: 'A256GCM', kid: ISSUER_KID })
    const sent = JSON.parse(message?.request.plaintext ?? '{}') as Record<string, unknown>
    expect(sent).toMatchObject({
      credential_configuration_id: 'pid-sd-jwt',
      proofs: { jwt: [expect.any(String)] },
      credential_response_encryption: { jwk: { kty: 'EC', crv: 'P-256', alg: 'ECDH-ES' }, enc: 'A256GCM' },
    })
    expect(message?.response?.headers['content-type']).toBe('application/jwt')
    expect(message?.response?.body?.split('.')).toHaveLength(5)
    expect(message?.response?.body).not.toContain(credential?.raw)
    expect(message?.response?.plaintext).toContain(credential?.raw)
  })

  it('encrypts without being asked when the issuer requires it', async () => {
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption({ encryption_required: true }),
    })
    issueEncrypted()

    await receive()

    const message = credentialMessage((await wallet.exchanges.list())[0])
    expect(message?.request.plaintext).toContain('credential_response_encryption')
    expect(message?.response?.plaintext).toContain('credentials')
  })

  it('sends the request in clear when the issuer neither requires encryption nor is asked to', async () => {
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption(),
    })
    issuer.routes[CREDENTIAL_ENDPOINT] = () => Response.json({ error: 'invalid_credential_request' }, { status: 400 })

    await expect(receive()).rejects.toBeInstanceOf(IssuanceError)

    const message = credentialMessage((await wallet.exchanges.list())[0])
    expect(message?.request.headers['content-type']).toBe('application/json')
    expect(message?.request.plaintext).toBeUndefined()
  })

  const findingsOf = (exchange: Exchange | undefined) =>
    (exchange?.findings ?? []).filter((finding) => finding.code.startsWith('vci.credential_response.'))

  it('reports an answer in clear as an error finding and stores the credential all the same', async () => {
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption(),
    })
    issueEncrypted({ inClear: true })

    const [credential] = await receive(true)

    expect(credential?.type).toBe('urn:eudi:pid:1')
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(findingsOf(exchange)).toEqual([
      expect.objectContaining({
        code: 'vci.credential_response.not_encrypted',
        severity: 'error',
        area: 'issuance',
        step: 'issuance',
        message: expect.stringMatching(/answered in clear \(application\/json\)/),
      }),
    ])
    expect(credentialMessage(exchange)?.request.plaintext).toContain('credential_response_encryption')
  })

  it('reports a response that names another key than the one medusa sent, and reads it all the same', async () => {
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption(),
    })
    issueEncrypted({ kid: 'someone-else' })

    const [credential] = await receive(true)

    expect(credential?.type).toBe('urn:eudi:pid:1')
    const [exchange] = await wallet.exchanges.list()
    expect(findingsOf(exchange)).toEqual([
      expect.objectContaining({
        code: 'vci.credential_response.kid_mismatch',
        severity: 'error',
        message: expect.stringMatching(/names kid someone-else/),
      }),
    ])
    // What was decrypted is logged, so the mismatch can be inspected.
    expect(credentialMessage(exchange)?.response?.plaintext).toContain('credentials')
  })

  it('refuses an answer in clear in strict mode for issuance, storing nothing', async () => {
    await wallet.close()
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'strict.db')),
      strict: { enabled: true, areas: ['issuance'] },
    })
    advertise({
      credential_request_encryption: requestEncryption({ jwks: { keys: [issuerKey] } }),
      credential_response_encryption: responseEncryption(),
    })
    issueEncrypted({ inClear: true })

    const error = await receive(true).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).findings.map((finding) => finding.code)).toEqual([
      'vci.credential_response.not_encrypted',
    ])
    expect(await wallet.credentials.list()).toEqual([])
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('failed')
    expect(exchange?.steps.find((step) => step.name === 'storage')).toBeUndefined()
  })

  it('fails before the credential request when the issuer cannot encrypt', async () => {
    issueEncrypted()

    await expect(receive(true)).rejects.toThrow(/no credential_response_encryption/)

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.steps.find((step) => step.name === 'issuance')?.messages ?? []).toEqual([])
    expect(issuer.requests.map((request) => request.url)).not.toContain(CREDENTIAL_ENDPOINT)
  })
})
