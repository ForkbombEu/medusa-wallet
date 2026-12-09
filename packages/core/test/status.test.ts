import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { decodeStatusList, readStatusReference, statusAt } from '../src/credentials/status-list.js'
import { openWallet, StatusCheckError, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { encodeStatusList, type StatusListTokenOptions, TestIssuer } from './support/test-issuer.js'

const STATUS_URI = 'https://status.medusa.test/lists/1'
const NOW = () => Math.floor(Date.now() / 1000)

let testIssuer: TestIssuer

beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

describe('status list decoding', () => {
  // The examples of draft-ietf-oauth-status-list, Section 4.1.
  it('reads one-bit statuses from the least significant bit of each byte', async () => {
    const list = await decodeStatusList({ bits: 1, lst: 'eNrbuRgAAhcBXQ' })
    expect([...list.bytes]).toEqual([0xb9, 0xa3])
    const statuses = Array.from({ length: 16 }, (_, idx) => statusAt(list, idx))
    expect(statuses).toEqual([1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1])
  })

  it('reads two-bit statuses', async () => {
    const list = await decodeStatusList({ bits: 2, lst: 'eNo76fITAAPfAgc' })
    const statuses = Array.from({ length: 12 }, (_, idx) => statusAt(list, idx))
    expect(statuses).toEqual([1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3])
  })

  it('refuses an index beyond the list, bits outside 1, 2, 4, 8, and a list that is not ZLIB', async () => {
    const list = await decodeStatusList({ bits: 8, lst: await encodeStatusList([7, 9], 8) })
    expect([statusAt(list, 0), statusAt(list, 1)]).toEqual([7, 9])
    expect(() => statusAt(list, 2)).toThrow('index 2 is beyond the end of the list (2 entries)')
    await expect(decodeStatusList({ bits: 3, lst: 'eNrbuRgAAhcBXQ' })).rejects.toThrow('not 1, 2, 4 or 8')
    await expect(decodeStatusList({ bits: 1, lst: 'AAAA' })).rejects.toThrow('not ZLIB compressed')
  })

  it('reads the reference a credential carries, and says what is wrong with a malformed one', () => {
    expect(readStatusReference(undefined)).toBeUndefined()
    expect(readStatusReference({ identifier_list: {} })).toBeUndefined()
    expect(readStatusReference({ status_list: { uri: STATUS_URI, idx: 0 } })).toEqual({
      reference: { uri: STATUS_URI, idx: 0 },
    })
    expect(readStatusReference({ status_list: { uri: STATUS_URI, idx: -1 } })).toEqual({
      problem: '`status.status_list.idx` is not a non-negative integer',
    })
    expect(readStatusReference({ status_list: { idx: 1 } })).toEqual({
      problem: '`status.status_list.uri` is not a non-empty string',
    })
    expect(readStatusReference({ status_list: { uri: 'not a url', idx: 1 } })).toMatchObject({
      problem: expect.stringContaining('is not a URL'),
    })
  })
})

describe('checkStatus', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-status-test-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  // A credential pointing at entry `idx` of the list at STATUS_URI, stored as is.
  const credentialAt = async (idx: number) =>
    wallet.credentials.import(
      await testIssuer.sdJwtVc(undefined, undefined, { status: { status_list: { uri: STATUS_URI, idx } } }),
    )

  // Serves a Status List Token at STATUS_URI holding `statuses`.
  async function serve(statuses: number[], options: Partial<StatusListTokenOptions> & { bits?: 1 | 2 | 4 | 8 } = {}) {
    const { bits = 1, payload = {}, ...token } = options
    const jwt = await testIssuer.statusListToken({
      ...token,
      payload: {
        sub: STATUS_URI,
        iat: NOW(),
        exp: NOW() + 600,
        ttl: 43_200,
        status_list: { bits, lst: await encodeStatusList(statuses, bits) },
        ...payload,
      },
    })
    issuer.routes[STATUS_URI] = () =>
      new Response(jwt, {
        headers: { 'content-type': 'application/statuslist+jwt', 'cache-control': 'max-age=43200', etag: '"1"' },
      })
    return jwt
  }

  const statusRequests = () => issuer.requests.filter((request) => request.url === STATUS_URI)

  it('reports VALID, who signed the list, and that its signer is not the issuer', async () => {
    const credential = await credentialAt(3)
    await serve([0, 1, 1, 0, 1])

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({
      credentialId: credential.id,
      status: 'VALID',
      value: 0,
      idx: 3,
      uri: STATUS_URI,
      signer: {
        method: 'x5c',
        subject: 'CN=Medusa Test Status List',
        issuer: 'CN=Medusa Test Status List',
        thumbprint: expect.any(String),
      },
      signerLinkedToIssuer: false,
      list: { bits: 1, ttl: 43_200, issuedAt: expect.any(Date), expiresAt: expect.any(Date) },
      checkedAt: expect.any(Date),
    })
    const exchange = await wallet.exchanges.get(checked.exchangeId)
    expect(exchange).toMatchObject({
      kind: 'status',
      status: 'succeeded',
      counterparty: STATUS_URI,
      credentialIds: [credential.id],
      steps: [
        {
          name: 'status',
          messages: [
            {
              request: { method: 'GET', url: STATUS_URI, headers: { accept: 'application/statuslist+jwt' } },
              response: { status: 200, headers: { 'content-type': 'application/statuslist+jwt' } },
            },
          ],
        },
      ],
    })
  })

  it('reports INVALID from a list the issuer signed itself, as linked', async () => {
    const credential = await credentialAt(1)
    await serve([0, 1], { signer: 'issuer' })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({
      status: 'INVALID',
      value: 1,
      signer: { subject: expect.stringContaining('Medusa Test Issuer') },
      signerLinkedToIssuer: true,
    })
    expect(await wallet.credentials.get(credential.id)).toMatchObject({ id: credential.id })
  })

  it('reports SUSPENDED, and an application-specific value raw', async () => {
    const suspended = await credentialAt(1)
    const other = await credentialAt(2)
    await serve([0, 2, 3], { bits: 2 })

    expect(await wallet.credentials.checkStatus(suspended.id)).toMatchObject({ status: 'SUSPENDED', value: 2 })
    expect(await wallet.credentials.checkStatus(other.id)).toMatchObject({ status: 'APPLICATION_SPECIFIC', value: 3 })
  })

  it('fetches the list afresh on every check, past any cache', async () => {
    const credential = await credentialAt(0)
    await serve([0])
    expect((await wallet.credentials.checkStatus(credential.id)).status).toBe('VALID')
    await serve([1])
    expect((await wallet.credentials.checkStatus(credential.id)).status).toBe('INVALID')

    expect(statusRequests().map((request) => request.cache)).toEqual(['no-store', 'no-store'])
    expect(await wallet.exchanges.list({ kind: 'status' })).toHaveLength(2)
  })

  it('verifies a list that carries its key as a jwk', async () => {
    const credential = await credentialAt(0)
    await serve([0], { keyIn: 'jwk' })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked.signer).toEqual({ method: 'jwk', thumbprint: expect.any(String) })
    expect(checked.signerLinkedToIssuer).toBe(false)
  })

  it('reads a list Credo itself built and updated', async () => {
    const credential = await credentialAt(5)
    const certificate = testIssuer.signerCertificate('status-list')
    const signer = { method: 'x5c' as const, x5c: [certificate] }
    const created = await testIssuer.credo.tokenStatusList.createTokenStatusList({
      format: 'jwt',
      alg: Kms.KnownJwaSignatureAlgorithms.ES256,
      signer,
      statusListUri: STATUS_URI,
      statusList: { statusListLength: 16, bitsPerStatus: 2 },
    })
    const updated = await testIssuer.credo.tokenStatusList.updateTokenStatusList({
      format: 'jwt',
      alg: Kms.KnownJwaSignatureAlgorithms.ES256,
      signer,
      token: String(created.statusList),
      status: [
        { index: 4, status: 1 },
        { index: 5, status: 2 },
      ],
    })
    issuer.routes[STATUS_URI] = () => new Response(String(updated.statusList))

    expect(await wallet.credentials.checkStatus(credential.id)).toMatchObject({ status: 'SUSPENDED', value: 2 })
  })

  it.each([
    ['a signature that does not verify', { tamper: true }, 'signature does not verify'],
    ['a sub that is not the uri', { payload: { sub: `${STATUS_URI}/other` } }, '`sub`'],
    ['an expired list', { payload: { exp: NOW() - 3600 } }, 'expired at'],
    ['no iat', { payload: { iat: undefined } }, 'has no `iat`'],
    ['another typ', { header: { typ: 'JWT' } }, '`typ`'],
    ['a kid alone', { keyIn: 'kid' as const }, 'kid status-list-key alone is not resolved'],
    ['an index beyond the list', { statuses: [0], idx: 8 }, 'beyond the end of the list'],
  ])('fails with StatusCheckError for %s, and logs the attempt', async (_name, options, message) => {
    const {
      tamper,
      statuses = [0, 0, 0, 0],
      idx = 3,
      ...token
    } = options as Partial<StatusListTokenOptions> & {
      tamper?: boolean
      statuses?: number[]
      idx?: number
    }
    const credential = await credentialAt(idx)
    const jwt = await serve(statuses, token)
    if (tamper) {
      const [header, payload] = jwt.split('.')
      const forged = `${header}.${payload}.${Buffer.from(new Uint8Array(64)).toString('base64url')}`
      issuer.routes[STATUS_URI] = () => new Response(forged)
    }

    const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StatusCheckError)
    expect((error as StatusCheckError).message).toContain(message)
    const exchange = await wallet.exchanges.get((error as StatusCheckError).exchangeId ?? '')
    expect(exchange).toMatchObject({ kind: 'status', status: 'failed', error: { name: 'StatusCheckError' } })
  })

  it('fails with the answer of a list that is not served', async () => {
    const credential = await credentialAt(0)
    issuer.routes[STATUS_URI] = () => new Response('gone', { status: 404 })

    const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

    expect(error).toMatchObject({ name: 'StatusCheckError', message: 'The status list answered HTTP 404' })
    expect((error as StatusCheckError).response).toBe('gone')
  })

  it('surfaces the reference on the credential; one without a reference cannot be checked', async () => {
    const withStatus = await credentialAt(7)
    expect((await wallet.credentials.get(withStatus.id)).statusList).toEqual({ uri: STATUS_URI, idx: 7 })

    const plain = await wallet.credentials.import(await testIssuer.sdJwtVc())
    expect(plain.statusList).toBeUndefined()
    await expect(wallet.credentials.checkStatus(plain.id)).rejects.toThrow('carries no status list reference')

    const mdoc = await wallet.credentials.import(await testIssuer.mdoc())
    await expect(wallet.credentials.checkStatus(mdoc.id)).rejects.toThrow('mdoc credential is not implemented')
    expect(await wallet.exchanges.list({ kind: 'status' })).toEqual([])
  })

  it('receives a credential whose list is revoked and signed by another key, without fetching the list', async () => {
    await serve([1])
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as { proofs: { jwt: string[] } }
      const [header] = (body.proofs.jwt[0] ?? '').split('.')
      const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
      const status = { status_list: { uri: STATUS_URI, idx: 0 } }
      return Response.json({
        credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk), { status }) }],
      })
    }

    const [credential] = await wallet.issuance.receivePreAuthorized(
      await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
    )

    expect(credential?.statusList).toEqual({ uri: STATUS_URI, idx: 0 })
    expect(statusRequests()).toEqual([])
    expect((await wallet.credentials.checkStatus(credential?.id ?? '')).status).toBe('INVALID')
  })
})
