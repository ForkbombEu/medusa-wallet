import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { decodeStatusList, readStatusReference, statusAt } from '../src/credentials/status-list.js'
import { openWallet, StatusCheckError, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import {
  encodeStatusList,
  PID_DOCTYPE,
  type StatusListCwtOptions,
  type StatusListTokenOptions,
  TestIssuer,
} from './support/test-issuer.js'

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
      list: { format: 'jwt', bits: 1, ttl: 43_200, issuedAt: expect.any(Date), expiresAt: expect.any(Date) },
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
    issuer.routes[STATUS_URI] = () =>
      new Response(String(updated.statusList), { headers: { 'content-type': 'application/statuslist+jwt' } })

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
      issuer.routes[STATUS_URI] = () =>
        new Response(forged, { headers: { 'content-type': 'application/statuslist+jwt' } })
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
    expect(mdoc.statusList).toBeUndefined()
    await expect(wallet.credentials.checkStatus(mdoc.id)).rejects.toThrow('carries no status list reference')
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
  describe('mdoc and CWT status lists', () => {
    const CWT = 'application/statuslist+cwt'

    // An mdoc whose MSO points at entry `idx` of the list at STATUS_URI, stored as is.
    const mdocAt = async (idx: number) =>
      wallet.credentials.import(await testIssuer.mdoc(undefined, { status: { uri: STATUS_URI, idx } }))

    // Serves a Status List Token in CWT format at STATUS_URI holding `statuses`.
    async function serveCwt(
      statuses: number[],
      options: Partial<StatusListCwtOptions> & { tamper?: boolean; contentType?: string } = {},
    ) {
      const { tamper, contentType = CWT, ...token } = options
      const cwt = await testIssuer.statusListCwt({
        subject: STATUS_URI,
        statuses,
        expiresAt: new Date(Date.now() + 600_000),
        ttl: 43_200,
        ...token,
      })
      if (tamper) cwt[cwt.length - 1] = (cwt.at(-1) ?? 0) ^ 0xff
      issuer.routes[STATUS_URI] = () =>
        new Response(cwt as Uint8Array<ArrayBuffer>, { headers: { 'content-type': contentType } })
      return cwt
    }

    it('reads the reference in the MSO, asks for a CWT and reports the status and who signed it', async () => {
      const credential = await mdocAt(2)
      expect(credential.statusList).toEqual({ uri: STATUS_URI, idx: 2 })
      await serveCwt([0, 0, 1, 0], { aggregationUri: 'https://status.medusa.test/aggregation' })

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked).toMatchObject({
        status: 'INVALID',
        value: 1,
        idx: 2,
        uri: STATUS_URI,
        signer: { method: 'x5chain', subject: 'CN=Medusa Test Status List', thumbprint: expect.any(String) },
        signerLinkedToIssuer: false,
        list: {
          format: 'cwt',
          bits: 1,
          ttl: 43_200,
          issuedAt: expect.any(Date),
          expiresAt: expect.any(Date),
          aggregationUri: 'https://status.medusa.test/aggregation',
        },
      })
      const [request] = statusRequests()
      expect(request?.headers.get('accept')).toBe(CWT)
      expect(request?.cache).toBe('no-store')
      const exchange = await wallet.exchanges.get(checked.exchangeId)
      expect(exchange?.steps[0]?.messages[0]?.response).toMatchObject({
        status: 200,
        headers: { 'content-type': CWT },
        encoding: 'base64',
      })
    })

    it('links a list the mdoc issuer signed itself, and reads two-bit statuses', async () => {
      const credential = await mdocAt(1)
      await serveCwt([0, 2], { signer: 'issuer', bits: 2 })

      expect(await wallet.credentials.checkStatus(credential.id)).toMatchObject({
        status: 'SUSPENDED',
        value: 2,
        signer: { method: 'x5chain', subject: expect.stringContaining('Medusa Test Issuer') },
        signerLinkedToIssuer: true,
        list: { format: 'cwt', bits: 2 },
      })
    })

    it('verifies a CWT list for an SD-JWT VC too, but refuses a JWT list for an mdoc', async () => {
      const sdJwtVc = await credentialAt(0)
      await serveCwt([0])
      expect(await wallet.credentials.checkStatus(sdJwtVc.id)).toMatchObject({
        status: 'VALID',
        list: { format: 'cwt' },
      })

      const mdoc = await mdocAt(0)
      await serve([0])
      await expect(wallet.credentials.checkStatus(mdoc.id)).rejects.toThrow(
        "an mdoc's status list must be a CWT (ISO/IEC 18013-5), and this one is a JWT",
      )
    })

    it.each([
      ['a signature that does not verify', { tamper: true }, 'signature does not verify with its x5chain'],
      ['a sub that is not the uri', { subject: `${STATUS_URI}/other` }, '`sub`'],
      ['an expired list', { expiresAt: new Date(Date.now() - 3_600_000) }, 'expired at'],
      ['a kid alone', { withoutX5chain: true }, 'carries no x5chain to verify it with (kid alone is not resolved)'],
      ['an index beyond the list', { statuses: [0], idx: 8 }, 'beyond the end of the list'],
      ['another content type', { contentType: 'application/cbor' }, 'content type is "application/cbor"'],
      ['bytes that are no CWT', { garbage: true }, 'is not a status list CWT'],
    ])('fails with StatusCheckError for %s, and logs the attempt', async (_name, options, message) => {
      const {
        statuses = [0, 0, 0, 0],
        idx = 3,
        garbage,
        ...token
      } = options as Partial<StatusListCwtOptions> & {
        tamper?: boolean
        contentType?: string
        garbage?: boolean
        idx?: number
      }
      const credential = await mdocAt(idx)
      await serveCwt(statuses, token)
      if (garbage) {
        issuer.routes[STATUS_URI] = () => new Response(new Uint8Array([1, 2, 3]), { headers: { 'content-type': CWT } })
      }

      const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(StatusCheckError)
      expect((error as StatusCheckError).message).toContain(message)
      const exchange = await wallet.exchanges.get((error as StatusCheckError).exchangeId ?? '')
      expect(exchange).toMatchObject({ kind: 'status', status: 'failed', error: { name: 'StatusCheckError' } })
    })

    it('receives an mdoc whose list is revoked and signed by another key, without fetching the list', async () => {
      await serveCwt([1])
      const metadata = await (
        await issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]?.(new Request(FAKE_ISSUER))
      )?.json()
      issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = () =>
        Response.json({
          ...metadata,
          credential_configurations_supported: {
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
        const body = (await request.json()) as { proofs: { jwt: string[] } }
        const [header] = (body.proofs.jwt[0] ?? '').split('.')
        const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
        const holder = Kms.PublicJwk.fromUnknown(jwk)
        return Response.json({
          credentials: [
            {
              credential: await testIssuer.mdoc(undefined, {
                holder,
                status: { uri: STATUS_URI, idx: 0 },
                signedAt: new Date(),
              }),
            },
          ],
        })
      }
      const offer = issuer
        .offer('pre-authorized_code')
        .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent('pid-mdoc'))

      const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))

      expect(credential).toMatchObject({ format: 'mso_mdoc', statusList: { uri: STATUS_URI, idx: 0 } })
      expect(statusRequests()).toEqual([])
      expect((await wallet.credentials.checkStatus(credential?.id ?? '')).status).toBe('INVALID')
    })
  })
  describe('status list aggregation', () => {
    const AGGREGATION_URI = 'https://status.medusa.test/aggregation'
    const LISTS = [STATUS_URI, 'https://status.medusa.test/lists/2']
    const aggregationRequests = () => issuer.requests.filter((request) => request.url === AGGREGATION_URI)
    const serveAggregation = (response: () => Response = () => Response.json({ status_lists: LISTS })) => {
      issuer.routes[AGGREGATION_URI] = response
    }

    it("fetches the list's aggregation_uri on request, in the same status exchange", async () => {
      const credential = await credentialAt(0)
      await serve([0], {
        payload: { status_list: { bits: 1, lst: await encodeStatusList([0]), aggregation_uri: AGGREGATION_URI } },
      })
      serveAggregation()

      const plain = await wallet.credentials.checkStatus(credential.id)
      expect(plain.list.aggregationUri).toBe(AGGREGATION_URI)
      expect(plain.aggregation).toBeUndefined()
      expect(aggregationRequests()).toEqual([])

      const checked = await wallet.credentials.checkStatus(credential.id, { aggregation: true })

      expect(checked.aggregation).toEqual({ source: 'status_list', uri: AGGREGATION_URI, statusLists: LISTS })
      const [request] = aggregationRequests()
      expect(request?.headers.get('accept')).toBe('application/json')
      expect(request?.cache).toBe('no-store')
      const exchange = await wallet.exchanges.get(checked.exchangeId)
      expect(exchange).toMatchObject({ kind: 'status', status: 'succeeded' })
      expect(exchange?.steps).toHaveLength(1)
      expect(exchange?.steps[0]?.messages.map((message) => message.request.url)).toEqual([STATUS_URI, AGGREGATION_URI])
    })

    it("reads an mdoc's CWT list aggregation_uri too", async () => {
      const credential = await wallet.credentials.import(
        await testIssuer.mdoc(undefined, { status: { uri: STATUS_URI, idx: 0 } }),
      )
      const cwt = await testIssuer.statusListCwt({
        subject: STATUS_URI,
        statuses: [0],
        aggregationUri: AGGREGATION_URI,
      })
      issuer.routes[STATUS_URI] = () =>
        new Response(cwt as Uint8Array<ArrayBuffer>, { headers: { 'content-type': 'application/statuslist+cwt' } })
      serveAggregation()

      expect((await wallet.credentials.checkStatus(credential.id, { aggregation: true })).aggregation).toEqual({
        source: 'status_list',
        uri: AGGREGATION_URI,
        statusLists: LISTS,
      })
    })

    it('leaves the aggregation out when nothing advertises one', async () => {
      const credential = await credentialAt(0)
      await serve([0])

      const checked = await wallet.credentials.checkStatus(credential.id, { aggregation: true })

      expect(checked.aggregation).toBeUndefined()
      expect(issuer.requests.map((request) => request.url)).toEqual([STATUS_URI])
    })

    it.each([
      ['an HTTP error', () => new Response('down', { status: 503 }), 'answered HTTP 503'],
      [
        'another content type',
        () => new Response('{}', { headers: { 'content-type': 'text/html' } }),
        'not application/json',
      ],
      ['no status_lists', () => Response.json({ lists: [] }), 'no `status_lists` array of URIs'],
      ['an entry that is no URI', () => Response.json({ status_lists: ['not a uri'] }), 'no `status_lists` array'],
    ])('reports %s of the aggregation without failing the check', async (_name, answer, message) => {
      const credential = await credentialAt(0)
      await serve([1], {
        payload: { status_list: { bits: 1, lst: await encodeStatusList([1]), aggregation_uri: AGGREGATION_URI } },
      })
      serveAggregation(answer)

      const checked = await wallet.credentials.checkStatus(credential.id, { aggregation: true })

      expect(checked.status).toBe('INVALID')
      expect(checked.aggregation).toMatchObject({
        source: 'status_list',
        uri: AGGREGATION_URI,
        error: { name: 'StatusCheckError', message: expect.stringContaining(message) },
      })
      expect(checked.aggregation?.statusLists).toBeUndefined()
      const exchange = await wallet.exchanges.get(checked.exchangeId)
      expect(exchange).toMatchObject({
        status: 'succeeded',
        steps: [{ name: 'status', error: { name: 'StatusCheckError' } }],
      })
    })

    it("falls back on the issuer metadata's status_list_aggregation_endpoint, kept on receipt", async () => {
      await serve([0])
      serveAggregation()
      const server = issuer.routes[`${FAKE_ISSUER}/.well-known/oauth-authorization-server`]
      const asMetadata = await (await server?.(new Request(FAKE_ISSUER)))?.json()
      issuer.routes[`${FAKE_ISSUER}/.well-known/oauth-authorization-server`] = () =>
        Response.json({ ...asMetadata, status_list_aggregation_endpoint: AGGREGATION_URI })
      issuer.routes[`${FAKE_ISSUER}/token`] = () =>
        Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
      issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
      issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
        const body = (await request.json()) as { proofs: { jwt: string[] } }
        const [header] = (body.proofs.jwt[0] ?? '').split('.')
        const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
        const status = { status_list: { uri: STATUS_URI, idx: 0 } }
        return Response.json({
          credentials: [
            { credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk), { status }) },
          ],
        })
      }
      const [credential] = await wallet.issuance.receivePreAuthorized(
        await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')),
      )

      const checked = await wallet.credentials.checkStatus(credential?.id ?? '', { aggregation: true })

      expect(checked.aggregation).toEqual({ source: 'issuer_metadata', uri: AGGREGATION_URI, statusLists: LISTS })
    })
  })
})
