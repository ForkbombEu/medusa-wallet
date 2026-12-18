import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { decodeStatusList, readStatusReference, statusAt } from '../src/credentials/status-list.js'
import { type Finding, openWallet, type StrictMode, StrictModeError, type Wallet } from '../src/index.js'

/** The status rules a list breaks: the warnings and errors found, but a status that is not VALID. */
const problems = (findings: readonly Finding[] | undefined) =>
  (findings ?? [])
    .filter((finding) => finding.severity !== 'info' && finding.code !== 'status.not_valid')
    .map((finding) => finding.message)

const STRICT_STATUS: StrictMode = { enabled: true, areas: ['status'] }

import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import {
  encodeStatusList,
  PID_DOCTYPE,
  type StatusListCwtOptions,
  type StatusListTokenOptions,
  TestIssuer,
} from './support/test-issuer.js'

const STATUS_URI = 'https://status.medusa.test/lists/1'
const HTTP_STATUS_URI = 'http://status.medusa.test/lists/1'
const NOW = () => Math.floor(Date.now() / 1000)
const JWT = 'application/statuslist+jwt'

/** `jwt` with a signature of zeros, which verifies with no key. */
const forge = (jwt: string) => {
  const [header, payload] = jwt.split('.')
  return `${header}.${payload}.${Buffer.from(new Uint8Array(64)).toString('base64url')}`
}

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
    ['a kid alone', { keyIn: 'kid' as const }, 'kid status-list-key alone is not resolved'],
    ['an index beyond the list', { statuses: [0], idx: 8 }, 'beyond the end of the list'],
  ])('establishes no status for %s, reports why and logs the attempt', async (_name, options, message) => {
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
    if (tamper) issuer.routes[STATUS_URI] = () => new Response(forge(jwt), { headers: { 'content-type': JWT } })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({ established: false, reason: { message: expect.stringContaining(message) } })
    expect(checked.status).toBeUndefined()
    expect(checked.findings).toContainEqual(
      expect.objectContaining({ code: checked.established ? undefined : checked.reason.code, severity: 'error' }),
    )
    const exchange = await wallet.exchanges.get(checked.exchangeId)
    expect(exchange).toMatchObject({ kind: 'status', status: 'failed', error: { name: 'StatusCheckError' } })
  })

  it('reads on past a signature that does not verify: what the list says, unverified, and every rule it breaks', async () => {
    const credential = await credentialAt(1)
    const jwt = await serve([0, 1], { payload: { exp: NOW() - 3600 } })
    issuer.routes[STATUS_URI] = () => new Response(forge(jwt), { headers: { 'content-type': JWT } })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({
      established: false,
      reason: { code: 'status.unverifiable' },
      idx: 1,
      uri: STATUS_URI,
      signer: { method: 'x5c' },
      list: { format: 'jwt', bits: 1 },
      unverified: { status: 'INVALID', value: 1 },
    })
    expect(checked.findings.map((finding) => finding.code)).toEqual(['status.unverifiable', 'status.list_expired'])
  })

  it('refuses a status it cannot establish with strict mode on for status, carrying what it found', async () => {
    await wallet.close()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), strict: STRICT_STATUS })
    const credential = await credentialAt(0)
    issuer.routes[STATUS_URI] = () => new Response('down', { status: 503 })

    const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).status).toMatchObject({
      established: false,
      reason: { code: 'status.http_error', response: 'down' },
    })
    const exchange = await wallet.exchanges.get((error as StrictModeError).exchangeId ?? '')
    expect(exchange).toMatchObject({ status: 'failed', error: { name: 'StrictModeError' } })
  })

  // Each finding names the rule it breaks and how hard: an error fails the check with strict mode on for status.
  it.each([
    [
      'a sub that is not the uri',
      { payload: { sub: `${STATUS_URI}/other` } },
      'lists/1/other" is not the credential\'s uri',
    ],
    ['no sub', { payload: { sub: undefined } }, 'has no `sub`'],
    ['an expired list', { payload: { exp: NOW() - 3600 } }, 'the Status List Token expired at'],
    ['a list not valid yet', { payload: { nbf: NOW() + 3600 } }, 'is not valid before'],
    ['no iat', { payload: { iat: undefined } }, 'the Status List Token has no `iat`'],
    ['an iat in the future', { payload: { iat: NOW() + 3600 } }, 'issued in the future, at'],
    ['a ttl that is not positive', { payload: { ttl: 0 } }, '`ttl` is not positive'],
    ['a ttl that is not a number', { payload: { ttl: 'soon' } }, '`ttl` is not a number'],
    ['another typ', { header: { typ: 'JWT' } }, '`typ` is "JWT", not "statuslist+jwt"'],
  ])('reads the status of %s, with a warning', async (_name, token, warning) => {
    const credential = await credentialAt(1)
    await serve([0, 1], token as Partial<StatusListTokenOptions>)

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked.status).toBe('INVALID')
    expect(problems(checked.findings)).toEqual([expect.stringContaining(warning)])
    expect(checked.findings[0]).toMatchObject({ code: 'status.not_valid', severity: 'error', area: 'status' })
    expect(await wallet.exchanges.get(checked.exchangeId)).toMatchObject({ status: 'succeeded' })
  })

  it('reads a JWT list served without its content type by its shape, with a warning', async () => {
    const credential = await credentialAt(0)
    const jwt = await serve([0])
    issuer.routes[STATUS_URI] = () => new Response(jwt, { headers: { 'content-type': 'text/plain' } })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({ status: 'VALID', list: { format: 'jwt' } })
    expect(checked.findings).toContainEqual({
      code: 'status.content_type',
      severity: 'error',
      message: 'the answer\'s content type is "text/plain", not application/statuslist+jwt',
      spec: 'draft-ietf-oauth-status-list-16 §8.2',
      step: 'status',
      area: 'status',
    })
  })

  it('reports no warning for a list that follows the draft, its typ with the application/ prefix included', async () => {
    const credential = await credentialAt(0)
    await serve([0])
    expect(problems((await wallet.credentials.checkStatus(credential.id)).findings)).toEqual([])
    await serve([0], { header: { typ: 'application/statuslist+jwt' } })
    expect(problems((await wallet.credentials.checkStatus(credential.id)).findings)).toEqual([])
  })

  it('reports the answer of a list that is not served', async () => {
    const credential = await credentialAt(0)
    issuer.routes[STATUS_URI] = () => new Response('gone', { status: 404 })

    const checked = await wallet.credentials.checkStatus(credential.id)

    expect(checked).toMatchObject({
      established: false,
      reason: { code: 'status.http_error', message: 'The status list answered HTTP 404', response: 'gone' },
      findings: [expect.objectContaining({ code: 'status.http_error', severity: 'error', step: 'status' })],
    })
    const exchange = await wallet.exchanges.get(checked.exchangeId)
    expect(exchange?.error).toMatchObject({ name: 'StatusCheckError', detail: 'gone' })
  })

  describe('a list uri that is not https', () => {
    const httpCredential = async () =>
      wallet.credentials.import(
        await testIssuer.sdJwtVc(undefined, undefined, { status: { status_list: { uri: HTTP_STATUS_URI, idx: 0 } } }),
      )
    const httpRequests = () => issuer.requests.filter((request) => request.url === HTTP_STATUS_URI)

    it('is fetched and checked with allowInsecureHttp, with a warning', async () => {
      await wallet.close()
      wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), allowInsecureHttp: true })
      const jwt = await testIssuer.statusListToken({
        payload: {
          sub: HTTP_STATUS_URI,
          iat: NOW(),
          exp: NOW() + 600,
          status_list: { bits: 1, lst: await encodeStatusList([0]) },
        },
      })
      issuer.routes[HTTP_STATUS_URI] = () =>
        new Response(jwt, { headers: { 'content-type': 'application/statuslist+jwt' } })
      const credential = await httpCredential()

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked.status).toBe('VALID')
      expect(httpRequests()).toHaveLength(1)
      expect(checked.findings).toContainEqual(
        expect.objectContaining({ code: 'status.uri_insecure', severity: 'warning', area: 'status' }),
      )
    })

    it('fetched with allowInsecureHttp and failing, gives the failure as the reason, not the warning', async () => {
      await wallet.close()
      wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), allowInsecureHttp: true })
      issuer.routes[HTTP_STATUS_URI] = () => new Response('down', { status: 503 })
      const credential = await httpCredential()

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked).toMatchObject({
        established: false,
        reason: { code: 'status.http_error', message: 'The status list answered HTTP 503', response: 'down' },
      })
      expect(checked.findings.map((finding) => finding.code)).toEqual(['status.uri_insecure', 'status.http_error'])
      expect(await wallet.exchanges.get(checked.exchangeId)).toMatchObject({
        error: { name: 'StatusCheckError', message: 'The status list answered HTTP 503' },
      })
    })

    it('is not fetched without allowInsecureHttp: no status, a warning, even in strict mode', async () => {
      await wallet.close()
      wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), strict: STRICT_STATUS })
      const credential = await httpCredential()

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked).toMatchObject({
        established: false,
        reason: { code: 'status.uri_insecure' },
        findings: [expect.objectContaining({ code: 'status.uri_insecure', severity: 'warning' })],
      })
      expect(httpRequests()).toEqual([])
    })
  })

  it('surfaces the reference on the credential; one without a reference is reported, with no status', async () => {
    const withStatus = await credentialAt(7)
    expect((await wallet.credentials.get(withStatus.id)).statusList).toEqual({ uri: STATUS_URI, idx: 7 })

    const plain = await wallet.credentials.import(await testIssuer.sdJwtVc())
    expect(plain.statusList).toBeUndefined()
    const unchecked = {
      established: false,
      reason: { code: 'status.no_reference', message: 'The credential carries no status list reference' },
      findings: [expect.objectContaining({ code: 'status.no_reference', severity: 'info' })],
    }
    expect(await wallet.credentials.checkStatus(plain.id)).toMatchObject(unchecked)

    const mdoc = await wallet.credentials.import(await testIssuer.mdoc())
    expect(mdoc.statusList).toBeUndefined()
    const checked = await wallet.credentials.checkStatus(mdoc.id)
    expect(checked).toMatchObject(unchecked)
    // Nothing was sent: the exchange holds the finding alone.
    expect(await wallet.exchanges.get(checked.exchangeId)).toMatchObject({
      kind: 'status',
      status: 'failed',
      steps: [{ name: 'status', messages: [] }],
    })
  })

  it('receives a credential whose list is revoked and signed by another key, checking it once, with a warning', async () => {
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
    // Only medusa's own check on receipt: Credo's is off, or it would refuse a list signed by another chain.
    expect(statusRequests()).toHaveLength(1)
    expect(credential?.statusOnReceipt).toMatchObject({ status: 'INVALID', signerLinkedToIssuer: false })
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
      options: Partial<StatusListCwtOptions> & { tamper?: boolean; untagged?: boolean; contentType?: string } = {},
    ) {
      const { tamper, untagged, contentType = CWT, ...token } = options
      const cwt = await testIssuer.statusListCwt({
        subject: STATUS_URI,
        statuses,
        expiresAt: new Date(Date.now() + 600_000),
        ttl: 43_200,
        ...token,
      })
      if (tamper) cwt[cwt.length - 1] = (cwt.at(-1) ?? 0) ^ 0xff
      // Without its COSE_Sign1 tag (18), the one-byte 0xd2.
      const body = untagged ? cwt.slice(1) : cwt
      issuer.routes[STATUS_URI] = () =>
        new Response(body as Uint8Array<ArrayBuffer>, { headers: { 'content-type': contentType } })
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

    it('reads a CWT list for an SD-JWT VC and a JWT list for an mdoc, each with a warning', async () => {
      const sdJwtVc = await credentialAt(0)
      await serveCwt([0])
      const cwt = await wallet.credentials.checkStatus(sdJwtVc.id)
      expect(cwt).toMatchObject({ status: 'VALID', list: { format: 'cwt' } })
      expect(problems(cwt.findings)).toEqual(["an SD-JWT VC's status list must be a JWT, and this one is a CWT"])

      const mdoc = await mdocAt(0)
      await serve([0])
      const checked = await wallet.credentials.checkStatus(mdoc.id)
      expect(checked).toMatchObject({ status: 'VALID', list: { format: 'jwt' } })
      expect(checked.findings).toContainEqual(
        expect.objectContaining({ code: 'status.jwt_for_mdoc', severity: 'error', spec: 'ISO/IEC 18013-5' }),
      )
    })

    it.each([
      ['a signature that does not verify', { tamper: true }, 'signature does not verify with its x5chain'],
      ['a kid alone', { withoutX5chain: true }, 'carries no x5chain to verify it with (kid alone is not resolved)'],
      ['an index beyond the list', { statuses: [0], idx: 8 }, 'beyond the end of the list'],
      [
        'a body that is neither a CWT nor a JWT',
        { garbage: true, contentType: 'application/cbor' },
        'neither a CWT nor a JWT',
      ],
      ['bytes that are no CWT', { garbage: true }, 'is not a status list CWT'],
      // §5.2: the COSE message MUST be tagged; Credo's StatusListCwt reads no other.
      ['an untagged COSE_Sign1', { untagged: true }, 'Expected a tagged COSE_Sign1 (tag 18)'],
    ])('establishes no status for %s, reports why and logs the attempt', async (_name, options, message) => {
      const {
        statuses = [0, 0, 0, 0],
        idx = 3,
        garbage,
        contentType = CWT,
        ...token
      } = options as Partial<StatusListCwtOptions> & {
        tamper?: boolean
        contentType?: string
        garbage?: boolean
        idx?: number
      }
      const credential = await mdocAt(idx)
      await serveCwt(statuses, { ...token, contentType })
      if (garbage) {
        issuer.routes[STATUS_URI] = () =>
          new Response(new Uint8Array([1, 2, 3]), { headers: { 'content-type': contentType } })
      }

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked).toMatchObject({ established: false, reason: { message: expect.stringContaining(message) } })
      expect(checked.status).toBeUndefined()
      const exchange = await wallet.exchanges.get(checked.exchangeId)
      expect(exchange).toMatchObject({ kind: 'status', status: 'failed', error: { name: 'StatusCheckError' } })
    })

    it.each([
      ['a sub that is not the uri', { subject: `${STATUS_URI}/other` }, 'lists/1/other" is not'],
      ['an expired list', { expiresAt: new Date(Date.now() - 3_600_000) }, 'the Status List Token expired at'],
      [
        'another content type',
        { contentType: 'application/cbor' },
        '"application/cbor", not application/statuslist+cwt',
      ],
    ])('reads the status of a CWT list with %s, with a warning', async (_name, options, warning) => {
      const credential = await mdocAt(1)
      await serveCwt([0, 1], options as Partial<StatusListCwtOptions> & { contentType?: string })

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked).toMatchObject({ status: 'INVALID', list: { format: 'cwt' } })
      expect(problems(checked.findings)).toEqual([expect.stringContaining(warning)])
    })

    it('receives an mdoc whose list is revoked and signed by another key, checking it once, with a warning', async () => {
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
      // Only medusa's own check on receipt: Credo's would refuse a list signed by another chain than the mdoc's.
      expect(statusRequests()).toHaveLength(1)
      expect(credential?.statusOnReceipt).toMatchObject({
        status: 'INVALID',
        findings: [
          expect.objectContaining({ code: 'status.not_valid', message: expect.stringContaining('INVALID') }),
          expect.objectContaining({ code: 'status.signer_not_linked', severity: 'info' }),
        ],
      })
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
      expect(plain.list?.aggregationUri).toBe(AGGREGATION_URI)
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

    describe('with a uri that is not https', () => {
      const HTTP_AGGREGATION_URI = 'http://status.medusa.test/aggregation'
      const httpAggregationRequests = () => issuer.requests.filter((request) => request.url === HTTP_AGGREGATION_URI)
      const advertised = async () => {
        const credential = await credentialAt(0)
        await serve([0], {
          payload: {
            status_list: { bits: 1, lst: await encodeStatusList([0]), aggregation_uri: HTTP_AGGREGATION_URI },
          },
        })
        issuer.routes[HTTP_AGGREGATION_URI] = () => Response.json({ status_lists: LISTS })
        return credential
      }
      const insecure = expect.objectContaining({
        code: 'status.uri_insecure',
        severity: 'warning',
        message: expect.stringContaining('aggregation'),
      })

      it('does not fetch it without allowInsecureHttp, and warns', async () => {
        const credential = await advertised()

        const checked = await wallet.credentials.checkStatus(credential.id, { aggregation: true })

        expect(checked.status).toBe('VALID')
        expect(httpAggregationRequests()).toEqual([])
        expect(checked.findings.filter((finding) => finding.code.startsWith('status.aggregation'))).toEqual([])
        expect(checked.findings).toContainEqual(insecure)
        expect(checked.aggregation?.error).toBeDefined()
      })

      it('fetches it with allowInsecureHttp, and warns', async () => {
        await wallet.close()
        wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), allowInsecureHttp: true })
        const credential = await advertised()

        const checked = await wallet.credentials.checkStatus(credential.id, { aggregation: true })

        expect(checked.aggregation).toEqual({ source: 'status_list', uri: HTTP_AGGREGATION_URI, statusLists: LISTS })
        expect(checked.findings).toContainEqual(insecure)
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

  describe('with strict mode on for status', () => {
    beforeEach(async () => {
      await wallet.close()
      wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')), strict: STRICT_STATUS })
    })

    it('reports a VALID status from a list signed by another key, the unlinked signer only reported', async () => {
      const credential = await credentialAt(0)
      await serve([0])

      expect(await wallet.credentials.checkStatus(credential.id)).toMatchObject({
        status: 'VALID',
        signerLinkedToIssuer: false,
        findings: [expect.objectContaining({ code: 'status.signer_not_linked', severity: 'info' })],
      })
    })

    it('ignores strict mode when it is on for other areas only', async () => {
      await wallet.close()
      wallet = await openWallet({
        platform: issuer.platform(join(dir, 'wallet.db')),
        strict: { enabled: true, areas: ['trust', 'presentation'] },
      })
      const credential = await credentialAt(1)
      await serve([0, 1])

      expect(await wallet.credentials.checkStatus(credential.id)).toMatchObject({ status: 'INVALID' })
    })

    it('fails with StrictModeError for a revoked credential, and logs the check as failed', async () => {
      const credential = await credentialAt(1)
      await serve([0, 1])

      const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(StrictModeError)
      const strict = error as StrictModeError
      expect(strict.status).toMatchObject({ status: 'INVALID', value: 1 })
      expect(strict.findings).toEqual([expect.objectContaining({ code: 'status.not_valid', severity: 'error' })])
      expect(strict.message).toBe(
        `Strict mode (status) refuses it: The credential's status is INVALID (0x01) in ${STATUS_URI} at index 1 [status.not_valid]`,
      )
      expect(await wallet.exchanges.get(strict.exchangeId ?? '')).toMatchObject({
        kind: 'status',
        status: 'failed',
        error: { name: 'StrictModeError' },
        findings: expect.arrayContaining([expect.objectContaining({ code: 'status.not_valid', step: 'status' })]),
      })
      // Checking never deletes: the credential stays stored.
      expect(await wallet.credentials.get(credential.id)).toMatchObject({ id: credential.id })
    })

    it.each([
      ['an expired list', { payload: { exp: NOW() - 3600 } }, 'expired at'],
      ['a sub that is not the uri', { payload: { sub: `${STATUS_URI}/other` } }, "is not the credential's uri"],
      ['another typ', { header: { typ: 'JWT' } }, '`typ` is "JWT"'],
      ['no iat', { payload: { iat: undefined } }, 'has no `iat`'],
    ])('fails with StrictModeError for %s, which breaks a MUST', async (_name, token, message) => {
      const credential = await credentialAt(0)
      await serve([0], token as Partial<StatusListTokenOptions>)

      const error = await wallet.credentials.checkStatus(credential.id).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(StrictModeError)
      expect((error as StrictModeError).message).toMatch(/^Strict mode \(status\) refuses it: /)
      expect((error as StrictModeError).message).toContain(message)
      const exchange = await wallet.exchanges.get((error as StrictModeError).exchangeId ?? '')
      expect(exchange).toMatchObject({ status: 'failed', error: { name: 'StrictModeError' } })
    })

    it('reports a VALID status from a list issued in the future, which breaks only a SHOULD, with a warning', async () => {
      const credential = await credentialAt(0)
      await serve([0], { payload: { iat: NOW() + 3600 } })

      const checked = await wallet.credentials.checkStatus(credential.id)

      expect(checked.status).toBe('VALID')
      expect(checked.findings).toContainEqual(
        expect.objectContaining({
          code: 'status.iat_future',
          severity: 'warning',
          spec: 'draft-ietf-oauth-status-list-16 §8.3',
        }),
      )
    })
  })
})

describe('checking status on receipt', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  const NOTIFICATION_ENDPOINT = `${FAKE_ISSUER}/notification`

  // A wallet over the fake issuer, which advertises a notification endpoint and answers it.
  let opened = false
  async function open(strict?: StrictMode, allowInsecureHttp?: boolean) {
    if (opened) await wallet.close()
    opened = true
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      ...(strict !== undefined && { strict }),
      ...(allowInsecureHttp !== undefined && { allowInsecureHttp }),
    })
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-status-receipt-test-'))
    issuer = new FakeIssuer()
    const metadata = issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]
    issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = async (request) =>
      Response.json({
        ...((await (await metadata?.(request))?.json()) as Record<string, unknown>),
        notification_endpoint: NOTIFICATION_ENDPOINT,
      })
    issuer.routes[NOTIFICATION_ENDPOINT] = () => new Response(null, { status: 204 })
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    await open()
  })
  afterEach(async () => {
    await wallet.close()
    opened = false
    await rm(dir, { recursive: true, force: true })
  })

  const statusRequests = () => issuer.requests.filter((request) => request.url === STATUS_URI)
  const notified = async () =>
    Promise.all(
      issuer.requests
        .filter((request) => request.url === NOTIFICATION_ENDPOINT)
        .map(async (request) => ((await request.clone().json()) as { event: string }).event),
    )

  async function serve(statuses: number[], payload: Record<string, unknown> = {}) {
    const jwt = await testIssuer.statusListToken({
      payload: {
        sub: STATUS_URI,
        iat: NOW(),
        exp: NOW() + 600,
        status_list: { bits: 1, lst: await encodeStatusList(statuses) },
        ...payload,
      },
    })
    issuer.routes[STATUS_URI] = () => new Response(jwt, { headers: { 'content-type': 'application/statuslist+jwt' } })
  }

  // The issuer answers each credential request with an SD-JWT VC carrying `status`, bound to the proof's key.
  function issue(status?: unknown) {
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as { proofs: { jwt: string[] } }
      const [header] = (body.proofs.jwt[0] ?? '').split('.')
      const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
      const registered = status === undefined ? {} : { status }
      return Response.json({
        credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk), registered) }],
        notification_id: 'notification-1',
      })
    }
  }
  const receive = async () =>
    wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')))
  const issuance = async () => (await wallet.exchanges.list({ kind: 'issuance' }))[0]
  const statusStep = async () => (await issuance())?.steps.find((step) => step.name === 'status')
  const reference = { status_list: { uri: STATUS_URI, idx: 1 } }

  it('checks a VALID credential, signed by another key, in the issuance exchange before storing it', async () => {
    await serve([1, 0])
    issue(reference)

    const [credential] = await receive()

    expect(credential?.statusList).toEqual({ uri: STATUS_URI, idx: 1 })
    expect(credential?.statusOnReceipt).toEqual({
      checkedAt: expect.any(Date),
      strict: false,
      status: 'VALID',
      value: 0,
      signerLinkedToIssuer: false,
      findings: [expect.objectContaining({ code: 'status.signer_not_linked', severity: 'info', step: 'status' })],
    })
    // Kept with the credential.
    expect((await wallet.credentials.get(credential?.id ?? '')).statusOnReceipt).toEqual(credential?.statusOnReceipt)
    expect(statusRequests().map((request) => request.cache)).toEqual(['no-store'])
    const exchange = await issuance()
    expect(exchange?.status).toBe('succeeded')
    expect(exchange?.steps.map((step) => step.name)).toEqual([
      'offer',
      'authorization',
      'issuance',
      'status',
      'storage',
      'notification',
    ])
    expect(exchange?.steps[3]?.messages[0]?.request.url).toBe(STATUS_URI)
    expect(exchange?.steps[3]?.error).toBeUndefined()
    expect(exchange?.findings.filter((finding) => finding.step !== 'offer')).toEqual(
      credential?.statusOnReceipt?.findings,
    )
  })

  it('checks nothing for a credential that points at no status list', async () => {
    issue()
    const [credential] = await receive()
    expect(statusRequests()).toEqual([])
    expect(credential?.statusOnReceipt).toBeUndefined()
    expect((await issuance())?.steps.map((step) => step.name)).not.toContain('status')
  })

  it.each([
    [
      'revoked',
      () => serve([0, 1]),
      { status: 'INVALID', value: 1 },
      `The credential's status is INVALID (0x01) in ${STATUS_URI} at index 1`,
    ],
    [
      'expired',
      () => serve([0, 0], { exp: NOW() - 3600 }),
      { status: 'VALID', value: 0 },
      'the Status List Token expired at',
    ],
    [
      'unreachable',
      async () => {
        issuer.routes[STATUS_URI] = () => new Response('gone', { status: 404 })
      },
      {},
      'The status list answered HTTP 404',
    ],
  ])(
    'without strict mode, stores a %s credential, with an error finding on the status step',
    async (_name, prepare, read, warning) => {
      await prepare()
      issue(reference)

      const [credential] = await receive()

      expect(await wallet.credentials.get(credential?.id ?? '')).toMatchObject({ id: credential?.id })
      expect(credential?.statusOnReceipt).toMatchObject({ ...read, strict: false })
      expect(credential?.statusOnReceipt?.findings).toContainEqual(
        expect.objectContaining({ severity: 'error', area: 'status', message: expect.stringContaining(warning) }),
      )
      const exchange = await issuance()
      expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
      expect(exchange?.error).toBeUndefined()
      expect(exchange?.findings).toContainEqual(expect.objectContaining({ message: expect.stringContaining(warning) }))
      expect((await statusStep())?.error).toEqual({
        name: 'StatusListWarning',
        message: expect.stringContaining(warning),
      })
      expect(await notified()).toEqual(['credential_accepted'])
    },
  )

  it('without strict mode, reports a malformed reference without a request', async () => {
    issue({ status_list: { uri: STATUS_URI, idx: -1 } })

    const [credential] = await receive()

    expect(credential?.statusOnReceipt?.findings).toEqual([
      expect.objectContaining({
        code: 'status.reference_malformed',
        message: expect.stringContaining("The credential's status list reference is malformed"),
      }),
    ])
    expect((await statusStep())?.error?.message).toContain("The credential's status list reference is malformed")
    expect(statusRequests()).toEqual([])
  })

  describe('a list uri that is not https', () => {
    const httpReference = { status_list: { uri: HTTP_STATUS_URI, idx: 1 } }
    const httpRequests = () => issuer.requests.filter((request) => request.url === HTTP_STATUS_URI)
    const insecure = expect.objectContaining({ code: 'status.uri_insecure', severity: 'warning', area: 'status' })

    it('is fetched and checked with allowInsecureHttp, with a warning', async () => {
      await open(undefined, true)
      const jwt = await testIssuer.statusListToken({
        payload: {
          sub: HTTP_STATUS_URI,
          iat: NOW(),
          exp: NOW() + 600,
          status_list: { bits: 1, lst: await encodeStatusList([1, 0]) },
        },
      })
      issuer.routes[HTTP_STATUS_URI] = () =>
        new Response(jwt, { headers: { 'content-type': 'application/statuslist+jwt' } })
      issue(httpReference)

      const [credential] = await receive()

      expect(credential?.statusOnReceipt).toMatchObject({ status: 'VALID' })
      expect(credential?.statusOnReceipt?.findings).toContainEqual(insecure)
      expect(httpRequests()).toHaveLength(1)
    })

    it('is not fetched without allowInsecureHttp: not checked, a warning, the credential stored', async () => {
      issue(httpReference)

      const [credential] = await receive()

      expect(credential?.statusOnReceipt?.status).toBeUndefined()
      expect(credential?.statusOnReceipt?.findings).toEqual([insecure])
      expect(httpRequests()).toEqual([])
      expect(await wallet.credentials.list()).toHaveLength(1)
      expect((await issuance())?.status).toBe('succeeded')
      expect((await statusStep())?.error?.name).toBe('StatusListWarning')
    })

    it('is not refused by strict mode for status', async () => {
      await open(STRICT_STATUS)
      issue(httpReference)

      const [credential] = await receive()

      expect(credential?.statusOnReceipt?.findings).toEqual([insecure])
      expect(await wallet.credentials.list()).toHaveLength(1)
      expect(await notified()).toEqual(['credential_accepted'])
    })
  })

  describe('with strict mode on for status', () => {
    beforeEach(async () => {
      await open(STRICT_STATUS)
    })

    it('stores a VALID credential from a list signed by another key', async () => {
      await serve([1, 0])
      issue(reference)

      const [credential] = await receive()

      expect(credential?.statusOnReceipt).toMatchObject({ strict: true, status: 'VALID' })
      expect(problems(credential?.statusOnReceipt?.findings)).toEqual([])
      expect((await issuance())?.status).toBe('succeeded')
      expect(await notified()).toEqual(['credential_accepted'])
    })

    it.each([
      ['revoked', () => serve([0, 1]), `The credential's status is INVALID (0x01) in ${STATUS_URI} at index 1`],
      ['from an expired list', () => serve([0, 0], { exp: NOW() - 3600 }), 'expired at'],
      [
        'from a list with another sub',
        () => serve([0, 0], { sub: 'https://elsewhere.test' }),
        "not the credential's uri",
      ],
      [
        'whose list is unreachable',
        async () => {
          issuer.routes[STATUS_URI] = () => new Response('gone', { status: 404 })
        },
        'The status list answered HTTP 404',
      ],
    ])(
      'refuses a credential %s: StrictModeError, nothing stored, credential_failure',
      async (_name, prepare, message) => {
        await prepare()
        issue(reference)

        const error = await receive().catch((caught: unknown) => caught)

        expect(error).toBeInstanceOf(StrictModeError)
        expect((error as StrictModeError).message).toMatch(/^Strict mode \(status\) refuses it: /)
        expect((error as StrictModeError).message).toContain(message)
        expect(await wallet.credentials.list()).toEqual([])
        const exchange = await issuance()
        expect((error as StrictModeError).exchangeId).toBe(exchange?.id)
        expect(exchange).toMatchObject({ status: 'failed', credentialIds: [], error: { name: 'StrictModeError' } })
        expect((await statusStep())?.error?.name).toBe('StrictModeError')
        expect(await notified()).toEqual(['credential_failure'])
      },
    )

    it('refuses a credential whose reference is malformed', async () => {
      issue({ status_list: { uri: STATUS_URI, idx: -1 } })

      await expect(receive()).rejects.toThrow("The credential's status list reference is malformed")
      expect(await wallet.credentials.list()).toEqual([])
      expect(statusRequests()).toEqual([])
    })

    it('stores a VALID credential from a list issued in the future, which breaks only a SHOULD, with a warning', async () => {
      await serve([0, 0], { iat: NOW() + 3600 })
      issue(reference)

      const [credential] = await receive()

      expect(problems(credential?.statusOnReceipt?.findings)).toEqual([expect.stringContaining('issued in the future')])
      expect((await statusStep())?.error?.name).toBe('StatusListWarning')
    })
  })

  it('checks a received mdoc against its CWT list, and warns when it is revoked', async () => {
    const cwt = await testIssuer.statusListCwt({ subject: STATUS_URI, statuses: [0, 1] })
    issuer.routes[STATUS_URI] = () =>
      new Response(cwt as Uint8Array<ArrayBuffer>, { headers: { 'content-type': 'application/statuslist+cwt' } })
    const metadataRoute = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
    const metadata = await (await issuer.routes[metadataRoute]?.(new Request(FAKE_ISSUER)))?.json()
    issuer.routes[metadataRoute] = () =>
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
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as { proofs: { jwt: string[] } }
      const [header] = (body.proofs.jwt[0] ?? '').split('.')
      const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
      const holder = Kms.PublicJwk.fromUnknown(jwk)
      const status = { uri: STATUS_URI, idx: 1 }
      return Response.json({
        credentials: [{ credential: await testIssuer.mdoc(undefined, { holder, status, signedAt: new Date() }) }],
      })
    }
    const offer = issuer
      .offer('pre-authorized_code')
      .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent('pid-mdoc'))

    const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))

    expect(credential?.format).toBe('mso_mdoc')
    expect(credential?.statusOnReceipt).toMatchObject({ status: 'INVALID', value: 1 })
    expect(statusRequests()[0]?.headers.get('accept')).toBe('application/statuslist+cwt')
    expect((await statusStep())?.error).toEqual({
      name: 'StatusListWarning',
      message: `The credential's status is INVALID (0x01) in ${STATUS_URI} at index 1`,
    })
  })
})
