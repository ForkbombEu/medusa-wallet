import { describe, expect, it } from 'vitest'
import {
  deleteAllNotice,
  deleteIssuanceRow,
  deletionNotice,
  issuanceRows,
  notificationWarnings,
  offeredConfigurations,
} from '../src/lib/exchanges.js'
import { describeBody, formatClock, formatDuration, statusOf } from '../src/lib/log.js'
import { credential, exchange, message, stubWallet } from './support.js'

const byValue = (offer: unknown) =>
  `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`

describe('offeredConfigurations', () => {
  it('reads an offer by reference from the logged offer request, with format and type from the issuer metadata', () => {
    expect(offeredConfigurations(exchange())).toEqual([
      { id: 'pid-sd-jwt', format: 'dc+sd-jwt', type: 'urn:eudi:pid:1' },
    ])
  })

  it('reads an offer by value, without metadata', () => {
    const offer = byValue({ credential_issuer: 'https://i.example', credential_configuration_ids: ['a', 7, 'b'] })
    expect(offeredConfigurations(exchange({ offer, steps: [] }))).toEqual([
      { id: 'a', format: undefined, type: undefined },
      { id: 'b', format: undefined, type: undefined },
    ])
  })

  it('finds nothing in an offer it cannot read', () => {
    expect(offeredConfigurations(exchange({ offer: 'not an offer' }))).toEqual([])
    expect(offeredConfigurations(exchange({ offer: undefined }))).toEqual([])
    expect(offeredConfigurations(exchange({ offer: 'haip-vci://?credential_offer=%7Bbroken' }))).toEqual([])
    // An offer by reference whose fetch failed.
    expect(offeredConfigurations(exchange({ steps: [] }))).toEqual([])
  })
})

describe('issuanceRows', () => {
  it('names a stored credential, else what the offer promised, else says it is unknown', () => {
    const rows = issuanceRows(
      [
        exchange({
          id: 'none',
          status: 'failed',
          offer: undefined,
          credentialIds: [],
          startedAt: '2026-05-03T00:00:00Z',
        }),
        exchange({ id: 'offered', status: 'pending', credentialIds: [], startedAt: '2026-05-02T00:00:00Z' }),
        exchange({ startedAt: '2026-05-01T00:00:00Z' }),
      ],
      [credential()],
    )
    expect(rows.map((row) => [row.key, row.status, row.items])).toEqual([
      ['none', 'failed', [{ label: 'Unknown credential', format: undefined, href: '#/issuances/none' }]],
      ['offered', 'pending', [{ label: 'urn:eudi:pid:1', format: 'dc+sd-jwt', href: '#/issuances/offered' }]],
      ['ex-1', 'succeeded', [{ label: 'urn:eudi:pid:1', format: 'dc+sd-jwt', href: '#/credentials/cred-1' }]],
    ])
  })

  it('marks a credential kept unverified, or never checked, whether an exchange stored it or not', () => {
    const rows = issuanceRows(
      [exchange()],
      [
        credential({ verification: 'failed' }),
        credential({ id: 'old', verification: 'unchecked', storedAt: new Date(2020, 0, 1) }),
      ],
    )
    expect(rows.map((row) => row.items[0]?.verification)).toEqual(['failed', 'unchecked'])
    expect(issuanceRows([exchange()], [credential()])[0]?.items[0]?.verification).toBeUndefined()
  })

  it('links a failed issuance that stored a credential to the issuance, where its error is', () => {
    const [row] = issuanceRows([exchange({ status: 'failed' })], [credential()])
    expect(row?.items[0]?.href).toBe('#/issuances/ex-1')
    expect(row?.credentialIds).toEqual(['cred-1'])
  })

  it('adds credentials no exchange stored, and skips ones deleted since', () => {
    const rows = issuanceRows(
      [exchange({ credentialIds: ['cred-1', 'deleted'] })],
      [credential(), credential({ id: 'old', storedAt: new Date('2027-01-01T00:00:00Z') })],
    )
    expect(rows.map((row) => [row.key, row.status, row.credentialIds, row.exchange?.id])).toEqual([
      ['credential:old', 'received', ['old'], undefined],
      ['ex-1', 'succeeded', ['cred-1'], 'ex-1'],
    ])
  })

  it('leaves verification exchanges out', () => {
    expect(issuanceRows([exchange({ kind: 'verification' })], [])).toEqual([])
  })

  it('says what a delete forgets', () => {
    const rows = issuanceRows([exchange()], [credential(), credential({ id: 'old' })])
    const stored = rows.find((row) => row.key === 'ex-1') as never
    const legacy = rows.find((row) => row.key === 'credential:old') as never
    const [empty] = issuanceRows([exchange({ credentialIds: [] })], []) as [never]
    expect(deletionNotice(stored)).toMatch(/log of this issuance and the 1 credential it stored/)
    expect(deletionNotice(legacy)).toBe('The wallet forgets this credential for good. The issuer is not told.')
    expect(deletionNotice(stored, true)).toMatch(
      /it stored, for good\. The issuer is told \(credential_deleted\) if it asked to be notified, while the access token of the issuance is still valid\.$/,
    )
    expect(deletionNotice(empty)).toBe('The wallet forgets the log of this issuance for good.')
    expect(deleteAllNotice([stored, legacy, empty])).toBe(
      'The wallet forgets 2 issuance logs and 2 credentials for good. Issuers are not told.',
    )
    expect(deleteAllNotice([stored], true)).toMatch(
      /Each issuer that asked to be notified is told \(credential_deleted\)/,
    )
  })
})

describe('deleting', () => {
  it('deletes a row: its held credentials, then its exchange', async () => {
    const { stub, getWallet } = stubWallet()
    const [row] = issuanceRows([exchange()], [credential()])
    await deleteIssuanceRow(await getWallet(), row as never)
    expect(stub.delete).toHaveBeenCalledWith('cred-1', {})
    expect(stub.exchanges.delete).toHaveBeenCalledWith('ex-1')
  })

  it('returns what core told the issuers, and warns only about what they did not get', async () => {
    const { stub, getWallet } = stubWallet()
    const refused = {
      credentialId: 'cred-1',
      event: 'credential_deleted' as const,
      exchangeId: 'n-1',
      error: { name: 'IssuanceError', message: 'Notification (credential_deleted) failed: expired (HTTP 401)' },
    }
    stub.delete.mockResolvedValue(refused)
    const [row] = issuanceRows([exchange()], [credential()])

    const notifications = await deleteIssuanceRow(await getWallet(), row as never, { notifyIssuer: true })

    expect(stub.delete).toHaveBeenCalledWith('cred-1', { notifyIssuer: true })
    expect(notifications).toEqual([refused])
    const sent = { credentialId: 'cred-0', event: 'credential_deleted' as const, exchangeId: 'n-0' }
    expect(notificationWarnings([sent, ...notifications])).toEqual([
      { message: 'Notification (credential_deleted) failed: expired (HTTP 401)', log: '#/notifications/n-1/log' },
    ])
  })
})

describe('log', () => {
  const part = (body: string | undefined, contentType?: string, encoding?: 'base64') => ({
    method: 'POST',
    url: 'https://i.example',
    headers: contentType ? { 'content-type': contentType } : {},
    ...(body !== undefined && { body }),
    ...(encoding && { encoding }),
    at: '2026-05-20T12:00:00Z',
  })

  it('shows bodies by what they are', () => {
    expect(describeBody(part(undefined))).toEqual({ kind: 'none' })
    expect(describeBody(part(''))).toEqual({ kind: 'none' })
    expect(describeBody(part('{"a":1}', 'application/json; charset=utf-8'))).toEqual({
      kind: 'json',
      text: '{\n  "a": 1\n}',
    })
    expect(describeBody(part('[1]'))).toEqual({ kind: 'json', text: '[\n  1\n]' })
    expect(describeBody(part('a=1&b=x%20y', 'application/x-www-form-urlencoded'))).toEqual({
      kind: 'form',
      entries: [
        ['a', '1'],
        ['b', 'x y'],
      ],
      raw: 'a=1&b=x%20y',
    })
    expect(describeBody(part('eyJ.eyJ.sig', 'application/jwt'))).toEqual({
      kind: 'jwt',
      label: 'JWT',
      text: 'eyJ.eyJ.sig',
    })
    expect(describeBody(part('eyJ..aXY.Y3Q.dGFn', 'application/jwt'))).toEqual({
      kind: 'jwt',
      label: 'JWE',
      text: 'eyJ..aXY.Y3Q.dGFn',
    })
    expect(describeBody(part('eyJ.eyJ.sig~WyJ~', 'application/dc+sd-jwt'))).toMatchObject({
      kind: 'jwt',
      label: 'SD-JWT',
    })
    expect(describeBody(part('oWFh', 'application/cbor', 'base64'))).toEqual({
      kind: 'base64',
      contentType: 'application/cbor',
      text: 'oWFh',
    })
    expect(describeBody(part('{broken', 'application/json'))).toEqual({ kind: 'text', text: '{broken' })
    expect(describeBody(part('<html>', 'text/html'))).toEqual({ kind: 'text', text: '<html>' })
  })

  it('classes a status for its colour, and says when there was no answer', () => {
    const answered = (status: number, statusText?: string) =>
      statusOf(
        message({
          response: { status, ...(statusText && { statusText }), headers: {}, at: '2026-05-20T12:00:00Z' },
        }),
      )
    expect(answered(201, 'Created')).toEqual({ label: '201 Created', tone: 'ok' })
    expect(answered(302)).toEqual({ label: '302', tone: 'redirect' })
    expect(answered(401)).toEqual({ label: '401', tone: 'client' })
    expect(answered(503)).toEqual({ label: '503', tone: 'server' })
    expect(statusOf(message({ response: undefined, error: { message: 'x', at: '' } }))).toEqual({
      label: 'No answer',
      tone: 'error',
    })
  })

  it('formats durations and clock times', () => {
    expect(formatDuration('2026-05-20T12:00:00.000Z', '2026-05-20T12:00:00.250Z')).toBe('250 ms')
    expect(formatDuration('2026-05-20T12:00:00.000Z', '2026-05-20T12:00:01.260Z')).toBe('1.3 s')
    expect(formatDuration('2026-05-20T12:00:00.000Z', undefined)).toBeUndefined()
    expect(formatDuration('2026-05-20T12:00:01Z', '2026-05-20T12:00:00Z')).toBeUndefined()
    expect(formatClock(new Date(2026, 4, 20, 9, 5, 7).toISOString())).toBe('09:05:07')
    expect(formatClock(undefined)).toBe('—')
    expect(formatClock('nope')).toBe('—')
  })
})
