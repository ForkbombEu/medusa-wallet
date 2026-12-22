import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openWallet, PresentationRequestError, UnsupportedPresentationRequestError, type Wallet } from '../src/index.js'
import { responseTypeFindings, responseTypeRefusal } from '../src/presentation/unsupported.js'
import { FAKE_SD_JWT_PID_QUERY, FakeVerifier } from './support/fake-verifier.js'

/*
 * OpenID4VP requests medusa refuses by design, named (UnsupportedPresentationRequestError), with the §8.5 code an
 * Authorization Error Response carries when the caller asks medusa to tell the verifier.
 */

describe('unsupported OpenID4VP requests', () => {
  let dir: string
  let verifier: FakeVerifier
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-unsupported-test-'))
    verifier = await FakeVerifier.create()
    wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  async function refuse(responseType: string, delivery: 'plain' | 'by_value') {
    const { uri } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      delivery,
      parameters: { response_type: responseType },
    })
    const error = await wallet.presentation
      .resolveRequest(uri, { notifyVerifier: true })
      .catch((caught: unknown) => caught)
    expect(error).toBeInstanceOf(UnsupportedPresentationRequestError)
    const exchange = await wallet.exchanges.get((error as PresentationRequestError).exchangeId ?? '')
    return { error: error as UnsupportedPresentationRequestError, exchange }
  }

  it.each([
    ['vp_token id_token', 'plain'],
    ['vp_token id_token', 'by_value'],
    ['id_token', 'by_value'],
  ] as const)(
    'refuses response_type %s (%s) as SIOPv2, telling the verifier unsupported_response_type',
    async (type, delivery) => {
      const { error, exchange } = await refuse(type, delivery)

      expect(error).toMatchObject({ feature: 'siopv2', errorCode: 'unsupported_response_type' })
      expect(error.message).toMatch(/Self-Issued ID Token \(SIOPv2\)/)
      expect(error.sentErrorResponse).toMatchObject({
        error: 'unsupported_response_type',
        verifierResponse: { status: 200 },
      })
      expect(verifier.responses.at(-1)?.payload).toMatchObject({ error: 'unsupported_response_type' })
      expect(exchange).toMatchObject({
        status: 'failed',
        error: { name: 'UnsupportedPresentationRequestError', code: 'unsupported_response_type' },
      })
    },
  )

  it.each(['plain', 'by_value'] as const)('refuses response_type code (%s), named', async (delivery) => {
    const { error } = await refuse('code', delivery)

    expect(error).toMatchObject({ feature: 'authorization_code', errorCode: 'unsupported_response_type' })
    expect(error.message).toMatch(/asks for an authorization code/)
  })

  // The libraries refuse the whole request for its response_type: medusa reports it, and checks the rest first.
  it.each(['plain', 'by_value', 'by_reference'] as const)(
    'reports response_type token (%s) with the value, and what the rest of the request was found with',
    async (delivery) => {
      const { uri } = await verifier.request({
        dcqlQuery: FAKE_SD_JWT_PID_QUERY,
        delivery,
        parameters: {
          response_type: 'token',
          transaction_data: [
            btoa(
              JSON.stringify({ type: 'payment', credential_ids: [FAKE_SD_JWT_PID_QUERY.credentials[0]?.id] }),
            ).replace(/=+$/, ''),
          ],
        },
      })
      const error = await wallet.presentation.resolveRequest(uri).catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(PresentationRequestError)
      const failure = error as PresentationRequestError
      expect(failure).toMatchObject({
        errorCode: 'unsupported_response_type',
        message: 'medusa answers response_type vp_token only, not "token"',
      })
      expect(failure.findings.filter(({ code }) => code === 'vp.request.response_type_unsupported')).toEqual([
        {
          code: 'vp.request.response_type_unsupported',
          severity: 'warning',
          message: expect.stringContaining('the request has response_type "token", not vp_token'),
          spec: 'OpenID4VP 1.0 §5.6, §8',
          step: 'request',
          area: 'presentation',
        },
      ])
      const codes = failure.findings.map(({ code }) => code)
      // The verifier's trust (a signed request's), and transaction_data, checked after the library's own checks.
      if (delivery !== 'plain') expect(codes).toContain('trust.verifier.anchors_not_configured')
      expect(codes).toContain('vp.transaction_data.unknown_type')
      // Each once.
      expect(new Set(failure.findings.map((finding) => JSON.stringify(finding))).size).toBe(failure.findings.length)

      const exchange = await wallet.exchanges.get(failure.exchangeId ?? '')
      expect(exchange).toMatchObject({ status: 'failed', findings: failure.findings })
      // Logged as sent, resolved and matched.
      expect(exchange?.verification?.request.payload?.response_type).toBe('token')
      expect(exchange?.verification?.request.matching).toHaveLength(1)
    },
  )

  it('keeps the refusal of a response_type when the rest of the request fails too', async () => {
    const { uri } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      delivery: 'by_value',
      parameters: { response_type: 'id_token', dcql_query: undefined },
    })
    const error = await wallet.presentation.resolveRequest(uri).catch((caught: unknown) => caught)
    expect(error).toMatchObject({ feature: 'siopv2', errorCode: 'unsupported_response_type' })
    expect((error as PresentationRequestError).findings.map(({ code }) => code)).toEqual(
      expect.arrayContaining(['vp.request.response_type_unsupported', 'trust.verifier.anchors_not_configured']),
    )
  })

  it('warns of a registered response_type, and makes one RFC 6749 does not register an error', () => {
    const severity = (responseType: unknown) => responseTypeFindings(responseType).map((found) => found.severity)
    expect(severity('vp_token')).toEqual([])
    expect(severity(undefined)).toEqual([])
    for (const registered of ['code', 'token', 'id_token vp_token', 'vp_token id_token', 'none']) {
      expect(severity(registered)).toEqual(['warning'])
    }
    expect(severity('presentation')).toEqual(['error'])
    expect(severity('vp_token token')).toEqual(['error'])
    expect(responseTypeFindings('presentation')[0]?.spec).toBe('RFC 6749 §3.1.1, OpenID4VP 1.0 §5.6, §8')
  })

  it('names only what it refuses by design', () => {
    expect(responseTypeRefusal('vp_token')).toBeUndefined()
    expect(responseTypeRefusal(undefined)).toBeUndefined()
    const other = responseTypeRefusal('token')
    expect(other).toBeInstanceOf(PresentationRequestError)
    expect(other).not.toBeInstanceOf(UnsupportedPresentationRequestError)
    expect(other?.errorCode).toBe('unsupported_response_type')
  })
})
