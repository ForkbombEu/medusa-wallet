import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openWallet, PresentationRequestError, UnsupportedPresentationRequestError, type Wallet } from '../src/index.js'
import { responseTypeRefusal } from '../src/presentation/unsupported.js'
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

  it('names only what it refuses by design', () => {
    expect(responseTypeRefusal('vp_token')).toBeUndefined()
    expect(responseTypeRefusal(undefined)).toBeUndefined()
    const other = responseTypeRefusal('token')
    expect(other).toBeInstanceOf(PresentationRequestError)
    expect(other).not.toBeInstanceOf(UnsupportedPresentationRequestError)
    expect(other?.errorCode).toBe('unsupported_response_type')
  })
})
