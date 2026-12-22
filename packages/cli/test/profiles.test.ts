import {
  type DeclineResult,
  type Exchange,
  type ExchangeLog,
  type Presentation,
  PresentationError,
  PresentationRequestError,
  type PresentationResult,
  type ProfileReport,
  type ResolvedPresentationRequest,
  StrictModeError,
} from '@medusa-wallet/core'
import { describe, expect, it } from 'vitest'
import { answerAndProfile, inspectRequest, presentAction } from '../src/commands/present.js'
import type { Io } from '../src/io.js'
import { exchangeProfiles, profileNote } from '../src/profiles.js'

/*
 * `present` prints the HAIP 1.0 report of the exchange it ran: a summary line on stderr and `profiles` in the result,
 * also for a failure that logged an exchange, without changing the outcome.
 */

const MET: ProfileReport = {
  met: true,
  items: [
    { rule: 'response_mode', met: true, spec: 'OpenID4VC HAIP 1.0 §5.1', detail: 'response_mode direct_post.jwt' },
  ],
}
const NOT_MET: ProfileReport = {
  met: false,
  items: [
    { rule: 'response_mode', met: false, spec: 'OpenID4VC HAIP 1.0 §5.1', detail: 'response_mode direct_post' },
    { rule: 'client_id_prefix', met: true, spec: 'OpenID4VC HAIP 1.0 §5', detail: 'client id prefix x509_hash' },
  ],
}

const request = {
  verifier: {
    clientIdPrefix: 'x509_hash',
    clientId: 'x509_hash:abc',
    trust: { status: 'unknown', reason: 'no policy', checkedAt: '2026-12-14T12:00:00Z' },
  },
  requestDelivery: {
    type: 'by_reference',
    requestUri: 'https://verifier.medusa.test/request',
    requestUriMethod: 'get',
  },
  findings: [],
} as unknown as ResolvedPresentationRequest

const presented: PresentationResult = {
  exchangeId: 'vp-1',
  ok: true,
  verifierResponse: { status: 200, body: {} },
  presentedCredentialIds: ['sd-1'],
  findings: [],
  choice: { credentials: { pid: { credentialId: 'sd-1' } } },
}
const declined: DeclineResult = {
  exchangeId: 'vp-2',
  error: 'access_denied',
  verifierResponse: { status: 200, body: {} },
}

function wallet(profiles: Record<string, ProfileReport | undefined>, refuse = false) {
  const presentation: Presentation = {
    resolveRequest: async () => request,
    present: async () => {
      if (refuse)
        throw new PresentationError('The verifier refused the presentation: HTTP 400', undefined, {
          exchangeId: 'vp-1',
        })
      return presented
    },
    decline: async () => declined,
  }
  const exchanges = {
    get: async (id: string) =>
      ({ id, ...(profiles[id] && { profiles: { haip: profiles[id] } }) }) as unknown as Exchange,
  } as unknown as ExchangeLog
  return { presentation, exchanges }
}

function capturingIo() {
  const io = { stderr: (text: string) => (io.err += text), err: '' }
  return io as unknown as Io & { err: string }
}

describe('present profiles', () => {
  it('prints a summary line and adds profiles to the result', async () => {
    const io = capturingIo()
    const result = await answerAndProfile(io, wallet({ 'vp-1': NOT_MET }), 'openid4vp://x', presentAction({}), false)

    expect(result).toEqual({ ...presented, profiles: { haip: NOT_MET } })
    expect(io.err.split('\n').at(-2)).toBe('profile: HAIP 1.0: not met (1/2): response_mode')
  })

  it('does the same for a decline', async () => {
    const io = capturingIo()
    const result = await answerAndProfile(
      io,
      wallet({ 'vp-2': MET }),
      'openid4vp://x',
      presentAction({ decline: true }),
      false,
    )

    expect(result).toEqual({ ...declined, profiles: { haip: MET } })
    expect(io.err).toContain('profile: HAIP 1.0: met (1/1)\n')
  })

  it('prints the line of a failure that logged an exchange, and fails all the same', async () => {
    const io = capturingIo()
    await expect(
      answerAndProfile(io, wallet({ 'vp-1': MET }, true), 'openid4vp://x', presentAction({}), false),
    ).rejects.toThrow(PresentationError)
    expect(io.err).toContain('profile: HAIP 1.0: met (1/1)\n')
  })

  it('prints nothing for an exchange without profiles, and adds none', async () => {
    const io = capturingIo()
    const result = await answerAndProfile(io, wallet({}), 'openid4vp://x', presentAction({}), false)

    expect(result).toEqual(presented)
    expect(io.err).not.toContain('profile:')
  })
})

describe('present inspect profiles', () => {
  const inspect = (io: Io, resolveRequest: Presentation['resolveRequest']) =>
    inspectRequest(io, { ...wallet({}).presentation, resolveRequest }, 'openid4vp://x', false)

  it('prints the line of the request, which nothing answered, last', async () => {
    const io = capturingIo()
    const inspected = await inspect(io, async () => ({ ...request, queries: [], profiles: { haip: NOT_MET } }))
    expect(inspected.profiles).toEqual({ haip: NOT_MET })
    expect(io.err.split('\n').slice(-2)).toEqual(['profile: HAIP 1.0: not met (1/2): response_mode', ''])
  })

  it('prints the line of a request that failed to resolve, or that strict mode refused, and fails all the same', async () => {
    for (const failure of [
      new PresentationRequestError('transaction_data names no query', 'invalid_transaction_data'),
      new StrictModeError([]),
    ]) {
      failure.profiles = { haip: NOT_MET }
      const io = capturingIo()
      await expect(
        inspect(io, async () => {
          throw failure
        }),
      ).rejects.toBe(failure)
      expect(io.err).toBe('profile: HAIP 1.0: not met (1/2): response_mode\n')
    }
  })
})

describe('profile helpers', () => {
  it('reads nothing without an exchange id, and survives a log that cannot be read', async () => {
    const broken = {
      get: async () => {
        throw new Error('store closed')
      },
    } as unknown as ExchangeLog
    expect(await exchangeProfiles(broken, 'vp-1')).toBeUndefined()
    expect(await exchangeProfiles(broken, undefined)).toBeUndefined()
    expect(profileNote(undefined)).toBe('')
    expect(profileNote({ haip: MET })).toBe('profile: HAIP 1.0: met (1/1)\n')
  })
})
