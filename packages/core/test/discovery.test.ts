import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const BASE = 'https://capture.medusa.test'
const pid = { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1', proof_types_supported: { jwt: {} } }

describe('discovery', () => {
  let issuers: string[]
  let inFlight: number
  let mostInFlight: number
  let answers: Record<string, () => Response>

  // capture-wallet with `issuers`, each offering one PID over both flows; the first ones answer last.
  const capture = async (input: string | URL | Request): Promise<Response> => {
    const url = String(input)
    const answer = answers[url]
    if (answer) return answer()
    if (url === `${BASE}/issuers`) {
      return Response.json(
        issuers.map((id) => ({
          id,
          credential_issuer: `${BASE}/issuers/${id}`,
          credential_issuer_metadata: `${BASE}/${id}/issuer`,
          authorization_server_metadata: `${BASE}/${id}/server`,
          credential_configuration_ids: ['pid'],
        })),
      )
    }
    if (url.endsWith('/federation_list')) return Response.json([`${BASE}/issuers/a`])
    if (url.endsWith('/issuer')) {
      mostInFlight = Math.max(mostInFlight, ++inFlight)
      await new Promise((resolve) => setTimeout(resolve, 20 - 2 * issuers.indexOf(url.split('/').at(-2) ?? '')))
      inFlight--
      return Response.json({ credential_configurations_supported: { pid } })
    }
    return Response.json({
      grant_types_supported: ['authorization_code', 'urn:ietf:params:oauth:grant-type:pre-authorized_code'],
    })
  }

  beforeEach(() => {
    issuers = ['a', 'b', 'c', 'd', 'e', 'f']
    inFlight = 0
    mostInFlight = 0
    answers = {}
    vi.resetModules()
    vi.stubEnv('CAPTURE_WALLET_URL', BASE)
    vi.stubGlobal('fetch', vi.fn(capture))
  })
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.unstubAllGlobals()
  })
  const provide = vi.fn()
  const load = () => import('./support/discovery.js')

  it('keeps the order capture-wallet lists, asking about four issuers at a time', async () => {
    const { cases, federationMembers } = await (await load()).discover('full')

    expect(cases.map(({ issuerId, flow }) => `${issuerId} ${flow}`)).toEqual(
      issuers.flatMap((id) => [`${id} pre_authorized_code`, `${id} authorization_code`]),
    )
    expect(federationMembers).toEqual([`${BASE}/issuers/a`])
    expect(mostInFlight).toBe(4)
  })

  it('fails when capture-wallet cannot be asked, or publishes nothing', async () => {
    const { discover } = await load()
    answers[`${BASE}/f/issuer`] = () => new Response('no', { status: 404 })
    await expect(discover('full')).rejects.toThrow('HTTP 404')

    answers = {}
    issuers = []
    await expect(discover('full')).rejects.toThrow('publishes no issuer')
  })

  it('provides what a pull request leaves out, and prints it', async () => {
    vi.stubEnv('E2E_MATRIX', undefined)
    vi.stubEnv('GITHUB_EVENT_NAME', 'pull_request')
    const log = vi.spyOn(console, 'log').mockImplementation(() => {})
    const { default: setup } = await import('./support/e2e-global-setup.js')

    await setup({ provide } as unknown as Parameters<typeof setup>[0])

    // Six issuers, a alone a federation member: a over both flows, another over both, and one case of each other.
    expect(provide).toHaveBeenCalledWith(
      'discovery',
      expect.objectContaining({ omitted: { 'default proof': expect.any(Array), 'attestation proof': [] } }),
    )
    expect(log.mock.calls[0]?.[0]).toMatch(
      /^e2e matrix \(reduced\), default proof: 7 of 12 combinations kept, 5 omitted\n/,
    )
    log.mockRestore()
  })

  it('asks nothing when CAPTURE_WALLET_URL is unset', async () => {
    vi.stubEnv('CAPTURE_WALLET_URL', undefined)
    const { default: setup } = await import('./support/e2e-global-setup.js')

    await setup({ provide } as unknown as Parameters<typeof setup>[0])

    expect(provide).toHaveBeenCalledWith('discovery', undefined)
    expect(fetch).not.toHaveBeenCalled()
  })
})
