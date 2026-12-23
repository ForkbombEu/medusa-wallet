import { afterEach, describe, expect, it, vi } from 'vitest'
import { upstreamFailure } from '../../core/test/support/upstream.js'
import { runCli } from './support/run-cli.js'
import { runCliE2e } from './support/run-cli-e2e.js'

vi.mock('./support/run-cli.js')

describe('runCliE2e', () => {
  const printing = (stderr: string, code = 1) => vi.mocked(runCli).mockResolvedValue({ code, stdout: '', stderr })
  afterEach(() => {
    vi.clearAllMocks()
  })

  it('throws an upstream failure the CLI printed, for the test to be retried', async () => {
    for (const [stderr, code] of [
      ['error: IssuanceError: Token request failed: Received response with status 502\n', 1],
      [
        'trust: trusted via x\nerror: status: The status list could not be fetched: fetch failed [status.unreachable]\n',
        0,
      ],
    ] as const) {
      printing(stderr, code)
      const error = await runCliE2e(['receive', 'offer'], {}).catch((caught: unknown) => caught)
      expect(upstreamFailure(error)).toMatch(/^(HTTP 502|fetch failed)$/)
      expect((error as Error).message).toContain(stderr)
    }
  })

  it('returns any other result as it is, a trust line included', async () => {
    for (const stderr of [
      '',
      'error: IssuanceError: Token request failed: HTTP 500\n',
      'trust: unknown (exchanges show 1)\nwarning: trust: could not fetch https://anchor.test: HTTP 502\n',
    ]) {
      printing(stderr)
      expect(await runCliE2e(['receive', 'offer'], {})).toEqual({ code: 1, stdout: '', stderr })
    }
  })
})
