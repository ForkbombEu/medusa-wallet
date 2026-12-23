import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { startVitest, type TestModule } from 'vitest/node'
import { retriedTests, retryReport, retrySummary } from './support/retry-reporter.js'
import { UPSTREAM_RETRY } from './support/upstream.js'

// The e2e project's retry, run by Vitest itself over fixtures/retry.fixture.ts: Vitest matches the condition against a
// message that a setup file marked, so what is retried depends on both.
describe('e2e retry', () => {
  let modules: TestModule[]
  let exitCode: typeof process.exitCode

  beforeAll(async () => {
    exitCode = process.exitCode
    const vitest = await startVitest('test', [], {
      config: false,
      watch: false,
      name: 'e2e',
      root: import.meta.dirname,
      include: ['fixtures/retry.fixture.ts'],
      setupFiles: [join(import.meta.dirname, 'support/e2e-setup.ts')],
      retry: { ...UPSTREAM_RETRY, delay: 0 },
      reporters: [{}],
    })
    modules = vitest.state.getTestModules()
    await vitest.close()
    // The fixture's failures are not this run's.
    process.exitCode = exitCode
  }, 60_000)

  it('retries upstream failures only, twice at most', () => {
    const ran = modules.flatMap((module) =>
      [...module.children.allTests()].map((test) => [test.name, test.result().state, test.attempts().length]),
    )
    expect(ran).toEqual([
      ['passes at the second attempt after a 502', 'passed', 2],
      ['passes at the third attempt after a dropped connection and a timeout', 'passed', 3],
      ['fails after three attempts at a 502 that lasts', 'failed', 3],
      ['fails at once on an assertion', 'failed', 1],
      ['fails at once on an assertion that quotes a 502', 'failed', 1],
      ['fails at once on another error', 'failed', 1],
      ['stops at an assertion after a 502', 'failed', 2],
      ['fails at once on a 502', 'failed', 1],
      ['fails at once, whatever the test failed with', 'failed', 1],
    ])
  })

  it('lists the tests that passed only after a retry, with the error of each failed attempt', () => {
    const tests = retriedTests(modules) ?? []

    expect(retryReport(tests).split('\n')).toEqual([
      'Passed only after a retry: 2 e2e tests',
      '  fixtures/retry.fixture.ts > passes at the second attempt after a 502',
      '    attempt 1: Error: capture-wallet https://issuer.test/sessions: HTTP 502 <!DOCTYPE html> <html> </html> [upstream failure: HTTP 502]',
      '  fixtures/retry.fixture.ts > passes at the third attempt after a dropped connection and a timeout',
      '    attempt 1: TypeError: fetch failed [upstream failure: ECONNRESET]',
      expect.stringMatching(
        /^ {4}attempt 2: \w+: Test timed out in 100ms\..* \[upstream failure: Test timed out in 100ms\]$/,
      ),
      '',
    ])
    expect(retrySummary(tests)).toContain(
      '- `` fixtures/retry.fixture.ts > passes at the second attempt after a 502 ``\n  - attempt 1: `` Error: capture-wallet ',
    )
  })

  it('says when no test needed a retry, and nothing when no e2e file ran', () => {
    expect(retryReport([])).toBe('Passed only after a retry: no e2e test\n')
    expect(retrySummary([])).toContain('None.')
    expect(retriedTests([])).toBeUndefined()
  })
})
