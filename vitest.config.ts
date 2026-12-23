import { configDefaults, defineConfig } from 'vitest/config'
import { RetryReporter } from './packages/core/test/support/retry-reporter.js'
import { UPSTREAM_RETRY } from './packages/core/test/support/upstream.js'

const sourceConditions = ['medusa-source']

export default defineConfig({
  resolve: { conditions: sourceConditions },
  ssr: { resolve: { conditions: sourceConditions } },
  test: {
    // Credo loads native Askar bindings, which are not safe to share across worker threads.
    pool: 'forks',
    passWithNoTests: true,
    // Vitest's own (GitHub's annotations and job summary included), then the e2e tests that needed a retry.
    reporters: [...configDefaults.reporters, new RetryReporter()],
    projects: [
      {
        extends: true,
        test: {
          name: 'unit',
          include: ['packages/*/test/**/*.test.ts'],
          // The web package needs a browser-like environment and the Svelte compiler: see packages/web/vitest.config.ts.
          exclude: ['**/*.e2e.test.ts', 'packages/web/**'],
        },
      },
      'packages/web',
      {
        extends: true,
        test: {
          name: 'e2e',
          include: ['packages/*/test/**/*.e2e.test.ts'],
          testTimeout: 60_000,
          // Only for a failure of capture-wallet's hosting, which the setup file marks; a file or describe whose tests a
          // rerun would break sets `retry: 0`. See docs/testing-against-capture-wallet.md, Retries.
          retry: UPSTREAM_RETRY,
          setupFiles: ['./packages/core/test/support/e2e-setup.ts'],
          // Every file creates sessions on the shared, hosted capture-wallet. Uncapped, the worker count follows
          // the core count and all files hit it at once, which it answers with 502s, failed federation and
          // status-list fetches. A fixed cap also makes local runs load it as CI does.
          maxWorkers: 4,
        },
      },
    ],
  },
})
