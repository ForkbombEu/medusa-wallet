import { upstreamFailureIn } from '../../../core/test/support/upstream.js'
import { type CliResult, runCli } from './run-cli.js'

// The issuer's or verifier's trust, reported and not enforced: capture-wallet's federation fails under load, and the
// tests accept it.
const TRUST_LINE = /^(?:(?:warning|error): )?trust: /

/**
 * `runCli` against capture-wallet. The CLI prints a failure instead of throwing it, so a gateway's 502 would reach a test
 * as an assertion on the exit code or on stderr, which is never retried: thrown here, it is retried as one that a
 * wallet call throws. A test that provokes a gateway failure uses `runCli`.
 */
export async function runCliE2e(...args: Parameters<typeof runCli>): Promise<CliResult> {
  const result = await runCli(...args)
  const printed = result.stderr.split('\n').filter((line) => !TRUST_LINE.test(line))
  if (upstreamFailureIn(printed.join('\n'))) {
    throw new Error(`medusa-wallet exited with ${result.code} after an upstream failure:\n${result.stderr}`)
  }
  return result
}
