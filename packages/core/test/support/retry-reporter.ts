import { appendFileSync } from 'node:fs'
import type { Reporter, TestModule } from 'vitest/node'

/** A test that passed only after a retry. */
export interface RetriedTest {
  /** Its file and full name. */
  name: string
  /** The error of each attempt that failed, in order. */
  failures: string[]
}

const PROJECT = 'e2e'
const MAX_ERROR_LENGTH = 300

/** The tests of the e2e project that passed only after a retry, or undefined when none of its files ran. */
export function retriedTests(testModules: ReadonlyArray<TestModule>): RetriedTest[] | undefined {
  const modules = testModules.filter(({ project }) => project.name === PROJECT)
  if (modules.length === 0) return undefined
  return modules.flatMap((module) =>
    [...module.children.allTests('passed')]
      .filter((test) => test.diagnostic()?.flaky)
      .map((test) => ({
        name: `${module.relativeModuleId} > ${test.fullName}`,
        failures: test
          .attempts()
          .filter(({ state }) => state === 'failed')
          .map(({ errors }) => (errors ?? []).map(({ name, message }) => oneLine(`${name}: ${message}`)).join('; ')),
      })),
  )
}

// The gateway's error page makes a message of a hundred lines: keep its start, and the mark at its end.
function oneLine(error: string): string {
  const [, text = error, mark = ''] = /^(.*?)(\n\[upstream failure: [^\n]+\])?$/s.exec(error) ?? []
  const line = text.replace(/\s+/g, ' ').trim()
  return `${line.length > MAX_ERROR_LENGTH ? `${line.slice(0, MAX_ERROR_LENGTH)}…` : line}${mark.replace('\n', ' ')}`
}

/** The report as printed. */
export function retryReport(tests: RetriedTest[]): string {
  if (tests.length === 0) return 'Passed only after a retry: no e2e test\n'
  return [
    `Passed only after a retry: ${tests.length} e2e ${tests.length === 1 ? 'test' : 'tests'}`,
    ...tests.flatMap(({ name, failures }) => [
      `  ${name}`,
      ...failures.map((failure, index) => `    attempt ${index + 1}: ${failure}`),
    ]),
    '',
  ].join('\n')
}

/** The report as Markdown, for a GitHub Actions job summary; the errors as code, since they can quote HTML. */
export function retrySummary(tests: RetriedTest[]): string {
  if (tests.length === 0) return '\n### e2e tests passed only after a retry\n\nNone.\n'
  const code = (text: string) => `\`\` ${text.replaceAll('``', "''")} \`\``
  return [
    '\n### e2e tests passed only after a retry\n',
    ...tests.flatMap(({ name, failures }) => [
      `- ${code(name)}`,
      ...failures.map((failure, index) => `  - attempt ${index + 1}: ${code(failure)}`),
    ]),
    '',
  ].join('\n')
}

/** Lists the e2e tests that passed only after a retry, at the end of the run and in the GitHub Actions job summary. */
export class RetryReporter implements Reporter {
  onTestRunEnd(testModules: ReadonlyArray<TestModule>): void {
    const tests = retriedTests(testModules)
    if (!tests) return
    process.stdout.write(`\n${retryReport(tests)}`)
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, retrySummary(tests))
  }
}
