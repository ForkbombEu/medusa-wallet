import { run } from '../../src/index.js'

export interface CliResult {
  code: number
  stdout: string
  stderr: string
}

/**
 * Runs the CLI in-process with the given environment, capturing its output. `readLine` answers a prompt,
 * given the stderr printed so far; it defaults to the first line of `stdin`.
 */
export async function runCli(
  args: string[],
  env: Record<string, string>,
  stdin = '',
  readLine: (stderr: string) => Promise<string> = async () => stdin.split('\n')[0] ?? '',
): Promise<CliResult> {
  let stdout = ''
  let stderr = ''
  const code = await run(args, {
    env,
    stdout: (text) => {
      stdout += text
    },
    stderr: (text) => {
      stderr += text
    },
    readStdin: async () => stdin,
    readLine: () => readLine(stderr),
  })
  return { code, stdout, stderr }
}
