import { homedir } from 'node:os'
import { createInterface } from 'node:readline'

/** Everything the CLI takes from or gives to the process, injectable for tests. */
export interface Io {
  env: Record<string, string | undefined>
  stdout(text: string): void
  stderr(text: string): void
  readStdin(): Promise<string>
  /** Reads one line from stdin, e.g. a URL pasted by the user. */
  readLine(): Promise<string>
}

export const processIo: Io = {
  env: process.env,
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  async readStdin() {
    const chunks: Buffer[] = []
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer)
    return Buffer.concat(chunks).toString('utf8')
  },
  async readLine() {
    const lines = createInterface({ input: process.stdin, terminal: false })
    try {
      for await (const line of lines) return line
      return ''
    } finally {
      lines.close()
    }
  },
}

export const defaultWalletDir = (env: Io['env']) => env.MEDUSA_WALLET_DIR || `${env.HOME || homedir()}/.medusa-wallet`
