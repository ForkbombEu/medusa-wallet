import { execFile } from 'node:child_process'
import { copyFile, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import corePkg from '@medusa-wallet/core/package.json' with { type: 'json' }
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import pkg from '../package.json' with { type: 'json' }
import { bundle, executableName } from '../scripts/sea.js'

const run = promisify(execFile)

// What `node bundle.cjs <args>` prints, run from a directory with no node_modules, so only the bundle is there to load.
async function runBundle(file: string, args: string[], cwd: string) {
  try {
    const { stdout, stderr } = await run(process.execPath, [file, ...args], { cwd, env: { HOME: cwd } })
    return { code: 0, stdout, stderr }
  } catch (error) {
    const failed = error as { code: number; stdout: string; stderr: string }
    return { code: failed.code, stdout: failed.stdout, stderr: failed.stderr }
  }
}

describe('single executable bundle', () => {
  let dir: string
  let file: string

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-sea-test-'))
    file = join(dir, 'medusa-wallet.cjs')
    await bundle(join(dir, 'build', 'medusa-wallet.cjs'))
    await copyFile(join(dir, 'build', 'medusa-wallet.cjs'), file)
  }, 60_000)
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('names the executable after the OS and architecture', () => {
    expect(executableName('linux', 'arm64')).toBe('medusa-wallet-linux-arm64')
  })

  it('prints the versions it was built with', async () => {
    expect(await runBundle(file, ['--version'], dir)).toEqual({
      code: 0,
      stdout: `${pkg.version} (core ${corePkg.version})\n`,
      stderr: '',
    })
  })

  it('creates a wallet, then reopens it, with nothing on stderr', async () => {
    const args = ['--wallet-dir', join(dir, 'wallet'), 'credentials', 'list']

    expect(await runBundle(file, args, dir)).toEqual({ code: 0, stdout: '[]\n', stderr: '' })
    expect(await runBundle(file, args, dir)).toEqual({ code: 0, stdout: '[]\n', stderr: '' })
  })
})
