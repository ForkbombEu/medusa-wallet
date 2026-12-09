import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { jwkThumbprint } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type FakeEntity, FakeFederation, fakeEntity } from '../../core/test/support/fake-federation.js'
import { DEFAULT_CONFIG } from '../src/config.js'
import { federationAnchorsFrom, UsageError } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

describe('federation anchors from the flags', () => {
  let dir: string
  let jwksFile: string
  const jwks = { keys: [{ kty: 'EC', kid: 'k', crv: 'P-256', x: 'x', y: 'y' }] }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-federation-'))
    jwksFile = join(dir, 'jwks.json')
    await writeFile(jwksFile, JSON.stringify(jwks))
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('are the default federation when no flag configures them', async () => {
    expect(await federationAnchorsFrom({})).toEqual(DEFAULT_CONFIG.federation.trustAnchors)
    expect(await federationAnchorsFrom({ federation: true, trustAnchor: [] })).toEqual(
      DEFAULT_CONFIG.federation.trustAnchors,
    )
  })

  it('are only those of --trust-anchor, which replace the default', async () => {
    expect(await federationAnchorsFrom({ trustAnchor: [`https://anchor.medusa.test=${jwksFile}`] })).toEqual([
      { entityId: 'https://anchor.medusa.test', jwks },
    ])
  })

  it('are none with --no-federation, which conflicts with --trust-anchor', async () => {
    expect(await federationAnchorsFrom({ federation: false })).toEqual([])
    await expect(
      federationAnchorsFrom({ federation: false, trustAnchor: [`https://anchor.medusa.test=${jwksFile}`] }),
    ).rejects.toThrow(UsageError)
  })

  it('opens the wallet with --no-federation, and refuses it with --trust-anchor as a usage error', async () => {
    const env = { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'secret' }
    expect(await runCli(['--no-federation', 'credentials', 'list'], env)).toEqual({
      code: 0,
      stdout: '[]\n',
      stderr: '',
    })
    expect(
      await runCli(
        ['--no-federation', '--trust-anchor', `https://a.medusa.test=${jwksFile}`, 'credentials', 'list'],
        env,
      ),
    ).toEqual({ code: 2, stdout: '', stderr: 'error: --no-federation skips the trust check; drop --trust-anchor\n' })
  })
})

describe('trust-anchor fetch', () => {
  let federation: FakeFederation
  let anchor: FakeEntity

  beforeEach(async () => {
    federation = new FakeFederation()
    anchor = await fakeEntity('https://anchor.medusa.test')
    // Issued around the real clock: the command checks the statement against it.
    const seconds = Math.floor(Date.now() / 1000)
    federation.configuration(anchor, undefined, { claims: { iat: seconds - 60, exp: seconds + 3600 } })
    vi.stubGlobal('fetch', federation.fetch)
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("prints the anchor's JWKS on stdout and each key's thumbprint on stderr, needing no wallet", async () => {
    const result = await runCli(['trust-anchor', 'fetch', anchor.id], {})

    expect(result.code).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual({ keys: [anchor.jwk] })
    expect(result.stderr).toContain(`key ${anchor.kid}: SHA-256 thumbprint ${await jwkThumbprint(anchor.jwk)}\n`)
    expect(result.stderr).toContain(`--trust-anchor ${anchor.id}=<this-file>`)
    expect(federation.requested).toEqual([`${anchor.id}/.well-known/openid-federation`])
  })

  it('fails with the reason when the anchor publishes no Entity Configuration', async () => {
    const result = await runCli(['trust-anchor', 'fetch', 'https://nowhere.medusa.test'], {})

    expect(result).toEqual({
      code: 1,
      stdout: '',
      stderr: 'error: TrustAnchorError: https://nowhere.medusa.test publishes no Entity Configuration (HTTP 404)\n',
    })
  })
})
