import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { ResolvedOffer } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { captureWalletUrl, createIssuanceSession } from '../../core/test/support/capture-wallet.js'
import { runCliE2e as runCli } from './support/run-cli-e2e.js'

describe.skipIf(!captureWalletUrl)('medusa-wallet offer inspect against capture-wallet', () => {
  let dir: string
  let env: Record<string, string>
  const httpFlags = captureWalletUrl?.startsWith('http://') ? ['--insecure-http'] : []

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-e2e-'))
    env = { MEDUSA_WALLET_DIR: dir }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('verifies the signed issuer metadata and lists both forms among the documents', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })

    const inspected = await runCli([...httpFlags, 'offer', 'inspect', session.deeplink], env)
    expect(inspected.code).toBe(0)
    // Info findings stay below the default level: stderr holds the summary alone.
    expect(inspected.stderr).toMatch(/^assessment: 0 errors, 0 warnings, \d+ info, in \d+ documents fetched\n$/)
    const offer = JSON.parse(inspected.stdout) as ResolvedOffer
    expect(
      offer.findings
        .filter(({ code }) => /^vci\.issuer_metadata\.(signed|unsigned)/.test(code))
        .map(({ code, severity }) => ({ code, severity })),
    ).toEqual([
      { code: 'vci.issuer_metadata.signed', severity: 'info' },
      { code: 'vci.issuer_metadata.signed_verified', severity: 'info' },
    ])
    expect(
      offer.documents
        .filter(({ kind }) => kind === 'credential_issuer_metadata')
        .map(({ accept, status, contentType }) => ({ accept, status, type: contentType?.split(';')[0] })),
    ).toEqual([
      { accept: 'application/jwt, application/json', status: 200, type: 'application/jwt' },
      { accept: 'application/json', status: 200, type: 'application/json' },
    ])
  })
})
