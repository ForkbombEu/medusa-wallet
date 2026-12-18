import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Exchange } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { exchangeIdsOf, reportUndeleted } from '../src/commands/credentials.js'
import type { Io } from '../src/io.js'
import { runCli } from './support/run-cli.js'

const base64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
// Import stores what does not verify, so the signature can be junk; Credo parses an SD-JWT VC only with a did or x5c
// issuer. `did:example` resolves to nothing, so it never verifies.
const SD_JWT_VC = [
  base64url({ alg: 'ES256', typ: 'dc+sd-jwt', kid: 'did:example:issuer#key-1' }),
  base64url({ iss: 'did:example:issuer', vct: 'urn:medusa:test', given_name: 'Ada' }),
  'c2ln~',
].join('.')

describe('cli commands', () => {
  let dir: string
  let env: Record<string, string>

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-test-'))
    env = { MEDUSA_WALLET_DIR: dir }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('lists an empty wallet as a JSON array', async () => {
    expect(await runCli(['credentials', 'list'], env)).toEqual({ code: 0, stdout: '[]\n', stderr: '' })
  })

  it('needs no wallet key: the store is in clear, and a leftover MEDUSA_WALLET_KEY is ignored', async () => {
    expect(await runCli(['credentials', 'list'], { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'old' })).toEqual({
      code: 0,
      stdout: '[]\n',
      stderr: '',
    })
  })

  it('reports an unresolvable offer as an operation failure', async () => {
    const result = await runCli(['offer', 'inspect', 'not-an-offer'], env)

    expect(result.code).toBe(1)
    expect(result.stdout).toBe('')
    // What the issuer assessment found comes first, then the error.
    expect(result.stderr).toMatch(/^error: issuance: the offer carries neither .*\[vci\.offer\.parameters\]/)
    expect(result.stderr).toMatch(/\nerror: OfferResolutionError: /)
  })

  it('reports an unknown credential id', async () => {
    const result = await runCli(['credentials', 'show', 'missing'], env)

    expect(result.code).toBe(1)
    expect(result.stderr).toContain('CredentialNotFoundError')
  })

  it('lists each credential with whether it verified', async () => {
    // The issuer DID does not resolve, so the credential is stored but does not verify.
    const { id } = JSON.parse((await runCli(['credentials', 'import'], env, SD_JWT_VC)).stdout) as { id: string }

    const listed = await runCli(['credentials', 'list'], env)
    expect(listed.code).toBe(0)
    expect(JSON.parse(listed.stdout)).toEqual([
      expect.objectContaining({ id, format: 'dc+sd-jwt', verification: 'failed' }),
    ])
  })

  it('imports a credential that does not verify, with what verifying it found on stderr', async () => {
    const imported = await runCli(['credentials', 'import'], env, SD_JWT_VC)

    expect(imported.code).toBe(0)
    expect(imported.stderr).toMatch(
      /^error: issuance: the SD-JWT VC does not verify: .*\[issuance\.credential\.invalid\]/,
    )
    const { id, verification } = JSON.parse(imported.stdout) as { id: string; verification: string }
    expect(verification).toBe('failed')
    const shown = JSON.parse((await runCli(['credentials', 'show', id], env)).stdout) as Record<string, unknown>
    expect(shown).toMatchObject({
      verification: 'failed',
      verificationReport: {
        verified: false,
        checkedOn: 'import',
        keyHeld: true,
        findings: [expect.objectContaining({ code: 'issuance.credential.invalid', area: 'issuance' })],
      },
    })
  })

  it('refuses to import a credential that does not verify with strict mode on for issuance', async () => {
    await writeFile(join(dir, 'config.json'), JSON.stringify({ strict: { enabled: true, areas: ['issuance'] } }))

    const imported = await runCli(['credentials', 'import'], env, SD_JWT_VC)

    expect(imported.code).toBe(1)
    expect(imported.stderr).toMatch(
      /StrictModeError: Strict mode \(issuance\) refuses it: .*\[issuance\.credential\.invalid\]/,
    )
    expect((await runCli(['credentials', 'list'], env)).stdout).toBe('[]\n')
  })

  it('shows an imported credential with no exchange, and --raw prints it as issued', async () => {
    const { id } = JSON.parse((await runCli(['credentials', 'import'], env, SD_JWT_VC)).stdout) as { id: string }

    const shown = await runCli(['credentials', 'show', id], env)
    expect(shown.code).toBe(0)
    expect(JSON.parse(shown.stdout)).toMatchObject({
      id,
      claims: { given_name: 'Ada' },
      raw: SD_JWT_VC,
      exchangeIds: [],
    })

    expect(await runCli(['credentials', 'show', id, '--raw'], env)).toEqual({
      code: 0,
      stdout: `${SD_JWT_VC}\n`,
      stderr: '',
    })
  })

  it('deletes with --notify-issuer quietly when the issuance left nothing to send, as for an imported credential', async () => {
    const { id } = JSON.parse((await runCli(['credentials', 'import'], env, SD_JWT_VC)).stdout) as { id: string }

    expect(await runCli(['credentials', 'delete', id, '--notify-issuer'], env)).toEqual({
      code: 0,
      stdout: `${JSON.stringify({ deleted: id }, null, 2)}\n`,
      stderr: '',
    })
    expect(await runCli(['exchanges', 'list'], env)).toMatchObject({ code: 0, stdout: '[]\n' })
  })

  it('rejects an import from stdin that is not a credential', async () => {
    const result = await runCli(['credentials', 'import'], env, 'garbage')

    expect(result.code).toBe(1)
    expect(result.stderr).toContain('UnsupportedCredentialError')
  })

  it('exits with a usage error on an unknown command', async () => {
    const result = await runCli(['frobnicate'], env)

    expect(result.code).toBe(2)
    expect(result.stderr).toContain("unknown command 'frobnicate'")
  })

  it('exits with a usage error on a proof type medusa cannot send', async () => {
    const result = await runCli(['receive', 'openid-credential-offer://?x', '--proof-type', 'cwt'], env)

    expect(result.code).toBe(2)
    expect(result.stderr).toMatch(/--proof-type.*Allowed choices are jwt, attestation/)
  })
})

describe('exchangeIdsOf', () => {
  const exchange = (id: string, kind: Exchange['kind'], credentialIds: string[]): Exchange => ({
    id,
    kind,
    status: 'succeeded',
    startedAt: '2026-01-01T00:00:00.000Z',
    credentialIds,
    findings: [],
    steps: [],
  })
  const log = {
    list: async ({ kind }: { kind?: Exchange['kind'] } = {}) =>
      [
        exchange('newer', 'issuance', ['pid', 'mdl']),
        exchange('other', 'issuance', ['mdl']),
        exchange('presented', 'verification', ['pid']),
        exchange('older', 'issuance', ['pid']),
      ].filter((entry) => kind === undefined || entry.kind === kind),
  }

  it('lists the issuances that stored the credential, in log order', async () => {
    expect(await exchangeIdsOf(log, 'pid')).toEqual(['newer', 'older'])
  })

  it('lists nothing for a credential no issuance stored', async () => {
    expect(await exchangeIdsOf(log, 'imported')).toEqual([])
  })
})

describe('reportUndeleted', () => {
  it('prints the finding of each credential_deleted the issuer did not get, from its exchange', async () => {
    let stderr = ''
    const io = { stderr: (text: string) => (stderr += text) } as unknown as Io
    const event = 'credential_deleted' as const
    const refused: Exchange = {
      id: 'refused',
      kind: 'notification',
      status: 'failed',
      startedAt: '2026-01-01T00:00:00.000Z',
      credentialIds: ['cred-2'],
      steps: [],
      findings: [
        {
          code: 'issuance.notification_failed',
          severity: 'warning',
          message: 'the issuer was not notified (credential_deleted): … (HTTP 401)',
          spec: 'OpenID4VCI 1.0 §11',
          step: 'notification',
          area: 'issuance',
        },
      ],
    }
    const log = { get: async (id: string) => (id === 'refused' ? refused : undefined) }
    const notifications = [
      undefined,
      { credentialId: 'cred-1', event, exchangeId: 'sent' },
      {
        credentialId: 'cred-2',
        event,
        exchangeId: 'refused',
        error: { name: 'IssuanceError', message: 'Notification (credential_deleted) failed: … (HTTP 401)' },
      },
    ]

    await reportUndeleted(io, log, notifications, 'warning')
    expect(stderr).toBe(
      'warning: issuance: the issuer was not notified (credential_deleted): … (HTTP 401) [issuance.notification_failed] (OpenID4VCI 1.0 §11)\n',
    )
    stderr = ''
    await reportUndeleted(io, log, notifications, 'error')
    expect(stderr).toBe('')
  })
})
