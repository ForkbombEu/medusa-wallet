import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type AuthorizationSession,
  type Credential,
  DEFAULT_REDIRECT_URI,
  type Exchange,
  type ResolvedOffer,
  type Wallet,
} from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { chooseFlow, type ReceiveFlags, receiveMode, warnUnnotified } from '../src/commands/receive.js'
import type { Io } from '../src/io.js'
import {
  deletePendingAuthorization,
  loadPendingAuthorization,
  pendingAuthorizationPath,
  savePendingAuthorization,
} from '../src/pending-authorization.js'
import { UsageError } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

const offer = (grants: ResolvedOffer['grants']): ResolvedOffer => ({
  credentialIssuer: 'https://issuer.medusa.test',
  credentialConfigurations: [],
  grants,
})
const preAuthorizedCode = { txCode: undefined }
const authorizationCode = { issuerState: 'state-1' }

describe('receive flow selection', () => {
  it('prefers the pre-authorized flow, which needs no login', () => {
    expect(chooseFlow(offer({ preAuthorizedCode, authorizationCode }), {})).toBe('pre_authorized_code')
  })

  it('runs the authorization code flow when it is the only grant', () => {
    expect(chooseFlow(offer({ authorizationCode }), {})).toBe('authorization_code')
  })

  it('runs the authorization code flow when an authorization flag asks for it', () => {
    const both = offer({ preAuthorizedCode, authorizationCode })
    expect(chooseFlow(both, { manualLogin: true })).toBe('authorization_code')
    expect(chooseFlow(both, { redirectUri: 'https://wallet.medusa.test/cb' })).toBe('authorization_code')
    expect(chooseFlow(both, { clientId: 'medusa' })).toBe('authorization_code')
  })

  it('leaves an offer without grants to the pre-authorized flow, which reports the missing grant', () => {
    expect(chooseFlow(offer({}), {})).toBe('pre_authorized_code')
  })
})

describe('receive modes', () => {
  const uri = 'openid-credential-offer://?credential_offer=…'
  const redirect = `${DEFAULT_REDIRECT_URI}?code=1`

  it('receives in one go, starts with an offer, or completes with a redirect URL', () => {
    expect(receiveMode(uri, {})).toEqual({ mode: 'receive', offer: uri })
    expect(receiveMode(uri, { manualLogin: true })).toEqual({ mode: 'receive', offer: uri })
    expect(receiveMode(uri, { encrypt: true })).toEqual({ mode: 'receive', offer: uri })
    expect(receiveMode(uri, { authorizationDetails: true })).toEqual({ mode: 'receive', offer: uri })
    expect(
      receiveMode(uri, { start: true, redirectUri: 'https://wallet.medusa.test/cb', config: ['pid'], encrypt: true }),
    ).toEqual({
      mode: 'start',
      offer: uri,
    })
    expect(receiveMode(undefined, { complete: redirect })).toEqual({ mode: 'complete', redirectUrl: redirect })
  })

  it.each<[string, string | undefined, ReceiveFlags, RegExp]>([
    ['--start with --complete', uri, { start: true, complete: redirect }, /separate steps/],
    ['--manual-login with --start', uri, { manualLogin: true, start: true }, /--manual-login/],
    ['--manual-login with --complete', undefined, { manualLogin: true, complete: redirect }, /--manual-login/],
    ['--tx-code with --start', uri, { start: true, txCode: '1234' }, /--tx-code/],
    ['--complete with an offer', uri, { complete: redirect }, /not an offer/],
    ['--complete with --redirect-uri', undefined, { complete: redirect, redirectUri: 'https://x.test' }, /--start/],
    ['--complete with --config', undefined, { complete: redirect, config: ['pid'] }, /--start/],
    ['--complete with --proof-type', undefined, { complete: redirect, proofType: 'attestation' }, /--start/],
    ['--complete with --encrypt', undefined, { complete: redirect, encrypt: true }, /--start/],
    [
      '--complete with --authorization-details',
      undefined,
      { complete: redirect, authorizationDetails: true },
      /--start/,
    ],
    ['no offer', undefined, {}, /missing the offer/],
  ])('refuses %s', (_name, offer, flags, message) => {
    expect(() => receiveMode(offer, flags)).toThrow(UsageError)
    expect(() => receiveMode(offer, flags)).toThrow(message)
  })
})

describe('notification warning', () => {
  const issuance = (id: string, credentialIds: string[], error?: { name: string; message: string }): Exchange => ({
    id,
    kind: 'issuance',
    status: 'succeeded',
    startedAt: '2026-05-20T12:00:00.000Z',
    credentialIds,
    steps: [{ name: 'notification', startedAt: '2026-05-20T12:00:01.000Z', messages: [], ...(error && { error }) }],
  })
  const failed = { name: 'IssuanceError', message: 'Notification (credential_accepted) failed' }
  const received = [{ id: 'cred-1' }] as Credential[]

  async function warning(list: () => Promise<Exchange[]>, credentials = received): Promise<string> {
    let stderr = ''
    const io = { stderr: (text: string) => (stderr += text) } as unknown as Io
    await warnUnnotified(io, { exchanges: { list } } as unknown as Wallet, credentials)
    return stderr
  }

  it('warns on stderr when the issuer was not notified, naming the exchange of the stored credential', async () => {
    const exchanges = [issuance('other', ['cred-2'], failed), issuance('stored', ['cred-1'], failed)]
    expect(await warning(async () => exchanges)).toBe(
      'warning: the issuer was not notified: Notification (credential_accepted) failed (exchanges show stored)\n',
    )
  })

  it('stays quiet when the notification went through, or there is nothing to look up', async () => {
    expect(await warning(async () => [issuance('stored', ['cred-1'])])).toBe('')
    expect(await warning(async () => [issuance('stored', ['cred-1'], failed)], [])).toBe('')
    expect(
      await warning(async () => {
        throw new Error('store closed')
      }),
    ).toBe('')
  })
})

describe('pending authorization', () => {
  let dir: string
  let env: Record<string, string>
  const session = (credentialIssuer: string): AuthorizationSession => ({
    credentialIssuer,
    clientId: 'medusa-wallet',
    redirectUri: DEFAULT_REDIRECT_URI,
    credentialConfigurationIds: undefined,
    codeVerifier: 'verifier',
    dpop: undefined,
    resolvedOffer: { credentialOfferPayload: {}, metadata: {}, offeredCredentialConfigurations: {} },
  })

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-pending-test-'))
    env = { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'secret' }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('is saved readable by the owner only, replaced by the next one, and deleted', async () => {
    expect(await savePendingAuthorization(dir, session('https://one.medusa.test'))).toBeUndefined()
    expect((await stat(pendingAuthorizationPath(dir))).mode & 0o777).toBe(0o600)

    expect(await savePendingAuthorization(dir, session('https://two.medusa.test'))).toBe('https://one.medusa.test')
    expect(await loadPendingAuthorization(dir)).toEqual(session('https://two.medusa.test'))
    expect((await stat(pendingAuthorizationPath(dir))).mode & 0o777).toBe(0o600)

    await deletePendingAuthorization(dir)
    await expect(loadPendingAuthorization(dir)).rejects.toThrow(/No pending authorization/)
  })

  it('refuses a pending file that is not a pending authorization', async () => {
    await writeFile(pendingAuthorizationPath(dir), 'not json')
    await expect(loadPendingAuthorization(dir)).rejects.toBeInstanceOf(UsageError)

    await writeFile(
      pendingAuthorizationPath(dir),
      JSON.stringify({ ...session('https://one.medusa.test'), resolvedOffer: {} }),
    )
    await expect(loadPendingAuthorization(dir)).rejects.toBeInstanceOf(UsageError)
  })

  it('reports a --complete with nothing pending as a usage error', async () => {
    const result = await runCli(['receive', '--complete', `${DEFAULT_REDIRECT_URI}?code=1`], env)

    expect(result.code).toBe(2)
    expect(result.stderr).toMatch(/No pending authorization/)
  })

  it('keeps the pending authorization when --complete gets a URL that is not the redirect', async () => {
    await savePendingAuthorization(dir, session('https://one.medusa.test'))

    const result = await runCli(['receive', '--complete', 'https://elsewhere.medusa.test/?code=1'], env)

    expect(result.code).toBe(2)
    expect(result.stderr).toMatch(/is not a redirect to/)
    expect(await loadPendingAuthorization(dir)).toEqual(session('https://one.medusa.test'))
  })

  it('spends the pending authorization once the wallet tries to complete it', async () => {
    await savePendingAuthorization(dir, session('https://one.medusa.test'))

    const result = await runCli(['receive', '--complete', `${DEFAULT_REDIRECT_URI}?code=1`], env)

    expect(result.code).toBe(1)
    expect(result.stderr).toMatch(/^error: IssuanceError: /)
    await expect(loadPendingAuthorization(dir)).rejects.toThrow(/No pending authorization/)
  })
})
