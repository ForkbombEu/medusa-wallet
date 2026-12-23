import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type AuthorizationSession,
  type Credential,
  DEFAULT_REDIRECT_URI,
  type Exchange,
  type FederationTrustAnchor,
  type Finding,
  type FindingSeverity,
  type IssuerTrust,
  type ResolvedOffer,
  type Wallet,
} from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { chooseFlow, type ReceiveFlags, receiveMode, reportIssuance } from '../src/commands/receive.js'
import { DEFAULT_CONFIG } from '../src/config.js'
import type { Io } from '../src/io.js'
import { trustNote } from '../src/output.js'
import {
  deletePendingAuthorization,
  loadPendingAuthorization,
  pendingAuthorizationPath,
  savePendingAuthorization,
} from '../src/pending-authorization.js'
import { trustAnchorsFrom, UsageError } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

const CREDIMI_TRUST_ANCHOR = DEFAULT_CONFIG.federation.trustAnchors[0] as FederationTrustAnchor

const offer = (grants: ResolvedOffer['grants']): ResolvedOffer => ({
  credentialIssuer: 'https://issuer.medusa.test',
  credentialConfigurations: [],
  grants,
  findings: [],
  documents: [],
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

describe('issuance findings', () => {
  const notNotified: Finding = {
    code: 'issuance.notification_failed',
    severity: 'warning',
    message: 'the issuer was not notified (credential_accepted): Notification (credential_accepted) failed',
    spec: 'OpenID4VCI 1.0 §11',
    step: 'notification',
    area: 'issuance',
  }
  const issuance = (id: string, credentialIds: string[], findings: Finding[] = []): Exchange => ({
    id,
    kind: 'issuance',
    status: 'succeeded',
    startedAt: '2026-05-20T12:00:00.000Z',
    credentialIds,
    findings,
    steps: [],
  })
  const received = [{ id: 'cred-1' }] as Credential[]

  async function report(list: () => Promise<Exchange[]>, credentials = received, level: FindingSeverity = 'warning') {
    let stderr = ''
    const io = { stderr: (text: string) => (stderr += text) } as unknown as Io
    await reportIssuance(io, { exchanges: { list } } as unknown as Wallet, credentials, level)
    return stderr
  }

  it('prints the findings of the exchange that stored the credential', async () => {
    const exchanges = [issuance('other', ['cred-2'], [notNotified]), issuance('stored', ['cred-1'], [notNotified])]
    expect(await report(async () => exchanges)).toBe(
      'warning: issuance: the issuer was not notified (credential_accepted): Notification (credential_accepted) failed [issuance.notification_failed] (OpenID4VCI 1.0 §11)\n',
    )
    expect(await report(async () => exchanges, received, 'error')).toBe('')
  })

  it('stays quiet when nothing was found, or there is nothing to look up', async () => {
    expect(await report(async () => [issuance('stored', ['cred-1'])])).toBe('')
    expect(await report(async () => [issuance('stored', ['cred-1'], [notNotified])], [])).toBe('')
    expect(
      await report(async () => {
        throw new Error('store closed')
      }),
    ).toBe('')
  })
})

describe('issuer trust note', () => {
  const trusted: IssuerTrust = {
    status: 'trusted',
    anchor: 'https://federation.credimi.io',
    chain: [],
    metadata: { matches: true, differences: [], policy: 'none' },
    checkedAt: '2026-12-09T12:00:00.000Z',
  }

  it.each([
    [trusted, 'trust: trusted via https://federation.credimi.io (exchanges show e-1)\n'],
    // A metadata difference is a finding of its own (trust.metadata_mismatch), not part of the note.
    [
      {
        ...trusted,
        metadata: { matches: false, differences: ['credential_endpoint', 'display'], policy: 'none' },
      },
      'trust: trusted via https://federation.credimi.io (exchanges show e-1)\n',
    ],
    [
      { status: 'unknown', reason: 'no hints', checkedAt: '' },
      'trust: not in a known federation: no hints (exchanges show e-1)\n',
    ],
    [
      {
        status: 'unknown',
        reason: 'could not fetch https://issuer.example/.well-known/openid-federation: HTTP 502 Bad Gateway',
        unreachable: true,
        checkedAt: '',
      },
      'trust: unknown, federation unreachable: could not fetch https://issuer.example/.well-known/openid-federation: HTTP 502 Bad Gateway (exchanges show e-1)\n',
    ],
    [
      { status: 'invalid', reason: 'bad signature', checkedAt: '' },
      'trust: chain invalid: bad signature (exchanges show e-1)\n',
    ],
  ] as const)('%j', (trust, line) => {
    expect(trustNote(trust as IssuerTrust, 'e-1')).toBe(line)
  })

  it('comes before the findings, from the exchange that stored the credential', async () => {
    let stderr = ''
    const io = { stderr: (text: string) => (stderr += text) } as unknown as Io
    const finding = (code: string, severity: Finding['severity'], area: Finding['area'], message: string) => ({
      code,
      severity,
      message,
      area,
    })
    const exchange: Exchange = {
      id: 'stored',
      kind: 'issuance',
      status: 'succeeded',
      findings: [
        finding('trust.trusted', 'info', 'trust', 'trusted via https://federation.credimi.io'),
        finding('status.not_valid', 'error', 'status', "The credential's status is INVALID (0x01)"),
        finding('issuance.notification_failed', 'warning', 'issuance', 'refused'),
      ],
      startedAt: '2026-05-20T12:00:00.000Z',
      credentialIds: ['cred-1'],
      issuerTrust: trusted,
      steps: [],
    }
    await reportIssuance(
      io,
      { exchanges: { list: async () => [exchange] } } as unknown as Wallet,
      [{ id: 'cred-1' } as Credential],
      'warning',
    )
    expect(stderr).toBe(
      [
        'trust: trusted via https://federation.credimi.io (exchanges show stored)',
        "error: status: The credential's status is INVALID (0x01) [status.not_valid]",
        'warning: issuance: refused [issuance.notification_failed]',
        '',
      ].join('\n'),
    )
  })
})

describe('--trust-anchor', () => {
  let dir: string
  let jwksFile: string

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-anchor-'))
    jwksFile = join(dir, 'jwks.json')
    await writeFile(jwksFile, JSON.stringify(CREDIMI_TRUST_ANCHOR.jwks))
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('reads the anchor JWKS from the file', async () => {
    expect(await trustAnchorsFrom([`https://anchor.medusa.test=${jwksFile}`])).toEqual([
      { entityId: 'https://anchor.medusa.test', jwks: CREDIMI_TRUST_ANCHOR.jwks },
    ])
  })

  it.each([
    ['https://anchor.medusa.test', /give <entity-id>=<jwks-file>/],
    ['https://anchor.medusa.test=', /give <entity-id>=<jwks-file>/],
    ['https://anchor.medusa.test=/no/such/file.json', /cannot read a JWKS from \/no\/such\/file\.json/],
    ['http://anchor.medusa.test=JWKS', /is not an https URL/],
  ])('refuses %s', async (value, message) => {
    const values = [value.replace('=JWKS', `=${jwksFile}`)]
    await expect(trustAnchorsFrom(values)).rejects.toThrow(UsageError)
    await expect(trustAnchorsFrom(values)).rejects.toThrow(message)
  })

  it('refuses a JWKS holding a private key, as a usage error', async () => {
    await writeFile(jwksFile, JSON.stringify({ keys: [{ kty: 'EC', kid: 'k', crv: 'P-256', x: 'x', y: 'y', d: 'd' }] }))
    const result = await runCli(['--trust-anchor', `https://anchor.medusa.test=${jwksFile}`, 'credentials', 'list'], {
      MEDUSA_WALLET_DIR: dir,
    })
    expect(result.code).toBe(2)
    expect(result.stderr).toBe(
      'error: --trust-anchor: the JWKS of https://anchor.medusa.test: key k holds private key material\n',
    )
  })

  it('opens the wallet with a configured anchor', async () => {
    const result = await runCli(['--trust-anchor', `https://anchor.medusa.test=${jwksFile}`, 'credentials', 'list'], {
      MEDUSA_WALLET_DIR: dir,
    })
    expect(result).toEqual({ code: 0, stdout: '[]\n', stderr: '' })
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
    state: 'the-state',
    dpop: undefined,
    resolvedOffer: { credentialOfferPayload: {}, metadata: {}, offeredCredentialConfigurations: {} },
  })

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-pending-test-'))
    env = { MEDUSA_WALLET_DIR: dir }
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
    // The findings the failure carries come first (trust, from the session's offer), then the error.
    expect(result.stderr).toMatch(/^warning: trust: .*\nerror: IssuanceError: /s)
    await expect(loadPendingAuthorization(dir)).rejects.toThrow(/No pending authorization/)
  })
})
