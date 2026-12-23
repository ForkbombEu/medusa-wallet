import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DEFAULT_REDIRECT_URI, type Exchange } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  captureWalletUrl,
  createIssuanceSession,
  getSession,
  getSessionRequests,
  type IssuanceSession,
  revokeSession,
} from '../../core/test/support/capture-wallet.js'
import { TestIssuer } from '../../core/test/support/test-issuer.js'
import { DEFAULT_CONFIG } from '../src/config.js'
import { selfSignedCertificate } from './support/certificate.js'
import { runCli as runCliUnchecked } from './support/run-cli.js'
import { runCliE2e as runCli } from './support/run-cli-e2e.js'

// What capture-wallet heard from the wallet at its notification endpoint.
const notified = (session: IssuanceSession) =>
  session.notifications?.flatMap((notification) => notification.received.map((report) => report.event))

// stderr holds only the note of the issuer's federation trust, and the trust finding of a chain that is not trusted
// (capture-wallet's federation answers invalid under load): no other warning, no error.
const ONLY_TRUST_NOTE = /^trust: [^\n]+ \(exchanges show [0-9a-f-]+\)\n((warning|error): trust: [^\n]+\n)?$/

describe.skipIf(!captureWalletUrl)('medusa-wallet receive against capture-wallet', () => {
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

  it('receives a PID, persists it, and shows its claims', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)
    expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(received.code).toBe(0)
    const [credential] = JSON.parse(received.stdout) as Array<{ id: string; type: string }>
    expect(credential?.type).toBe('urn:eudi:pid:1')
    const issued = await getSession(session.session_id)
    expect(issued.status).toBe('credential_issued')
    expect(notified(issued)).toEqual(['credential_accepted'])

    // A fresh process opens the same SQLite wallet and finds the credential.
    const listed = JSON.parse((await runCli(['credentials', 'list'], env)).stdout) as Array<{ id: string }>
    expect(listed.map(({ id }) => id)).toEqual([credential?.id])

    const shown = JSON.parse((await runCli(['credentials', 'show', credential?.id ?? ''], env)).stdout)
    expect(shown.claims).toEqual(expect.objectContaining({ family_name: expect.any(String) }))

    // The credential leads to the log of the receive that stored it.
    const exchanges = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    expect(exchanges).toHaveLength(1)
    expect(shown.exchangeIds).toEqual(exchanges.map(({ id }) => id))

    // A plain delete tells the issuer nothing.
    expect(await runCli(['credentials', 'delete', credential?.id ?? ''], env)).toMatchObject({ code: 0, stderr: '' })
    expect(notified(await getSession(session.session_id))).toEqual(['credential_accepted'])
    expect((await runCli(['exchanges', 'list'], env)).stdout).toBe('[]\n')
  })
  // An SD-JWT VC's list is a JWT signed with an x5c header; an mdoc's a CWT with an x5chain, as ISO/IEC 18013-5 has it.
  it.each([
    ['an SD-JWT VC', 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof', { format: 'jwt', method: 'x5c' }],
    ['an mdoc', 'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof', { format: 'cwt', method: 'x5chain' }],
  ])(
    'checks the status of %s on receipt and on demand, and keeps it once the issuer revoked it',
    async (_name, configuration, expected) => {
      const session = await createIssuanceSession({
        issuer_configuration_id: 'eu-pid-jwt-proof-only',
        credential_configuration_id: configuration,
        flow: 'pre_authorized_code',
        status_list_enabled: true,
      })

      // Receiving checks the status: VALID, from a list that follows the draft, so no warning.
      const received = await runCli([...httpFlags, 'receive', session.deeplink], env)
      expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
      expect(received.code).toBe(0)
      const [credential] = JSON.parse(received.stdout) as Array<{
        id: string
        statusList?: unknown
        statusOnReceipt?: unknown
      }>
      const [reference] = (await getSession(session.session_id)).status_list_references ?? []
      expect(credential?.statusList).toEqual({ uri: reference?.uri, idx: reference?.idx })
      // capture-wallet's Status List service signs with a certificate of its own: reported, never a warning on receipt.
      expect(credential?.statusOnReceipt).toMatchObject({
        strict: false,
        status: 'VALID',
        signerLinkedToIssuer: false,
        findings: [expect.objectContaining({ code: 'status.signer_not_linked', severity: 'info' })],
      })

      const check = async (...options: string[]) => {
        const result = await runCli([...httpFlags, 'credentials', 'status', credential?.id ?? '', ...options], env)
        expect(result.code).toBe(0)
        return { stderr: result.stderr, checked: JSON.parse(result.stdout) as Record<string, unknown> }
      }
      // Its lists carry an aggregation_uri, which lists every list of the service, this one included. The unlinked
      // signer is an info finding, below the default level.
      const first = await check('--aggregation')
      expect(first.stderr).toBe('')
      expect(first.checked.aggregation).toMatchObject({
        source: 'status_list',
        statusLists: expect.arrayContaining([reference?.uri]),
      })
      expect(first.checked).toMatchObject({
        status: 'VALID',
        value: 0,
        idx: reference?.idx,
        uri: reference?.uri,
        signer: { method: expected.method, subject: expect.any(String) },
        signerLinkedToIssuer: false,
        list: { format: expected.format },
        findings: [expect.objectContaining({ code: 'status.signer_not_linked', severity: 'info' })],
      })

      await revokeSession(session.session_id)
      // The service serves the list with a max-age: only a fresh fetch sees the revocation. Without strict mode it is
      // an error finding, and the credential stays stored.
      const revoked = await check()
      expect(revoked.checked).toMatchObject({ status: 'INVALID', value: 1 })
      const notValid =
        "error: status: The credential's status is INVALID \\(0x01\\) in \\S+ at index \\d+ \\[status\\.not_valid\\] \\(draft-ietf-oauth-status-list-16 §8\\.3\\)\\n"
      expect(revoked.stderr).toMatch(new RegExp(`^${notValid}$`))
      expect((await runCli(['credentials', 'show', credential?.id ?? ''], env)).code).toBe(0)

      // In strict mode, the same check fails, as a relying party must refuse a revoked credential; checking never
      // deletes.
      const enforced = await runCli([...httpFlags, '--strict', 'credentials', 'status', credential?.id ?? ''], env)
      expect(enforced).toMatchObject({ code: 1, stdout: '' })
      expect(enforced.stderr).toMatch(
        new RegExp(
          `^error: StrictModeError: Strict mode \\(status\\) refuses it: The credential's status is INVALID \\(0x01\\) in \\S+ at index \\d+ \\[status\\.not_valid\\] \\(exchanges show [\\w-]+\\)\\n${notValid}$`,
        ),
      )
      expect((await runCli(['credentials', 'show', credential?.id ?? ''], env)).code).toBe(0)

      const checks = JSON.parse((await runCli(['exchanges', 'list', '--kind', 'status'], env)).stdout) as Exchange[]
      expect(checks.map(({ status, credentialIds }) => ({ status, credentialIds }))).toEqual([
        { status: 'failed', credentialIds: [credential?.id] },
        { status: 'succeeded', credentialIds: [credential?.id] },
        { status: 'succeeded', credentialIds: [credential?.id] },
      ])
    },
  )

  it('with --strict, receives a VALID mdoc, checked on receipt in the issuance log', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof',
      flow: 'pre_authorized_code',
      status_list_enabled: true,
    })

    const received = await runCli([...httpFlags, '--strict', 'receive', session.deeplink], env)

    expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(received.code).toBe(0)
    expect(JSON.parse(received.stdout)).toMatchObject([{ statusOnReceipt: { strict: true, status: 'VALID' } }])
    const [issuance] = JSON.parse((await runCli(['exchanges', 'list', '--kind', 'issuance'], env)).stdout) as Exchange[]
    const shown = JSON.parse((await runCli(['exchanges', 'show', issuance?.id ?? ''], env)).stdout) as Exchange
    const names = shown.steps.map((step) => step.name)
    expect(names.indexOf('status')).toBeGreaterThan(names.indexOf('issuance'))
    expect(names.indexOf('status')).toBeLessThan(names.indexOf('storage'))
    const statusStep = shown.steps.find((step) => step.name === 'status')
    expect(statusStep?.messages[0]?.request.headers.accept).toBe('application/statuslist+cwt')
    expect(statusStep?.messages[0]?.response?.status).toBe(200)
    expect(statusStep?.error).toBeUndefined()
    await expect.poll(async () => notified(await getSession(session.session_id))).toEqual(['credential_accepted'])
  })

  // capture-wallet answers the credential request with an SD-JWT VC medusa's test issuer signs, its signature broken
  // and bound to a key of the test issuer's own: kept unverified, or refused with strict mode for issuance.
  const unverifiable = async () => {
    const testIssuer = await TestIssuer.create()
    try {
      const [jwt = '', ...disclosures] = (await testIssuer.sdJwtVc()).split('~')
      const last = jwt.at(-2) === 'A' ? 'B' : 'A'
      const credential = [`${jwt.slice(0, -2)}${last}${jwt.at(-1)}`, ...disclosures].join('~')
      return await createIssuanceSession({
        issuer_configuration_id: 'eu-pid-jwt-proof-only',
        credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
        flow: 'pre_authorized_code',
        issuance_response_scenario: { credential: { extra_parameters: { credentials: [{ credential }] } } },
      })
    } finally {
      await testIssuer.close()
    }
  }

  it('stores a credential that does not verify, unverified, and prints what it breaks', async () => {
    const session = await unverifiable()

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)

    expect(received.code).toBe(0)
    expect(received.stderr).toMatch(
      /^error: issuance: [^\n]+ \[issuance\.credential\.signature_invalid\] \(RFC 7515 §5\.2\)$/m,
    )
    expect(received.stderr).toMatch(/^error: issuance: [^\n]+ \[issuance\.credential\.key_not_held\] /m)
    const [credential] = JSON.parse(received.stdout) as Array<{ id: string; verification: string }>
    expect(credential?.verification).toBe('failed')
    expect(JSON.parse((await runCli(['credentials', 'list'], env)).stdout)).toEqual([
      expect.objectContaining({ id: credential?.id, verification: 'failed' }),
    ])
    await expect.poll(async () => notified(await getSession(session.session_id))).toEqual(['credential_accepted'])
  })

  it('with strict mode for issuance, refuses a credential that does not verify and stores nothing', async () => {
    const session = await unverifiable()
    const config = join(dir, 'config.json')
    await writeFile(config, JSON.stringify({ strict: { enabled: true, areas: ['issuance'] } }))

    const received = await runCli([...httpFlags, '--config-file', config, 'receive', session.deeplink], env)

    expect(received).toMatchObject({ code: 1, stdout: '' })
    expect(received.stderr).toMatch(/^error: StrictModeError: Strict mode \(issuance\) refuses it: /m)
    expect(received.stderr).toMatch(/\[issuance\.credential\.signature_invalid\] \(RFC 7515 §5\.2\)$/m)
    expect((await runCli(['credentials', 'list'], env)).stdout).toBe('[]\n')
    await expect.poll(async () => notified(await getSession(session.session_id))).toEqual(['credential_failure'])
  })

  // capture-wallet's `negative_index` issues a credential whose reference has idx -1, which the draft forbids (§6.2).
  const malformed = () =>
    createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
      status_list_enabled: true,
      status_reference: 'negative_index',
    })

  it('stores a credential whose status reference is malformed, and reports it', async () => {
    const session = await malformed()

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)

    expect(received.code).toBe(0)
    expect(received.stderr).toMatch(
      /^trust: [^\n]+\n((warning|error): trust: [^\n]+\n)?error: status: The credential's status list reference is malformed: [^\n]* \[status\.reference_malformed\] \(draft-ietf-oauth-status-list-16 §8\.3\)\n$/,
    )
    const [stored] = JSON.parse((await runCli(['credentials', 'list'], env)).stdout) as Array<{ id: string }>
    expect(stored).toBeDefined()
    await expect.poll(async () => notified(await getSession(session.session_id))).toEqual(['credential_accepted'])

    // On demand, the check establishes no status and says why, without failing; strict mode refuses it.
    const checked = await runCli([...httpFlags, 'credentials', 'status', stored?.id ?? ''], env)
    expect(checked.code).toBe(0)
    expect(JSON.parse(checked.stdout)).toMatchObject({
      established: false,
      reason: { code: 'status.reference_malformed' },
      findings: [expect.objectContaining({ code: 'status.reference_malformed', severity: 'error' })],
    })
    expect(checked.stderr).toMatch(
      /^status: not established: The credential's status list reference is malformed: [^\n]* \[status\.reference_malformed\] \(exchanges show [\w-]+\)\nerror: status: [^\n]+\[status\.reference_malformed\] \(draft-ietf-oauth-status-list-16 §8\.3\)\n$/,
    )
    const refused = await runCli([...httpFlags, '--strict', 'credentials', 'status', stored?.id ?? ''], env)
    expect(refused).toMatchObject({ code: 1, stdout: '' })
    expect(refused.stderr).toMatch(
      /^error: StrictModeError: Strict mode \(status\) refuses it: [^\n]+\[status\.reference_malformed\]/,
    )
  })

  it('with --strict, refuses a credential whose status reference is malformed and stores nothing', async () => {
    const session = await malformed()

    const received = await runCli([...httpFlags, '--strict', 'receive', session.deeplink], env)

    // A receive that fails prints its error alone; its exchange still holds the issuer trust.
    expect(received).toMatchObject({ code: 1, stdout: '' })
    expect(received.stderr).toMatch(
      /^error: StrictModeError: Strict mode \(status\) refuses it: The credential's status list reference is malformed: [^\n]* \[status\.reference_malformed\] \(exchanges show [\w-]+\)\nerror: status: The credential's status list reference is malformed: [^\n]* \[status\.reference_malformed\] \(draft-ietf-oauth-status-list-16 §8\.3\)\n$/,
    )
    expect((await runCli(['credentials', 'list'], env)).stdout).toBe('[]\n')
    const [issuance] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Exchange[]
    expect(issuance).toMatchObject({ kind: 'issuance', status: 'failed', error: { name: 'StrictModeError' } })
    await expect.poll(async () => notified(await getSession(session.session_id))).toEqual(['credential_failure'])
  })

  // The credential request and response as sent: the log shows each JWE with its plaintext.
  const credentialMessage = async (exchangeId: string) => {
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchangeId], env)).stdout) as Exchange
    return shown.steps
      .flatMap((step) => step.messages)
      .find((message) => new URL(message.request.url).pathname.endsWith('/credential'))
  }

  it('receives from an issuer whose chain reaches none of the configured issuer trust anchors, with a warning', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })
    const configFile = join(dir, 'config.json')
    await writeFile(configFile, JSON.stringify({ issuer: { trustAnchors: [selfSignedCertificate()] } }))

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)

    expect(received.code).toBe(0)
    expect(received.stderr).toMatch(
      /^warning: trust: the SD-JWT VC urn:eudi:pid:1, signed by [^\n]+, has a certificate chain that reaches none of the issuer trust anchors; [^\n]+ \[trust\.issuer\.x5c_untrusted\] \(medusa policy\)$/m,
    )
    expect(JSON.parse((await runCli(['credentials', 'list'], env)).stdout)).toHaveLength(1)
  })

  it('receives with --encrypt and shows the decrypted exchange', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink, '--encrypt'], env)
    expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(received.code).toBe(0)
    expect(JSON.parse(received.stdout)).toEqual([expect.objectContaining({ type: 'urn:eudi:pid:1' })])
    const [request] = (await getSessionRequests(session.session_id)).filter((candidate) =>
      candidate.path.endsWith('/credential'),
    )
    expect(request?.headers['content-type']).toBe('application/jwt')
    expect(request?.response?.content_type).toMatch(/^application\/jwt/)

    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    const message = await credentialMessage(exchange?.id ?? '')
    expect(message?.request.headers['content-type']).toBe('application/jwt')
    expect(message?.request.plaintext).toContain('credential_response_encryption')
    expect(message?.response?.plaintext).toContain('"credentials"')
  })

  it('receives over the authorization code flow, headless', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'authorization_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)
    expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(received.code).toBe(0)
    const [credential] = JSON.parse(received.stdout) as Array<{ id: string; type: string }>
    expect(credential?.type).toBe('urn:eudi:pid:1')
    expect((await getSession(session.session_id)).status).toBe('credential_issued')

    // With --notify-issuer, within the access token's 10 minutes, capture-wallet hears of it and the log stays.
    const deleted = await runCli(['credentials', 'delete', credential?.id ?? '', '--notify-issuer'], env)
    expect(deleted).toMatchObject({ code: 0, stderr: '' })
    expect(notified(await getSession(session.session_id))).toEqual(['credential_accepted', 'credential_deleted'])
    const [notification, ...rest] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Exchange[]
    expect(rest).toEqual([])
    expect(notification).toMatchObject({ kind: 'notification', status: 'succeeded', credentialIds: [credential?.id] })
  })

  it('completes a manual login from the redirect URL pasted on stdin', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'authorization_code',
    })
    const redirectUri = 'https://wallet.medusa.test/callback'

    // Stands in for the user: opens the printed URL, lets the browser follow the redirects, and copies the
    // address it lands on.
    const user = async (stderr: string) => {
      let url = stderr.match(/^https?:\/\/\S+$/m)?.[0] ?? ''
      while (!url.startsWith(redirectUri)) {
        const response = await fetch(url, { redirect: 'manual' })
        url = new URL(response.headers.get('location') ?? '', url).toString()
      }
      return url
    }
    const received = await runCli(
      [...httpFlags, 'receive', session.deeplink, '--manual-login', '--redirect-uri', redirectUri],
      env,
      '',
      user,
    )
    expect(received.code).toBe(0)
    expect(received.stderr).toMatch(/^Log in at:\n/)
    expect(JSON.parse(received.stdout)).toEqual([expect.objectContaining({ type: 'urn:eudi:pid:1' })])
    expect((await getSession(session.session_id)).status).toBe('credential_issued')
  })
  it('splits the authorization code flow around a login: --start, then --complete', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'authorization_code',
    })

    // --encrypt is kept with the pending session, so --complete sends the credential request encrypted.
    const started = await runCli([...httpFlags, 'receive', session.deeplink, '--start', '--encrypt'], env)
    expect(started.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(started.code).toBe(0)
    const { authorizationUrl } = JSON.parse(started.stdout) as { authorizationUrl: string }
    expect((await stat(join(dir, 'pending-authorization.json'))).mode & 0o777).toBe(0o600)

    // Stands in for the browser: follows the redirects until the wallet's redirect_uri.
    let redirectUrl = authorizationUrl
    while (!redirectUrl.startsWith(DEFAULT_REDIRECT_URI)) {
      const response = await fetch(redirectUrl, { redirect: 'manual' })
      redirectUrl = new URL(response.headers.get('location') ?? '', redirectUrl).toString()
    }

    const completed = await runCli([...httpFlags, 'receive', '--complete', redirectUrl], env)
    expect(completed.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(completed.code).toBe(0)
    const [credential] = JSON.parse(completed.stdout) as Array<{ id: string; type: string }>
    expect(credential?.type).toBe('urn:eudi:pid:1')
    // --complete notifies with the DPoP key --start left in the wallet.
    const issued = await getSession(session.session_id)
    expect(issued.status).toBe('credential_issued')
    expect(notified(issued)).toEqual(['credential_accepted'])
    await expect(stat(join(dir, 'pending-authorization.json'))).rejects.toThrow(/ENOENT/)

    // Both processes wrote to one exchange, which the log shows with every step.
    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchange?.id ?? ''], env)).stdout) as Exchange
    const stepsWithMessages = shown.steps.filter((step) => step.messages.length > 0).map((step) => step.name)
    expect(stepsWithMessages).toEqual(expect.arrayContaining(['offer', 'authorization', 'issuance', 'notification']))
    expect((await credentialMessage(exchange?.id ?? ''))?.response?.plaintext).toContain('"credentials"')
  })

  // eu-pid-device-bound offers both the jwt and the attestation proof type, each requiring key attestations.
  const deviceBound = {
    issuer_configuration_id: 'eu-pid-device-bound',
    credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.key-attestation-required',
  }

  // medusa's own attester, so these tests do not depend on an external wallet provider.
  const ownAttester = '--no-wallet-provider'

  // The credential request of the one exchange, as `exchanges show` prints it.
  async function credentialRequestBody(): Promise<{ proofs?: Record<string, string[]> }> {
    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchange?.id ?? ''], env)).stdout) as Exchange
    const request = shown.steps
      .flatMap((step) => step.messages)
      .find((message) => message.request.url.endsWith('/credential'))?.request
    return JSON.parse(request?.body ?? '{}')
  }

  it('sends the attestation proof type with --proof-type attestation, and logs it', async () => {
    const session = await createIssuanceSession({ ...deviceBound, flow: 'pre_authorized_code' })

    const received = await runCli(
      [...httpFlags, ownAttester, 'receive', session.deeplink, '--proof-type', 'attestation'],
      env,
    )
    // eu-pid-device-bound is a member of the Credimi federation: the default anchor vouches for it.
    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Exchange[]
    expect(received.stderr).toBe(`trust: trusted via https://federation.credimi.io (exchanges show ${exchange?.id})\n`)
    expect(exchange?.issuerTrust).toMatchObject({ status: 'trusted', anchor: 'https://federation.credimi.io' })
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchange?.id ?? ''], env)).stdout) as Exchange
    expect(
      shown.steps.find((step) => step.name === 'federation')?.messages.map((message) => message.request.url),
    ).toEqual([
      `${exchange?.counterparty}/.well-known/openid-federation`,
      'https://federation.credimi.io/.well-known/openid-federation',
      `https://federation.credimi.io/federation_fetch?sub=${encodeURIComponent(exchange?.counterparty ?? '')}`,
    ])
    expect(received.code).toBe(0)
    expect(JSON.parse(received.stdout)).toEqual([expect.objectContaining({ type: 'urn:eudi:pid:1' })])
    expect(await getSession(session.session_id)).toMatchObject({
      status: 'credential_issued',
      checks: { proof_attestation_present: true, proof_jwt_present: false, nonce_verified: true },
    })

    const { proofs } = await credentialRequestBody()
    expect(Object.keys(proofs ?? {})).toEqual(['attestation'])
    const [, payload] = (proofs?.attestation?.[0] ?? '').split('.')
    expect(JSON.parse(Buffer.from(payload ?? '', 'base64url').toString('utf8'))).toMatchObject({
      nonce: expect.any(String),
    })
  })

  it('pins the anchor keys trust-anchor fetch prints, by flag or config file, and skips the check with --no-federation', async () => {
    const [defaultAnchor] = DEFAULT_CONFIG.federation.trustAnchors
    const anchorId = 'https://federation.credimi.io'
    const fetched = await runCli(['trust-anchor', 'fetch', 'https://federation.credimi.io'], env)
    expect(fetched.code).toBe(0)
    // The default pins the keys the anchor serves today.
    expect(JSON.parse(fetched.stdout)).toEqual(defaultAnchor?.jwks)
    const jwksFile = join(dir, 'credimi-jwks.json')
    await writeFile(jwksFile, fetched.stdout)

    const pinned = await createIssuanceSession({ ...deviceBound, flow: 'pre_authorized_code' })
    const trusted = await runCli(
      [...httpFlags, '--trust-anchor', `https://federation.credimi.io=${jwksFile}`, 'receive', pinned.deeplink],
      env,
    )
    expect(trusted.code).toBe(0)
    expect(trusted.stderr).toMatch(/^trust: trusted via https:\/\/federation\.credimi\.io \(exchanges show /)

    const unchecked = await createIssuanceSession({ ...deviceBound, flow: 'pre_authorized_code' })
    const received = await runCli([...httpFlags, '--no-federation', 'receive', unchecked.deeplink], env)
    expect(received).toMatchObject({ code: 0, stderr: '' })
    const [latest] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Exchange[]
    const shown = JSON.parse((await runCli(['exchanges', 'show', latest?.id ?? ''], env)).stdout) as Exchange
    expect(shown.issuerTrust).toBeUndefined()
    expect(shown.steps.map((step) => step.name)).not.toContain('federation')

    // The same keys pinned in a user config file, through MEDUSA_WALLET_CONFIG.
    const configFile = join(dir, 'config.json')
    await writeFile(
      configFile,
      JSON.stringify({ federation: { trustAnchors: [{ entityId: anchorId, jwks: JSON.parse(fetched.stdout) }] } }),
    )
    const configured = await createIssuanceSession({ ...deviceBound, flow: 'pre_authorized_code' })
    const fromConfig = await runCli([...httpFlags, ownAttester, 'receive', configured.deeplink], {
      ...env,
      MEDUSA_WALLET_CONFIG: configFile,
    })
    expect(fromConfig.code).toBe(0)
    // stderr names the config file first, then the trust note.
    const [configLine, trustLine] = fromConfig.stderr.split('\n')
    expect(configLine).toBe(`config: ${configFile}`)
    expect(trustLine).toMatch(/^trust: trusted via https:\/\/federation\.credimi\.io \(exchanges show /)
  })

  it('keeps --proof-type from --start to --complete', async () => {
    const session = await createIssuanceSession({ ...deviceBound, flow: 'authorization_code' })

    const started = await runCli(
      [...httpFlags, ownAttester, 'receive', session.deeplink, '--start', '--proof-type', 'attestation'],
      env,
    )
    expect(started.code).toBe(0)
    // --start resolves the issuer's trust chain; --complete reports what it found.
    expect(started.stderr).toMatch(/^trust: trusted via https:\/\/federation\.credimi\.io \(exchanges show /)
    let redirectUrl = (JSON.parse(started.stdout) as { authorizationUrl: string }).authorizationUrl
    while (!redirectUrl.startsWith(DEFAULT_REDIRECT_URI)) {
      const response = await fetch(redirectUrl, { redirect: 'manual' })
      redirectUrl = new URL(response.headers.get('location') ?? '', redirectUrl).toString()
    }

    const completed = await runCli([...httpFlags, ownAttester, 'receive', '--complete', redirectUrl], env)
    expect(completed.stderr).toBe(started.stderr)
    expect(completed.code).toBe(0)
    expect((await getSession(session.session_id)).checks).toMatchObject({ proof_attestation_present: true })
    expect(Object.keys((await credentialRequestBody()).proofs ?? {})).toEqual(['attestation'])
  })

  // A provider on this machine that refuses every request, so the test depends on no external one. Its 503 is the
  // answer expected here, not an upstream failure.
  it('asks the wallet provider of --wallet-provider, and fails naming it rather than signing itself', async () => {
    const asked: unknown[] = []
    const server = createServer(async (request, response) => {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(chunk as Buffer)
      asked.push(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      response.writeHead(503, { 'content-type': 'application/json' }).end('{"error":"closed"}')
    })
    await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready))
    try {
      const provider = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwk-set`
      const session = await createIssuanceSession({ ...deviceBound, flow: 'pre_authorized_code' })

      const received = await runCliUnchecked(
        ['--insecure-http', '--wallet-provider', provider, 'receive', session.deeplink],
        env,
      )

      expect(received).toMatchObject({ code: 1, stdout: '' })
      expect(received.stderr).toContain(
        `error: IssuanceError: The wallet provider ${provider} gave no usable key attestation: HTTP 503`,
      )
      expect(received.stderr).toContain('"error": "closed"')
      expect(asked).toEqual([{ jwkSet: { keys: [expect.objectContaining({ kty: 'EC', crv: 'P-256' })] } }])
      expect((await getSession(session.session_id)).status).not.toBe('credential_issued')
    } finally {
      await new Promise((closed) => server.close(closed))
    }
  })

  // What capture-wallet received at its credential endpoint, and the token answer medusa logged.
  async function identifierEvidence(sessionId: string) {
    const credentialRequests = (await getSessionRequests(sessionId)).filter((candidate) =>
      candidate.path.endsWith('/credential'),
    )
    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchange?.id ?? ''], env)).stdout) as Exchange
    const messages = shown.steps.flatMap((step) => step.messages)
    const token = messages.find((message) => message.request.url.endsWith('/token'))
    const granted = (
      JSON.parse(token?.response?.body ?? '{}') as {
        authorization_details?: Array<{ credential_identifiers?: string[] }>
      }
    ).authorization_details
    return { credentialRequests, messages, granted }
  }

  it('sends authorization_details with --authorization-details and requests the credential_identifier', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink, '--authorization-details'], env)
    expect(received.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(received.code).toBe(0)
    expect(JSON.parse(received.stdout)).toEqual([expect.objectContaining({ type: 'urn:eudi:pid:1' })])

    const { credentialRequests, messages, granted } = await identifierEvidence(session.session_id)
    expect(messages.find((message) => message.request.url.endsWith('/token'))?.request.body).toContain(
      'authorization_details=',
    )
    const [identifier] = granted?.[0]?.credential_identifiers ?? []
    expect(identifier).toEqual(expect.any(String))
    expect(credentialRequests).toMatchObject([{ body: { credential_identifier: identifier } }])
    expect(credentialRequests[0]?.body).not.toHaveProperty('credential_configuration_id')
  })

  it('keeps --authorization-details from --start to --complete', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'authorization_code',
    })

    const started = await runCli([...httpFlags, 'receive', session.deeplink, '--start', '--authorization-details'], env)
    expect(started.code).toBe(0)
    let redirectUrl = (JSON.parse(started.stdout) as { authorizationUrl: string }).authorizationUrl
    while (!redirectUrl.startsWith(DEFAULT_REDIRECT_URI)) {
      const response = await fetch(redirectUrl, { redirect: 'manual' })
      redirectUrl = new URL(response.headers.get('location') ?? '', redirectUrl).toString()
    }

    const completed = await runCli([...httpFlags, 'receive', '--complete', redirectUrl], env)
    expect(completed.stderr).toMatch(ONLY_TRUST_NOTE)
    expect(completed.code).toBe(0)
    const { credentialRequests, messages, granted } = await identifierEvidence(session.session_id)
    expect(messages.find((message) => message.request.url.endsWith('/par'))?.request.body).toContain(
      'authorization_details=',
    )
    const [identifier] = granted?.[0]?.credential_identifiers ?? []
    expect(identifier).toEqual(expect.any(String))
    expect(credentialRequests).toMatchObject([{ body: { credential_identifier: identifier } }])
    expect(credentialRequests[0]?.body).not.toHaveProperty('credential_configuration_id')
  })

  it('refuses --proof-type attestation for a configuration that offers only jwt proofs', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'pre_authorized_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink, '--proof-type', 'attestation'], env)
    expect(received.code).not.toBe(0)
    expect(received.stderr).toMatch(/does not offer the attestation proof type/)
    expect((await getSession(session.session_id)).status).not.toBe('credential_issued')
  })
})
