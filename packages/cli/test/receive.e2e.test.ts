import { mkdtemp, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DEFAULT_REDIRECT_URI, type Exchange } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { captureWalletUrl, createIssuanceSession, getSession } from '../../core/test/support/capture-wallet.js'
import { runCli } from './support/run-cli.js'

describe.skipIf(!captureWalletUrl)('medusa-wallet receive against capture-wallet', () => {
  let dir: string
  let env: Record<string, string>
  const httpFlags = captureWalletUrl?.startsWith('http://') ? ['--insecure-http'] : []

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-e2e-'))
    env = { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'e2e' }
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
    expect(received.stderr).toBe('')
    expect(received.code).toBe(0)
    const [credential] = JSON.parse(received.stdout) as Array<{ id: string; type: string }>
    expect(credential?.type).toBe('urn:eudi:pid:1')
    expect((await getSession(session.session_id)).status).toBe('credential_issued')

    // A fresh process opens the same SQLite wallet and finds the credential.
    const listed = JSON.parse((await runCli(['credentials', 'list'], env)).stdout) as Array<{ id: string }>
    expect(listed.map(({ id }) => id)).toEqual([credential?.id])

    const shown = JSON.parse((await runCli(['credentials', 'show', credential?.id ?? ''], env)).stdout)
    expect(shown.claims).toEqual(expect.objectContaining({ family_name: expect.any(String) }))

    // The credential leads to the log of the receive that stored it.
    const exchanges = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    expect(exchanges).toHaveLength(1)
    expect(shown.exchangeIds).toEqual(exchanges.map(({ id }) => id))
  })
  it('receives over the authorization code flow, headless', async () => {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
      flow: 'authorization_code',
    })

    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)
    expect(received.stderr).toBe('')
    expect(received.code).toBe(0)
    expect(JSON.parse(received.stdout)).toEqual([expect.objectContaining({ type: 'urn:eudi:pid:1' })])
    expect((await getSession(session.session_id)).status).toBe('credential_issued')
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

    const started = await runCli([...httpFlags, 'receive', session.deeplink, '--start'], env)
    expect(started.stderr).toBe('')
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
    expect(completed.stderr).toBe('')
    expect(completed.code).toBe(0)
    const [credential] = JSON.parse(completed.stdout) as Array<{ id: string; type: string }>
    expect(credential?.type).toBe('urn:eudi:pid:1')
    expect((await getSession(session.session_id)).status).toBe('credential_issued')
    await expect(stat(join(dir, 'pending-authorization.json'))).rejects.toThrow(/ENOENT/)

    // Both processes wrote to one exchange, which the log shows with every step.
    const [exchange] = JSON.parse((await runCli(['exchanges', 'list'], env)).stdout) as Array<{ id: string }>
    expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchange?.id ?? ''], env)).stdout) as Exchange
    const stepsWithMessages = shown.steps.filter((step) => step.messages.length > 0).map((step) => step.name)
    expect(stepsWithMessages).toEqual(expect.arrayContaining(['offer', 'authorization', 'issuance']))
  })
})
