import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DeclineResult, Exchange, PresentationResult } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  captureWalletUrl,
  createIssuanceSession,
  createPresentationSession,
  getPresentationSession,
  MDOC_PID_DCQL,
  SD_JWT_PID_DCQL,
} from '../../core/test/support/capture-wallet.js'
import { runCli } from './support/run-cli.js'

const MDOC_NAMESPACE = 'eu.europa.ec.eudi.pid.1'

// stderr holds the verifier line alone: no warning, no error.
const ONLY_VERIFIER_NOTE = /^verifier: x509_hash:\S+ \(x509_hash\): [^\n]+\n$/

describe.skipIf(!captureWalletUrl)('medusa-wallet present against capture-wallet', () => {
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

  // Receives a PID through the CLI and returns its credential id.
  async function receivePid(configuration: string): Promise<string> {
    const session = await createIssuanceSession({
      issuer_configuration_id: 'eu-pid-jwt-proof-only',
      credential_configuration_id: configuration,
      flow: 'pre_authorized_code',
    })
    const received = await runCli([...httpFlags, 'receive', session.deeplink], env)
    expect(received.code).toBe(0)
    const [credential] = JSON.parse(received.stdout) as Array<{ id: string }>
    if (!credential) throw new Error('receive stored no credential')
    return credential.id
  }

  async function expectValidated(sessionId: string) {
    const verified = await getPresentationSession(sessionId)
    expect(verified.status).toBe('presentation_validated')
    expect(verified.checks).toEqual({
      presentation_valid: true,
      vp_token_format_valid: true,
      nonce_verified: true,
      holder_binding_verified: true,
      dcql_query_matched: true,
      transaction_data_verified: null,
      errors: [],
    })
  }

  it('presents an SD-JWT PID with the default choice, and logs it as a verification', async () => {
    const credentialId = await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const session = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL })

    // What present would answer, without answering.
    const inspected = await runCli([...httpFlags, 'present', 'inspect', session.deeplink], env)
    expect(inspected.stderr).toMatch(ONLY_VERIFIER_NOTE)
    expect(inspected.code).toBe(0)
    expect(JSON.parse(inspected.stdout)).toMatchObject({
      responseMode: 'direct_post.jwt',
      requestDelivery: { type: 'by_reference', requestUriMethod: 'get' },
      matches: { 'pid-sd-jwt': [expect.objectContaining({ credentialId })] },
      unmatched: [],
    })

    const presented = await runCli([...httpFlags, 'present', session.deeplink], env)
    expect(presented.stderr).toMatch(ONLY_VERIFIER_NOTE)
    expect(presented.code).toBe(0)
    const result = JSON.parse(presented.stdout) as PresentationResult
    expect(result).toMatchObject({
      ok: true,
      presentedCredentialIds: [credentialId],
      verifierResponse: { status: 200 },
    })
    await expectValidated(session.session_id)

    // The result names the exchange that logged it.
    const shown = await runCli(['exchanges', 'show', result.exchangeId], env)
    expect(shown.code).toBe(0)
    const exchange = JSON.parse(shown.stdout) as Exchange
    expect(exchange).toMatchObject({
      kind: 'verification',
      status: 'succeeded',
      credentialIds: [credentialId],
      verification: {
        presentation: { vpToken: { 'pid-sd-jwt': [{ format: 'dc+sd-jwt' }] } },
        verifierResponse: { status: 200 },
      },
    })
    expect(exchange.steps.map(({ name }) => name)).toEqual(['request', 'presentation'])
  })

  it('presents an mdoc PID in clear, choosing the credential and the claims', async () => {
    const credentialId = await receivePid('urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof')
    const session = await createPresentationSession({ dcql_query: MDOC_PID_DCQL, response_mode: 'direct_post' })

    const presented = await runCli(
      [
        ...httpFlags,
        'present',
        session.deeplink,
        '--credential',
        `pid-mdoc=${credentialId}`,
        ...['given_name', 'family_name', 'birth_date'].flatMap((element) => [
          '--disclose',
          `pid-mdoc=${MDOC_NAMESPACE}/${element}`,
        ]),
      ],
      env,
    )
    expect(presented.stderr).toMatch(ONLY_VERIFIER_NOTE)
    expect(presented.code).toBe(0)
    expect(JSON.parse(presented.stdout)).toMatchObject({
      ok: true,
      presentedCredentialIds: [credentialId],
      choice: { credentials: { 'pid-mdoc': { credentialId } } },
    })
    await expectValidated(session.session_id)
  })

  it('declines with access_denied, which the verifier reads from the encrypted response', async () => {
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const session = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL })

    const declined = await runCli([...httpFlags, 'present', session.deeplink, '--decline'], env)
    expect(declined.stderr).toMatch(ONLY_VERIFIER_NOTE)
    expect(declined.code).toBe(0)
    const result = JSON.parse(declined.stdout) as DeclineResult
    expect(result).toMatchObject({ error: 'access_denied', verifierResponse: { status: 200 } })

    // capture-wallet records an error response as an invalid presentation, with the error it decrypted.
    const verified = await getPresentationSession(session.session_id)
    expect(verified.status).toBe('presentation_invalid')
    expect(verified.raw?.presentation_response_decrypted).toMatchObject({ error: 'access_denied' })

    const shown = JSON.parse((await runCli(['exchanges', 'show', result.exchangeId], env)).stdout) as Exchange
    expect(shown).toMatchObject({
      kind: 'verification',
      credentialIds: [],
      verification: { errorResponse: { error: 'access_denied', payload: { error: 'access_denied' } } },
    })
  })
})
