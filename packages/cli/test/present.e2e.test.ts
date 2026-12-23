import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DeclineResult, Exchange, PresentationResult } from '@medusa-wallet/core'
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  captureWalletUrl,
  createIssuanceSession,
  createPresentationSession,
  fcafScenariosDisabled,
  getPresentationSession,
  MDOC_PID_DCQL,
  SD_JWT_PID_DCQL,
  walletError,
} from '../../core/test/support/capture-wallet.js'
import { selfSignedCertificate } from './support/certificate.js'
import { runCliE2e as runCli } from './support/run-cli-e2e.js'

const MDOC_NAMESPACE = 'eu.europa.ec.eudi.pid.1'

// No verifier trust anchors are configured, so the chain of every x509_hash request cannot be validated: an error
// (OpenID4VP 1.0 §5.9.3), the one finding capture-wallet's well-formed requests carry.
const UNANCHORED =
  'error: trust: the x5c of the request was not checked against verifier trust anchors: none configured, so its trust chain cannot be validated [trust.verifier.anchors_not_configured] (OpenID4VP 1.0 §5.9.3)'
const UNANCHORED_LINE = UNANCHORED.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
// An encrypted answer to capture-wallet: the verifier line and the unanchored chain, then the HAIP 1.0 report, every
// rule that applies met: 13 for a presentation, 12 for an Error Response, which leaves out holder binding, 11 for the
// request alone, which leaves out the response's encryption too.
const verifierNoteHaipMet = (rules: number) =>
  new RegExp(
    `^verifier: x509_hash:\\S+ \\(x509_hash\\): [^\\n]+\\n${UNANCHORED_LINE}\\nprofile: HAIP 1\\.0: met \\(${rules}/${rules}\\)\\n$`,
  )

describe.skipIf(!captureWalletUrl)('medusa-wallet present against capture-wallet', () => {
  let dir: string
  let env: Record<string, string>
  const httpFlags = captureWalletUrl?.startsWith('http://') ? ['--insecure-http'] : []
  // Why capture-wallet's test-only (FCAF) verifier scenarios cannot run, or undefined when they can.
  let fcafDisabled: string | undefined

  beforeAll(async () => {
    fcafDisabled = await fcafScenariosDisabled()
  })

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-e2e-'))
    env = { MEDUSA_WALLET_DIR: dir }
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
    expect(inspected.stderr).toMatch(verifierNoteHaipMet(11))
    expect(inspected.code).toBe(0)
    expect(JSON.parse(inspected.stdout)).toMatchObject({
      responseMode: 'direct_post.jwt',
      requestDelivery: { type: 'by_reference', requestUriMethod: 'get' },
      matches: { 'pid-sd-jwt': [expect.objectContaining({ credentialId })] },
      unmatched: [],
    })

    const presented = await runCli([...httpFlags, 'present', session.deeplink], env)
    expect(presented.stderr).toMatch(verifierNoteHaipMet(13))
    expect(presented.code).toBe(0)
    const result = JSON.parse(presented.stdout) as PresentationResult
    expect(result).toMatchObject({
      ok: true,
      presentedCredentialIds: [credentialId],
      verifierResponse: { status: 200 },
      profiles: {
        haip: { met: true, items: expect.arrayContaining([expect.objectContaining({ rule: 'response_mode' })]) },
      },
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

  it('presents over request_uri_method=post, saying what it sent, and leaves out the wallet_nonce when configured', async () => {
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const session = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL, request_uri_method: 'post' })

    const presented = await runCli([...httpFlags, 'present', session.deeplink], env)
    expect(presented.code).toBe(0)
    expect(presented.stderr).toMatch(
      /\nrequest_uri POST: wallet_metadata \(encryption key medusa-request-[^)]+\), wallet_nonce \S+; Request Object [^;]+; wallet_nonce came back\n/,
    )
    await expectValidated(session.session_id)

    // A config that leaves the nonce out: nothing to check, an info finding, which the default level hides.
    const config = join(dir, 'config.json')
    await writeFile(config, JSON.stringify({ presentation: { requestUriPost: { walletNonce: false } } }))
    const second = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL, request_uri_method: 'post' })
    const inspected = await runCli([...httpFlags, 'present', 'inspect', second.deeplink], env)
    expect(inspected.code).toBe(0)
    expect(inspected.stderr).toContain(`config: ${config}\n`)
    expect(inspected.stderr).toMatch(/no wallet_nonce; Request Object [^;]+; wallet_nonce not sent\n/)
    const request = JSON.parse(inspected.stdout) as { requestDelivery: { post: { sent: Record<string, unknown> } } }
    expect(Object.keys(request.requestDelivery.post.sent)).toEqual(['walletMetadata'])
  })

  it('presents two SD-JWT PIDs for a multiple query, the option and the claim set picked with flags', async () => {
    const first = await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const second = await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const [sdJwt] = SD_JWT_PID_DCQL.credentials
    const [mdoc] = MDOC_PID_DCQL.credentials
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [
          {
            ...sdJwt,
            multiple: true,
            claims: [
              { id: 'given', path: ['given_name'] },
              { id: 'family', path: ['family_name'] },
              { id: 'birth', path: ['birthdate'] },
            ],
            claim_sets: [
              ['given', 'family'],
              ['given', 'birth'],
            ],
          },
          mdoc,
        ],
        credential_sets: [{ options: [['pid-mdoc'], ['pid-sd-jwt']] }],
      },
    })

    const inspected = await runCli([...httpFlags, 'present', 'inspect', session.deeplink], env)
    expect(inspected.code).toBe(0)
    expect(inspected.stderr).toContain('option 0: pid-mdoc, no credential  --credential-set 0=0')
    expect(inspected.stderr).toContain('option 1: pid-sd-jwt (default)  --credential-set 0=1')
    expect(inspected.stderr).toContain('--claim-set pid-sd-jwt=1')

    const presented = await runCli(
      [
        ...httpFlags,
        'present',
        session.deeplink,
        '--credential-set',
        '0=1',
        '--credential',
        `pid-sd-jwt=${first}`,
        '--credential',
        `pid-sd-jwt=${second}`,
        '--claim-set',
        'pid-sd-jwt=1',
      ],
      env,
    )
    expect(presented.code).toBe(0)
    const result = JSON.parse(presented.stdout) as PresentationResult
    expect(result.presentedCredentialIds).toEqual([first, second])
    await expectValidated(session.session_id)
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
    // In clear, the answer breaks one of HAIP 1.0's rules, its encryption rules left out: a warning, and nothing else
    // but the unanchored chain.
    const [verifierLine, ...found] = presented.stderr.trimEnd().split('\n')
    expect(verifierLine).toMatch(/^verifier: x509_hash:\S+ \(x509_hash\): /)
    expect(found).toEqual([
      UNANCHORED,
      expect.stringMatching(
        /^warning: presentation: HAIP 1\.0: response_mode direct_post, .+ \[haip\.response_mode\] /,
      ),
      'profile: HAIP 1.0: not met (9/10): response_mode',
    ])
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
    expect(declined.stderr).toMatch(verifierNoteHaipMet(12))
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
  it('presents to a request whose signature does not verify, reporting it, and refuses it in strict mode for trust', async (context) => {
    context.skip(fcafDisabled !== undefined, fcafDisabled)
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const session = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      request_behavior: { signature: 'corrupt' },
    })

    const presented = await runCli([...httpFlags, 'present', session.deeplink], env)

    expect(presented.code).toBe(0)
    expect(presented.stderr).toMatch(
      new RegExp(
        `^verifier: x509_hash:\\S+ \\(x509_hash\\): invalid: [^\\n]+\\nerror: trust: [^\\n]*\\[trust\\.verifier\\.signature_invalid\\] \\(RFC 9101 §6\\.2\\)\\n${UNANCHORED_LINE}\\nprofile: HAIP 1\\.0: met \\(\\d+/\\d+\\)\\n$`,
      ),
    )
    expect(JSON.parse(presented.stdout)).toMatchObject({ ok: true })
    await expectValidated(session.session_id)

    // `--strict` turns strict mode on; the areas it covers come from the config only.
    await writeFile(join(dir, 'config.json'), JSON.stringify({ strict: { enabled: false, areas: ['trust'] } }))
    const strict = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      request_behavior: { signature: 'corrupt' },
    })

    const refused = await runCli([...httpFlags, '--strict', 'present', strict.deeplink, '--notify-verifier'], env)

    expect(refused.code).toBe(1)
    expect(refused.stdout).toBe('')
    const [config, profile, line, finding, unanchored, ...detail] = refused.stderr.split('\n')
    expect(config).toBe(`config: ${join(dir, 'config.json')}`)
    // The refusal was told to the verifier, so its HAIP 1.0 report comes before the error.
    expect(profile).toBe('profile: HAIP 1.0: met (12/12)')
    const exchangeId = line?.match(
      /^error: StrictModeError \[invalid_request_object\]: Strict mode \(trust\) refuses it: .*\[trust\.verifier\.signature_invalid\]; .*\[trust\.verifier\.anchors_not_configured\] \(exchanges show ([\w-]+)\)$/,
    )?.[1]
    expect(exchangeId).toBeDefined()
    expect(finding).toMatch(/^error: trust: .*\[trust\.verifier\.signature_invalid\] \(RFC 9101 §6\.2\)$/)
    expect(unanchored).toBe(UNANCHORED)

    // The verifier reads the Error Response and records `invalid_request_object`.
    const shown = JSON.parse((await runCli(['exchanges', 'show', exchangeId as string], env)).stdout) as Exchange
    const payload = shown.verification?.errorResponse?.payload
    expect(payload).toMatchObject({ error: 'invalid_request_object' })
    expect(JSON.parse(detail.join('\n'))).toMatchObject({
      errorCode: 'invalid_request_object',
      sentErrorResponse: { error: 'invalid_request_object', verifierResponse: { status: 200 } },
    })
    const recorded = await getPresentationSession(strict.session_id)
    expect(recorded.status).toBe('presentation_invalid')
    expect(recorded.raw?.presentation_response).toBeDefined()
    expect(walletError(recorded)).toBe('invalid_request_object')
  })

  it('reports a chain the configured verifier anchors do not reach as an error, refused in strict mode for trust', async () => {
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    // An anchor that vouches for no capture-wallet certificate: its chain no longer goes unchecked, it reaches no anchor.
    const config = join(dir, 'config.json')
    await writeFile(
      config,
      JSON.stringify({
        strict: { enabled: false, areas: ['trust'] },
        verifier: { trustAnchors: [selfSignedCertificate('medusa CLI unrelated verifier anchor')] },
      }),
    )
    const unreached =
      /^error: trust: the x5c of the request: the chain ends at [^\n]+, which is neither in the x5c nor a verifier trust anchor \[trust\.verifier\.x5c_chain_incomplete\] \(OpenID4VP 1\.0 §5\.9\.3\)$/
    const session = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL })

    const inspected = await runCli([...httpFlags, 'present', 'inspect', session.deeplink], env)

    expect(inspected.code).toBe(0)
    const [configLine, verifierLine, finding, ...rest] = inspected.stderr.trimEnd().split('\n')
    expect(configLine).toBe(`config: ${config}`)
    expect(verifierLine).toMatch(/^verifier: x509_hash:\S+ \(x509_hash\): not trusted: the chain ends at /)
    expect(finding).toMatch(unreached)
    expect(rest).toEqual(['profile: HAIP 1.0: met (11/11)'])

    const strict = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL })

    const refused = await runCli([...httpFlags, '--strict', 'present', strict.deeplink, '--notify-verifier'], env)

    expect(refused.code).toBe(1)
    expect(refused.stdout).toBe('')
    const [, profile, line, refusedFinding, ...detail] = refused.stderr.split('\n')
    expect(profile).toBe('profile: HAIP 1.0: met (12/12)')
    expect(line).toMatch(
      /^error: StrictModeError \[invalid_request\]: Strict mode \(trust\) refuses it: .*\[trust\.verifier\.x5c_chain_incomplete\] \(exchanges show [\w-]+\)$/,
    )
    expect(refusedFinding).toMatch(unreached)
    expect(JSON.parse(detail.join('\n'))).toMatchObject({
      errorCode: 'invalid_request',
      sentErrorResponse: { error: 'invalid_request', verifierResponse: { status: 200 } },
    })
    expect(walletError(await getPresentationSession(strict.session_id))).toBe('invalid_request')
  })

  it("presents a request whose client_id is not the Request Object's under the signed one, reporting it", async (context) => {
    context.skip(fcafDisabled !== undefined, fcafDisabled)
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const session = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      request_mutation: { outer_request: { set: { '/client_id': `x509_hash:${'A'.repeat(43)}` } } },
    })

    const presented = await runCli([...httpFlags, 'present', session.deeplink], env)

    expect(presented.code).toBe(0)
    // The verifier line names the Request Object's client_id, the one capture-wallet generated, which validates; with no
    // verifier trust anchors configured, its chain is an error as well.
    const [verifierLine, mismatch, unanchored, profile, ...rest] = presented.stderr.split('\n')
    expect(verifierLine).toMatch(/^verifier: x509_hash:(?!A{43})\S+ \(x509_hash\): /)
    expect(mismatch).toMatch(
      /^error: presentation: the request's client_id "x509_hash:A{43}" is not the Request Object's .*\[vp\.request\.client_id_mismatch\] \(OpenID4VP 1\.0 §5, RFC 9101 §5\)$/,
    )
    expect(unanchored).toBe(UNANCHORED)
    expect(profile).toMatch(/^profile: HAIP 1\.0: met \(\d+\/\d+\)$/)
    expect(rest).toEqual([''])
    expect(JSON.parse(presented.stdout)).toMatchObject({ ok: true })
    await expectValidated(session.session_id)
  })

  it('prints what a request was found with before its resolution failed, then the failure', async () => {
    const session = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      transaction_data: [{ type: 'medusa_e2e_payment', credential_ids: ['no-such-query'] }],
    })

    const inspected = await runCli([...httpFlags, 'present', 'inspect', session.deeplink], env)

    expect(inspected.code).toBe(1)
    expect(inspected.stdout).toBe('')
    const [found, profile, line] = inspected.stderr.split('\n')
    // The unanchored chain was found before transaction_data naming no query failed the resolution.
    expect(found).toBe(UNANCHORED)
    // The request follows HAIP 1.0's rules, as far as they were checked before it failed: not its key's reuse.
    expect(profile).toBe('profile: HAIP 1.0: met (10/10)')
    expect(line).toMatch(
      /^error: PresentationRequestError \[invalid_transaction_data\]: .*no-such-query \(exchanges show [\w-]+\)$/,
    )
  })

  it('refuses in strict mode a request with an error finding, and tells the verifier with --notify-verifier', async (context) => {
    context.skip(fcafDisabled !== undefined, fcafDisabled)
    // `--strict` turns strict mode on; the areas it covers come from the config only.
    await writeFile(join(dir, 'config.json'), JSON.stringify({ strict: { enabled: false, areas: ['presentation'] } }))
    const session = await createPresentationSession({
      dcql_query: SD_JWT_PID_DCQL,
      request_mutation: { request_object: { set: { '/aud': 'https://verifier.invalid' } } },
    })

    const presented = await runCli([...httpFlags, '--strict', 'present', session.deeplink, '--notify-verifier'], env)

    expect(presented.code).toBe(1)
    expect(presented.stdout).toBe('')
    const [config, profile, line, finding, ...detail] = presented.stderr.split('\n')
    expect(config).toBe(`config: ${join(dir, 'config.json')}`)
    // The refusal was told to the verifier, so the exchange has its HAIP 1.0 report, printed before the error: an Error
    // Response, so no holder binding, and no redirect_uri answered.
    expect(profile).toBe('profile: HAIP 1.0: met (12/12)')
    expect(line).toMatch(
      /^error: StrictModeError \[invalid_request_object\]: Strict mode \(presentation\) refuses it: .*\[vp\.request_object\.aud_mismatch\] \(exchanges show [\w-]+\)$/,
    )
    expect(finding).toMatch(/^error: presentation: .*\[vp\.request_object\.aud_mismatch\] \(OpenID4VP 1\.0 §5\.8\)$/)
    expect(JSON.parse(detail.join('\n'))).toMatchObject({
      errorCode: 'invalid_request_object',
      sentErrorResponse: { error: 'invalid_request_object', verifierResponse: { status: 200 } },
    })
    expect(walletError(await getPresentationSession(session.session_id))).toBe('invalid_request_object')
  })

  it("presents a verifier_attestation request in strict mode for trust, its attester's keys in the config", async () => {
    await receivePid('urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof')
    const options = {
      dcql_query: SD_JWT_PID_DCQL,
      response_mode: 'direct_post.jwt',
      request_delivery: 'by_reference',
      client_id_scheme: 'verifier_attestation',
    } as const
    // The attester's iss, read from an attestation: capture-wallet publishes its keys at <iss>/jwks.json.
    const probe = await createPresentationSession(options)
    const inspected = await runCli([...httpFlags, 'present', 'inspect', probe.deeplink], env)
    expect(inspected.code).toBe(0)
    const iss = (JSON.parse(inspected.stdout) as { verifier: { signer: { attestation: { iss: string } } } }).verifier
      .signer.attestation.iss
    // No attester configured: medusa fetches the attester's own key, which verifies the attestation, never trusted.
    expect(inspected.stderr).toContain(
      `(verifier_attestation, attested by ${iss}, key credimi-fake-verifier-attestation-issuer-key fetched from ${iss}/jwks.json): not trusted: `,
    )
    expect(inspected.stderr).toMatch(/^warning: trust: .*\[trust\.verifier_attestation\.key_from_attester\]/m)
    expect(inspected.stderr).toMatch(/^error: trust: .*\[trust\.verifier_attestation\.issuer_untrusted\]/m)
    const jwks = await (await fetch(`${iss}/jwks.json`)).json()
    const config = join(dir, 'config.json')
    await writeFile(
      config,
      JSON.stringify({
        verifier: { trustAnchors: [], attesters: [{ issuer: iss, jwks }] },
        strict: { enabled: false, areas: ['trust'] },
      }),
    )
    const session = await createPresentationSession(options)

    const presented = await runCli([...httpFlags, '--strict', 'present', session.deeplink], env)

    expect(presented.code).toBe(0)
    const [configLine, verifierLine] = presented.stderr.split('\n')
    expect(configLine).toBe(`config: ${config}`)
    expect(verifierLine).toMatch(/^verifier: verifier_attestation:\S+ \(verifier_attestation, attested by /)
    expect(verifierLine).toContain(
      `attested by ${iss}, key credimi-fake-verifier-attestation-issuer-key configured): trusted via ${iss}`,
    )
    expect(JSON.parse(presented.stdout)).toMatchObject({ ok: true })
    await expectValidated(session.session_id)
  })
})
