import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { nodePlatform } from '@medusa-wallet/node'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  buildPresentationChoice,
  type Credential,
  NoMatchingCredentialError,
  openWallet,
  PresentationRequestError,
  type Wallet,
} from '../src/index.js'
import {
  captureWalletUrl,
  createIssuanceSession,
  createPresentationSession,
  getPresentationSession,
  MDOC_PID_DCQL,
  type PresentationSession,
  SD_JWT_PID_DCQL,
} from './support/capture-wallet.js'
import { retryUpstream } from './support/upstream.js'

/*
 * DCQL beyond one credential per query against capture-wallet's verifier, each case a session with a dcql_query of
 * its own (OpenID4VP 1.0 §6): `multiple`, an option of `credential_sets`, a `claim_sets` pick, `values` that do not
 * match, an `etsi_tl` trusted authority and a `doctype_value` given as an array. One wallet for the file, one
 * presentation at a time.
 */

const ISSUER = 'eu-pid-jwt-proof-only'
const SD_JWT = 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof'
const MDOC = 'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof'
const [sdJwtQuery] = SD_JWT_PID_DCQL.credentials
const [mdocQuery] = MDOC_PID_DCQL.credentials

const validated = (session: PresentationSession) => {
  expect(session.status).toBe('presentation_validated')
  expect(session.checks).toMatchObject({ presentation_valid: true, dcql_query_matched: true, errors: [] })
}

describe.skipIf(!captureWalletUrl)('capture-wallet verifier, DCQL', () => {
  let dir: string
  let wallet: Wallet
  const sdJwts: Credential[] = []
  let mdoc: Credential

  // For the hook below, which Vitest does not retry. A failed attempt stores nothing.
  async function receive(configuration: string): Promise<Credential> {
    const [credential] = await retryUpstream(`receiving ${configuration}`, async () => {
      const session = await createIssuanceSession({
        issuer_configuration_id: ISSUER,
        credential_configuration_id: configuration,
        flow: 'pre_authorized_code',
      })
      return wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(session.deeplink))
    })
    if (!credential) throw new Error(`${ISSUER} issued no ${configuration}`)
    return credential
  }

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-dcql-'))
    wallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'wallet.db') }),
      allowInsecureHttp: captureWalletUrl?.startsWith('http://') ?? false,
    })
    sdJwts.push(await receive(SD_JWT), await receive(SD_JWT))
    mdoc = await receive(MDOC)
  }, 180_000)
  afterAll(async () => {
    await wallet?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('presents two credentials for a query with multiple: true', async () => {
    const session = await createPresentationSession({
      dcql_query: { credentials: [{ ...sdJwtQuery, multiple: true }] },
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    const ids = sdJwts.map(({ id }) => id)
    const choice = buildPresentationChoice(request, { credentials: { 'pid-sd-jwt': ids } })

    const result = await wallet.presentation.present(request, { choice })

    expect(result.presentedCredentialIds.sort()).toEqual([...ids].sort())
    const exchange = await wallet.exchanges.get(result.exchangeId)
    expect(exchange?.verification?.presentation?.vpToken?.['pid-sd-jwt']).toHaveLength(2)
    validated(await getPresentationSession(session.session_id))
  })

  it('answers the option of credential_sets the user picks, not the first one', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [sdJwtQuery, mdocQuery],
        credential_sets: [{ options: [['pid-mdoc'], ['pid-sd-jwt']] }],
      },
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    expect(request.credentialSets?.[0]?.satisfiable).toEqual([true, true])

    const result = await wallet.presentation.present(request, {
      choice: buildPresentationChoice(request, { credentialSets: { 0: 1 } }),
    })

    expect(Object.keys(result.choice.credentials)).toEqual(['pid-sd-jwt'])
    expect(result.presentedCredentialIds).not.toContain(mdoc.id)
    validated(await getPresentationSession(session.session_id))
  })

  it('discloses the claim set the user picks', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [
          {
            ...sdJwtQuery,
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
        ],
      },
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    expect(request.matches['pid-sd-jwt']?.[0]?.claimSets?.map(({ index }) => index)).toEqual([0, 1])

    const result = await wallet.presentation.present(request, {
      choice: buildPresentationChoice(request, { claimSets: { 'pid-sd-jwt': 1 } }),
    })

    const exchange = await wallet.exchanges.get(result.exchangeId)
    const [presentation] = exchange?.verification?.presentation?.vpToken?.['pid-sd-jwt'] ?? []
    const names = presentation?.format === 'dc+sd-jwt' ? presentation.disclosures.map(({ name }) => name) : []
    expect(names).toContain('birthdate')
    expect(names).not.toContain('family_name')
    validated(await getPresentationSession(session.session_id))
  })

  it('answers values that do not match as a decline: access_denied, no description', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [{ ...sdJwtQuery, claims: [{ path: ['given_name'], values: ['Nobody-medusa-e2e'] }] }],
      },
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)
    expect(request.findings.map(({ code }) => code)).toContain('vp.dcql.values_requested')
    expect(request.matches['pid-sd-jwt']).toEqual([])

    const error = await wallet.presentation
      .present(request, { notifyVerifier: true })
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(NoMatchingCredentialError)
    expect((error as NoMatchingCredentialError).sentErrorResponse).toMatchObject({ error: 'access_denied' })
    const recorded = await getPresentationSession(session.session_id)
    const sent = recorded.raw?.presentation_response_decrypted as Record<string, unknown> | undefined
    expect(sent).toMatchObject({ error: 'access_denied' })
    expect(sent?.error_description).toBeUndefined()
  })

  it('keeps a credential an etsi_tl trusted authority might accept, and reports it as not checked', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [
          { ...sdJwtQuery, trusted_authorities: [{ type: 'etsi_tl', values: ['https://tl.medusa.test/list.xml'] }] },
        ],
      },
    })
    const request = await wallet.presentation.resolveRequest(session.deeplink)

    expect(request.matches['pid-sd-jwt']?.length).toBeGreaterThan(0)
    expect(request.findings.map(({ code }) => code)).toContain('vp.dcql.trusted_authority_not_checked')
    await wallet.presentation.decline(request)
  })

  it('reports a doctype_value given as an array as the rule it breaks, beside what it found before', async () => {
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [{ ...mdocQuery, meta: { doctype_value: ['eu.europa.ec.eudi.pid.1'] } }],
      },
      // Signed under an x5c chain the wallet, which has no verifier trust anchors, cannot validate.
      client_id_scheme: 'x509_hash',
    })

    const error = await wallet.presentation.resolveRequest(session.deeplink).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(PresentationRequestError)
    expect((error as PresentationRequestError).message).toMatch(/Appendix B.2.3/)
    const exchange = await wallet.exchanges.get((error as PresentationRequestError).exchangeId ?? '')
    expect(exchange?.findings).toContainEqual(
      expect.objectContaining({ code: 'vp.dcql.doctype_value_not_string', severity: 'error' }),
    )
    // The failure keeps what the request was found with before it: the error carries every finding of the exchange.
    const refused = error as PresentationRequestError
    expect(refused.findings).toEqual(exchange?.findings)
    expect(refused.findings).toContainEqual(
      expect.objectContaining({ code: 'trust.verifier.anchors_not_configured', severity: 'error', area: 'trust' }),
    )
  })
})
