import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { nodePlatform } from '@medusa-wallet/node'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { openWallet, StrictModeError, type Wallet } from '../src/index.js'
import { captureWalletUrl, createIssuanceSession, getSession, getSessionEvents } from './support/capture-wallet.js'
import {
  allowInsecureHttp,
  DEFAULT_FEDERATION_TRUST_ANCHORS,
  negatives,
  refuses,
  representativeRows,
  useNodeWallet,
} from './support/issuer-suite.js'
import { TestIssuer } from './support/test-issuer.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('misbehaving issuer', () => {
    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      for (const scenario of negatives.filter((candidate) =>
        (candidate.formats as string[]).includes(representative.configuration.format),
      )) {
        it(`refuses ${scenario.name}`, () => refuses(wallet(), representative, scenario))
      }
    })
  })

  // capture-wallet answers the credential request with a credential medusa crafts: an SD-JWT VC whose issuer
  // signature is broken, bound to a key of the crafting issuer, not the one the wallet proved possession of.
  describe('credential that does not verify', () => {
    const representative = representativeRows.find(([, row]) => row.configuration.format === 'dc+sd-jwt')?.[1]
    let testIssuer: TestIssuer
    let injected: string
    beforeAll(async () => {
      testIssuer = await TestIssuer.create()
      const [jwt = '', ...disclosures] = (await testIssuer.sdJwtVc()).split('~')
      const last = jwt.at(-2) === 'A' ? 'B' : 'A'
      injected = [`${jwt.slice(0, -2)}${last}${jwt.at(-1)}`, ...disclosures].join('~')
    })
    afterAll(async () => {
      await testIssuer?.close()
    })

    async function receiveInjected(holder: Wallet) {
      const session = await createIssuanceSession({
        issuer_configuration_id: representative?.issuerId ?? '',
        credential_configuration_id: representative?.configurationId ?? '',
        flow: 'pre_authorized_code',
        issuance_response_scenario: { credential: { extra_parameters: { credentials: [{ credential: injected }] } } },
      })
      const outcome = await holder.issuance
        .receivePreAuthorized(await holder.issuance.resolveOffer(session.deeplink))
        .then(
          (credentials) => ({ credentials, error: undefined }),
          (error: unknown) => ({ credentials: [], error }),
        )
      const events = await getSessionEvents(session.session_id)
      expect(events.map((event) => event.type)).toContain('issuance_response_scenario_applied')
      return { ...outcome, sessionId: session.session_id }
    }

    const codes = (findings: ReadonlyArray<{ code: string }> | undefined) => findings?.map(({ code }) => code)

    it.skipIf(!representative)('keeps it, unverified, with a finding per rule it breaks', async () => {
      const { credentials, error } = await receiveInjected(wallet())

      expect(error).toBeUndefined()
      const [credential] = credentials
      expect(credential).toMatchObject({
        verification: 'failed',
        verificationReport: { verified: false, keyHeld: false },
      })
      expect(codes(credential?.verificationReport?.findings)).toEqual([
        'issuance.credential.signature_invalid',
        'issuance.credential.key_not_held',
      ])
      expect(await wallet().credentials.list()).toEqual(credentials)
      const [exchange] = await wallet().exchanges.list()
      expect(exchange).toMatchObject({ status: 'succeeded', credentialIds: [credential?.id] })
      expect(codes(exchange?.findings)).toEqual(
        expect.arrayContaining(['issuance.credential.signature_invalid', 'issuance.credential.key_not_held']),
      )
    })

    it.skipIf(!representative)('refuses it in strict mode for issuance, storing nothing', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-'))
      const holder = await openWallet({
        platform: nodePlatform({ path: join(dir, 'wallet.db') }),
        allowInsecureHttp,
        federationTrustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS,
        strict: { enabled: true, areas: ['issuance'] },
      })
      try {
        const { error, sessionId } = await receiveInjected(holder)

        expect(error).toBeInstanceOf(StrictModeError)
        expect(codes((error as StrictModeError).findings)).toEqual([
          'issuance.credential.signature_invalid',
          'issuance.credential.key_not_held',
        ])
        expect(await holder.credentials.list()).toEqual([])
        const [exchange] = await holder.exchanges.list()
        expect(exchange).toMatchObject({ status: 'failed', credentialIds: [] })
        // The issuer hears credential_failure, when it handed out a notification_id.
        const notifications = (await getSession(sessionId)).notifications ?? []
        for (const { received } of notifications)
          expect(received.map(({ event }) => event)).toEqual(['credential_failure'])
      } finally {
        await holder.close()
        await rm(dir, { recursive: true, force: true })
      }
    })
  })
})
