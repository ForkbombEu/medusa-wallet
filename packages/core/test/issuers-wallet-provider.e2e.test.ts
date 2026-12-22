import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { cases, receivesAndStores, useNodeWallet } from './support/issuer-suite.js'

// The EUDI reference wallet provider, the frontends' default. The only e2e file that depends on it: every other one,
// the CLI's and the web's included, uses medusa's own attester.
const EUDI_WALLET_PROVIDER = 'https://wallet-provider.eudiw.dev/key-attestation/jwk-set'

// One configuration that requires a key attestation in the jwt proof and offers the attestation proof too.
const issuerCase = cases.find(
  ({ configuration, flow, skipReason }) =>
    !skipReason &&
    flow === 'pre_authorized_code' &&
    configuration.proof_types_supported?.jwt?.key_attestations_required !== undefined &&
    configuration.proof_types_supported.attestation !== undefined,
)

describe.skipIf(!captureWalletUrl)('capture-wallet issuers, keys attested by the EUDI wallet provider', () => {
  const wallet = useNodeWallet({ walletProviderUrl: EUDI_WALLET_PROVIDER })

  it.each(['jwt', 'attestation'] as const)('accepts its key attestation with the %s proof type', async (proofType) => {
    if (!issuerCase) throw new Error('capture-wallet offers no configuration that requires a key attestation')

    const { exchange } = await receivesAndStores(wallet(), issuerCase, {}, { proofType })

    expect(exchange?.keyAttestations).toEqual([
      {
        credentialConfigurationId: issuerCase.configurationId,
        proofType,
        attester: { type: 'wallet_provider', url: EUDI_WALLET_PROVIDER },
        signedBy: expect.stringContaining('Wallet Provider'),
        keyStorage: ['iso_18045_high'],
        userAuthentication: ['iso_18045_high'],
      },
    ])
    // What the real provider is found with (2026-12-22): nothing. Its signature verifies, its leaf is issued by a CA
    // left out of x5c, its key_storage_status is VALID. capture-wallet requires no level, so none was compared.
    expect(exchange?.findings.filter(({ code }) => code.startsWith('vci.key_attestation.'))).toEqual([])
    const step = exchange?.steps.find(({ name }) => name === 'issuance')
    const asked = step?.messages.find(({ request }) => request.url === EUDI_WALLET_PROVIDER)
    expect(asked?.response?.status).toBe(200)
    // The status list its key_storage_status points at was asked for too.
    const list = step?.messages.find(({ request }) => request.headers.accept === 'application/statuslist+jwt')
    expect(list?.response?.status).toBe(200)
    // The holder's public key, and the c_nonce for an attestation proof: nothing else goes to the provider.
    expect(JSON.parse(asked?.request.body ?? '')).toEqual({
      jwkSet: {
        keys: [{ kty: 'EC', crv: 'P-256', x: expect.any(String), y: expect.any(String), kid: expect.any(String) }],
      },
      ...(proofType === 'attestation' && { nonce: expect.any(String) }),
    })
  })
})
