import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { generateKeyAttester } from './support/certificate.js'
import { attestationCases, receivesAndStores, useNodeWallet } from './support/issuer-suite.js'

// One configuration that requires a key attestation in the jwt proof and offers the attestation proof too.
const issuerCase = attestationCases.find(
  ({ configuration, flow }) =>
    flow === 'pre_authorized_code' && configuration.proof_types_supported?.jwt?.key_attestations_required !== undefined,
)

describe.skipIf(!captureWalletUrl)('capture-wallet issuers, keys attested by a supplied attester', () => {
  const attester = generateKeyAttester()
  const wallet = useNodeWallet({ keyAttester: async () => attester })

  it.each(['jwt', 'attestation'] as const)('accepts its key attestation with the %s proof type', async (proofType) => {
    if (!issuerCase) throw new Error('capture-wallet offers no configuration that requires a key attestation')

    const { exchange } = await receivesAndStores(wallet(), issuerCase, {}, { proofType })

    expect(exchange?.keyAttestations).toMatchObject([
      { proofType, attester: { type: 'supplied' }, signedBy: 'CN=Medusa supplied test attester' },
    ])
  })
})
