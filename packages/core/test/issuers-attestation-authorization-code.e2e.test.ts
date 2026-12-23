import { describe } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { describeAttestationCases, useNodeWallet } from './support/issuer-suite.js'

// The attestation proof type over the authorization code flow; issuers-attestation-pre-authorized-code.e2e.test.ts runs
// the other flow.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('attestation proof type', () => {
    describeAttestationCases('authorization_code', wallet)
  })
})
