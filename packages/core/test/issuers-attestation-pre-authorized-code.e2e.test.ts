import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { attestationCases, describeAttestationCases, useNodeWallet } from './support/issuer-suite.js'

// The attestation proof type over the pre-authorized code flow; issuers-attestation-authorization-code.e2e.test.ts runs
// the other flow.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('attestation proof type', () => {
    it('is offered by at least one combination', () => {
      expect(attestationCases).not.toEqual([])
    })

    describeAttestationCases('pre_authorized_code', wallet)
  })
})
