import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { attestationCases, receivesAndStores, useNodeWallet } from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('attestation proof type', () => {
    it('is offered by at least one combination', () => {
      expect(attestationCases).not.toEqual([])
    })

    for (const issuerCase of attestationCases) {
      it(`${issuerCase.issuerId} ${issuerCase.configurationId} via ${issuerCase.flow}`, () =>
        receivesAndStores(wallet(), issuerCase, {}, { proofType: 'attestation' }))
    }
  })
})
