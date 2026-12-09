import { describe, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { receivesByIdentifier, representativeRows, useNodeWallet } from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  // capture-wallet grants credential_identifiers when the wallet sends authorization_details (at PAR or the token endpoint).
  describe('credential identifiers', () => {
    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      for (const flow of ['pre_authorized_code', 'authorization_code'] as const) {
        it(`sends authorization_details and requests the credential_identifier via ${flow}`, () =>
          receivesByIdentifier(wallet(), { ...representative, flow }))
      }
    })
  })
})
