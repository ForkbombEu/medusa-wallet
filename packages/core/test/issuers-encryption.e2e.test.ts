import { describe, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { receivesEncrypted, representativeRows, useNodeWallet } from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  // capture-wallet's issuers advertise credential request and response encryption, optional: medusa encrypts on demand.
  describe('encryption', () => {
    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      for (const flow of ['pre_authorized_code', 'authorization_code'] as const) {
        it(`encrypts the credential request and response via ${flow}`, () =>
          receivesEncrypted(wallet(), { ...representative, flow }))
      }
    })
  })
})
