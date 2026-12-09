import { describe, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { deletesAndNotifies, representativeRows, useNodeWallet } from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  // capture-wallet's access tokens live 10 minutes and come with no refresh token: delete right after receiving.
  describe('deleting a received credential', () => {
    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      it('tells the issuer only if asked to, and keeps the log of it', () =>
        deletesAndNotifies(wallet(), representative))
    })
  })
})
