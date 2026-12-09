import { describe } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { describeSessionVariants, useNodeWallet } from './support/issuer-suite.js'

// Session options on the mdoc representative; issuers-session-options-sd-jwt.e2e.test.ts runs the SD-JWT VC one.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('session options', () => {
    describeSessionVariants('mso_mdoc', wallet)
  })
})
