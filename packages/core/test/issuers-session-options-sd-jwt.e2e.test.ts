import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { describeSessionVariants, representatives, useNodeWallet } from './support/issuer-suite.js'

// Session options on the SD-JWT VC representative; issuers-session-options-mdoc.e2e.test.ts runs the mdoc one.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('session options', () => {
    it('has a representative configuration for each format', () => {
      expect(representatives.map((representative) => representative.configuration.format)).toEqual([
        'dc+sd-jwt',
        'mso_mdoc',
      ])
    })

    describeSessionVariants('dc+sd-jwt', wallet)
  })
})
