import { describe } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { describeIssuerCases, useNodeWallet } from './support/issuer-suite.js'

// The per-issuer suite over the authorization code flow; issuers-pre-authorized-code.e2e.test.ts runs the other flow.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describeIssuerCases('authorization_code', wallet)
})
