import { describe, expect, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { cases, describeIssuerCases, useNodeWallet } from './support/issuer-suite.js'

// The per-issuer suite over the pre-authorized code flow; issuers-authorization-code.e2e.test.ts runs the other flow.
describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  it('publishes at least one combination medusa can run', () => {
    expect(cases.filter((issuerCase) => !issuerCase.skipReason)).not.toEqual([])
  })

  describeIssuerCases('pre_authorized_code', wallet)
})
