import { describe, it } from 'vitest'
import { captureWalletUrl } from './support/capture-wallet.js'
import { negatives, refuses, representativeRows, useNodeWallet } from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  const wallet = useNodeWallet()

  describe('misbehaving issuer', () => {
    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      for (const scenario of negatives.filter((candidate) =>
        (candidate.formats as string[]).includes(representative.configuration.format),
      )) {
        it(`refuses ${scenario.name}`, () => refuses(wallet(), representative, scenario))
      }
    })
  })
})
