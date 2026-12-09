import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, it } from 'vitest'
import { openWallet, type Wallet } from '../src/index.js'
import { captureWalletUrl } from './support/capture-wallet.js'
import {
  allowInsecureHttp,
  DEFAULT_FEDERATION_TRUST_ANCHORS,
  deletesAndNotifies,
  receivesAndStores,
  receivesEncrypted,
  representativeRows,
} from './support/issuer-suite.js'

describe.skipIf(!captureWalletUrl)('capture-wallet issuers', () => {
  // The browser platform has no proxy here: Node has no CORS, so requests go direct.
  describe('browser platform', () => {
    let browserWallet: Wallet

    beforeEach(async () => {
      browserWallet = await openWallet({
        platform: browserPlatform({ indexedDB: new IDBFactory() }),
        allowInsecureHttp,
        federationTrustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS,
      })
    })
    afterEach(async () => {
      await browserWallet.close()
    })

    describe.each(representativeRows)('%s', (_configurationId, representative) => {
      it('receives and stores the credential', () => receivesAndStores(browserWallet, representative))
      it('tells the issuer when the credential is deleted, if asked to', () =>
        deletesAndNotifies(browserWallet, representative))
      it('receives it encrypted', () => receivesEncrypted(browserWallet, representative))
    })
  })
})
