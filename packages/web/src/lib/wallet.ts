import { browserPlatform } from '@medusa-wallet/browser'
import { DEFAULT_FEDERATION_TRUST_ANCHORS, openWallet, type Wallet } from '@medusa-wallet/core'
import { parseTrustAnchors, type Settings } from './settings.js'

/** The part of the core wallet the screens use; tests replace it with a stub. */
export type WalletLike = Pick<Wallet, 'credentials' | 'issuance' | 'exchanges'>
/** Gives the screens the wallet, opening it on first use. */
export type GetWallet = () => Promise<WalletLike>

export interface WalletSource {
  get: GetWallet
  /** Closes the open wallet, if any. The next `get` opens it again with the current settings. */
  close(): Promise<void>
}

/** Opens the browser wallet lazily with the current settings, and again after `close()`. */
export function createWalletSource(getSettings: () => Settings): WalletSource {
  let open: Promise<Wallet> | undefined
  return {
    get() {
      const { proxyUrl, allowInsecureHttp, trustAnchors } = getSettings()
      const trimmed = proxyUrl.trim()
      open ??= Promise.resolve()
        .then(() =>
          openWallet({
            platform: browserPlatform(trimmed === '' ? {} : { proxyUrl: trimmed }),
            allowInsecureHttp,
            federationTrustAnchors: [
              ...DEFAULT_FEDERATION_TRUST_ANCHORS,
              ...parseTrustAnchors(trustAnchors, { allowInsecureHttp }),
            ],
          }),
        )
        .catch((error: unknown) => {
          open = undefined
          throw error
        })
      return open
    },
    async close() {
      const current = open
      open = undefined
      if (current) await (await current).close()
    },
  }
}
