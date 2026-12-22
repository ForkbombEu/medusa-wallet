import { browserPlatform } from '@medusa-wallet/browser'
import { type FetchedTrustAnchor, fetchTrustAnchor, openWallet, type Wallet } from '@medusa-wallet/core'
import { fetchDeploymentAttester } from './deployment-attester.js'
import { DEPLOYMENT, type Settings, strictModeOf } from './settings.js'

/** The part of the core wallet the screens use; tests replace it with a stub. */
export type WalletLike = Pick<Wallet, 'credentials' | 'issuance' | 'presentation' | 'dcApi' | 'exchanges'>
/** Gives the screens the wallet, opening it on first use. */
export type GetWallet = () => Promise<WalletLike>
/** Fetches a federation anchor's keys for the user to check, with the network settings given. */
export type FetchAnchor = (
  entityId: string,
  network: Pick<Settings, 'proxyUrl' | 'allowInsecureHttp'>,
) => Promise<FetchedTrustAnchor>

export interface WalletSource {
  get: GetWallet
  /** Closes the open wallet, if any. The next `get` opens it again with the current settings. */
  close(): Promise<void>
}

const platformOptions = (proxyUrl: string) => {
  const trimmed = proxyUrl.trim()
  return trimmed === '' ? {} : { proxyUrl: trimmed }
}

/** Who attests the holder keys, as core takes it; nothing for medusa's own attester. */
function attesterOptions({ walletProvider }: Settings) {
  if (walletProvider === null) return {}
  return walletProvider === DEPLOYMENT
    ? { keyAttester: fetchDeploymentAttester }
    : { walletProviderUrl: walletProvider }
}

/** Opens the browser wallet lazily with the current settings, and again after `close()`. */
export function createWalletSource(getSettings: () => Settings): WalletSource {
  let open: Promise<Wallet> | undefined
  return {
    get() {
      const settings = getSettings()
      const { proxyUrl, allowInsecureHttp, federation, trustAnchors } = settings
      open ??= Promise.resolve()
        .then(() =>
          openWallet({
            platform: browserPlatform(platformOptions(proxyUrl)),
            allowInsecureHttp,
            // No anchors, no check: core knows no federation of its own.
            federationTrustAnchors: federation ? trustAnchors : [],
            // No issuer trust anchors: core's default, the chain each credential presents, nothing reported.
            ...(settings.issuerTrustAnchors.length > 0 && {
              trust: { certificates: [...settings.issuerTrustAnchors] },
            }),
            verifierTrustAnchors: settings.verifierTrustAnchors,
            verifierTrustedClientIds: settings.verifierTrustedClientIds,
            verifierAttesters: settings.verifierAttesters,
            ...attesterOptions(settings),
            strict: strictModeOf(settings),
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

/**
 * Fetches an anchor's Entity Configuration through the browser platform's fetch, so the CORS proxy rules the wallet
 * follows apply, and returns the keys it lists for the user to check. Opens no wallet.
 */
export const fetchAnchor: FetchAnchor = (entityId, { proxyUrl, allowInsecureHttp }) =>
  fetchTrustAnchor(entityId.trim(), {
    fetch: browserPlatform(platformOptions(proxyUrl)).dependencies.fetch,
    allowInsecureHttp,
  })
