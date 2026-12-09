import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import {
  DEFAULT_FEDERATION_TRUST_ANCHORS,
  type FederationTrustAnchor,
  openWallet,
  trustAnchorProblem,
  type Wallet,
} from '@medusa-wallet/core'
import { nodePlatform } from '@medusa-wallet/node'
import { defaultWalletDir, type Io } from './io.js'

export interface WalletFlags {
  walletDir?: string
  insecureHttp?: boolean
  /** `--trust-anchor <entity-id>=<jwks-file>`, repeatable. */
  trustAnchor?: string[]
}

export class UsageError extends Error {
  override name = 'UsageError'
}

/** The wallet directory selected by flags and environment. */
export const walletDir = (io: Io, flags: WalletFlags): string => flags.walletDir ?? defaultWalletDir(io.env)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/**
 * The federation trust anchors added with `--trust-anchor <entity-id>=<jwks-file>`. The anchor's public JWKS is read
 * from the file, never fetched: a fetched key would trust whoever answers. Throws UsageError on a bad value or file.
 */
export async function trustAnchorsFrom(
  values: readonly string[],
  { allowInsecureHttp = false } = {},
): Promise<FederationTrustAnchor[]> {
  return Promise.all(
    values.map(async (value) => {
      const separator = value.indexOf('=')
      if (separator <= 0 || separator === value.length - 1) {
        throw new UsageError(`--trust-anchor ${value}: give <entity-id>=<jwks-file>`)
      }
      const entityId = value.slice(0, separator)
      const file = value.slice(separator + 1)
      let jwks: unknown
      try {
        jwks = JSON.parse(await readFile(file, 'utf8'))
      } catch (cause) {
        throw new UsageError(`--trust-anchor ${entityId}: cannot read a JWKS from ${file}: ${errorMessage(cause)}`)
      }
      const anchor = { entityId, jwks }
      const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
      if (problem) throw new UsageError(`--trust-anchor: ${problem}`)
      return anchor as FederationTrustAnchor
    }),
  )
}

/** Opens the wallet selected by flags and environment, runs `use`, and always closes it. */
export async function withWallet<T>(io: Io, flags: WalletFlags, use: (wallet: Wallet) => Promise<T>): Promise<T> {
  const key = io.env.MEDUSA_WALLET_KEY
  if (!key) throw new UsageError('MEDUSA_WALLET_KEY must be set to the wallet encryption key')
  const allowInsecureHttp = flags.insecureHttp ?? false
  const federationTrustAnchors = await trustAnchorsFrom(flags.trustAnchor ?? [], { allowInsecureHttp })
  const wallet = await openWallet({
    platform: nodePlatform({ path: join(walletDir(io, flags), 'wallet.db'), key }),
    allowInsecureHttp,
    federationTrustAnchors: [...DEFAULT_FEDERATION_TRUST_ANCHORS, ...federationTrustAnchors],
  })
  try {
    return await use(wallet)
  } finally {
    await wallet.close()
  }
}
