import { join } from 'node:path'
import { openWallet, type Wallet } from '@medusa-wallet/core'
import { nodePlatform } from '@medusa-wallet/node'
import { defaultWalletDir, type Io } from './io.js'

export interface WalletFlags {
  walletDir?: string
  insecureHttp?: boolean
}

export class UsageError extends Error {
  override name = 'UsageError'
}

/** The wallet directory selected by flags and environment. */
export const walletDir = (io: Io, flags: WalletFlags): string => flags.walletDir ?? defaultWalletDir(io.env)

/** Opens the wallet selected by flags and environment, runs `use`, and always closes it. */
export async function withWallet<T>(io: Io, flags: WalletFlags, use: (wallet: Wallet) => Promise<T>): Promise<T> {
  const key = io.env.MEDUSA_WALLET_KEY
  if (!key) throw new UsageError('MEDUSA_WALLET_KEY must be set to the wallet encryption key')
  const wallet = await openWallet({
    platform: nodePlatform({ path: join(walletDir(io, flags), 'wallet.db'), key }),
    allowInsecureHttp: flags.insecureHttp ?? false,
  })
  try {
    return await use(wallet)
  } finally {
    await wallet.close()
  }
}
