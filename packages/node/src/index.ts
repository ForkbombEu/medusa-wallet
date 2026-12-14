import { mkdir } from 'node:fs/promises'
import { dirname } from 'node:path'
import { Kms, type ModulesMap } from '@credo-ts/core'
import { agentDependencies, NodeKeyManagementService } from '@credo-ts/node'
import { WalletDatabase } from './database.js'
import { SqliteKeyStorage } from './keys.js'
import { SqliteStorageModule } from './storage.js'

export { AskarStoreError } from './database.js'

export interface NodePlatformOptions {
  /** SQLite file holding records and keys, in clear; its directory is created on first use, private to the user. */
  path: string
}

/**
 * The wallet platform for Node.js: records and keys in one SQLite file through `node:sqlite`, in clear, and keys used
 * through Credo's `node:crypto` key management service. No native addon. Pass it to `openWallet` from
 * `@medusa-wallet/core`, which defines the shape it must match.
 */
export function nodePlatform({ path }: NodePlatformOptions) {
  return {
    dependencies: agentDependencies,
    // Node.js lets the wallet replace undici's `node` User-Agent: medusa sends an empty one to verifiers.
    userAgent: 'settable' as const,
    modules: (): ModulesMap => {
      const database = new WalletDatabase(path)
      return {
        storage: new SqliteStorageModule(database),
        kms: new Kms.KeyManagementModule({
          backends: [new NodeKeyManagementService(new SqliteKeyStorage(database))],
        }),
      }
    },
    prepare: async () => {
      await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    },
  }
}
