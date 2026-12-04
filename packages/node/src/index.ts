import { mkdir } from 'node:fs/promises'
import { dirname } from 'node:path'
import { AskarModule } from '@credo-ts/askar'
import { agentDependencies } from '@credo-ts/node'
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs'

export interface NodePlatformOptions {
  /** SQLite file holding the encrypted Askar store; its directory is created on first use. */
  path: string
  /** Key the store is encrypted with. */
  key: string
}

/**
 * The wallet platform for Node.js: storage and keys in an encrypted Askar SQLite store.
 * Pass it to `openWallet` from `@medusa-wallet/core`, which defines the shape it must match.
 */
export function nodePlatform({ path, key }: NodePlatformOptions) {
  return {
    dependencies: agentDependencies,
    modules: () => ({
      askar: new AskarModule({
        askar: askarNodeJS,
        store: { id: 'medusa', key, database: { type: 'sqlite', config: { path } } },
      }),
    }),
    prepare: async () => {
      await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    },
  }
}
