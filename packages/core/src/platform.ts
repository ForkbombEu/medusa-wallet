import type { AgentDependencies, ModulesMap } from '@credo-ts/core'

/**
 * What a runtime provides to the wallet: Credo's agent dependencies (fetch, events, file system)
 * and the modules that hold storage and keys. A platform package builds it (`@medusa-wallet/node`
 * for `node:sqlite` storage and `node:crypto` keys, `@medusa-wallet/browser` for IndexedDB and WebCrypto); frontends
 * pass it to `openWallet` without looking inside.
 */
export interface WalletPlatform {
  dependencies: AgentDependencies
  /** Fresh storage and key management modules for each agent. */
  modules(): ModulesMap
  /** Runs before the agent opens the store, e.g. to create its directory. */
  prepare?(): Promise<void>
}
