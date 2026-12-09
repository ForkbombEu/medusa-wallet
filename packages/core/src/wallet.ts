import { type AgentOptions, createAgent } from './agent.js'
import { type CredentialRepository, createCredentialRepository } from './credentials/repository.js'
import { WalletOpenError } from './errors.js'
import { createExchangeRecorder } from './exchanges/recorder.js'
import { createExchangeStore } from './exchanges/store.js'
import type { ExchangeLog } from './exchanges/types.js'
import { createIssuance, type Issuance } from './issuance/issuance.js'
import { createDeletionNotifier } from './issuance/notification.js'

export type WalletOptions = AgentOptions

export interface Wallet {
  readonly credentials: CredentialRepository
  readonly issuance: Issuance
  /** What the wallet exchanged with issuers, per flow, kept even when the flow failed. */
  readonly exchanges: ExchangeLog
  close(): Promise<void>
}

/** Opens the platform's persistent wallet store, creating it on first use. Call `close()` when done. */
export async function openWallet(options: WalletOptions): Promise<Wallet> {
  await options.platform.prepare?.()
  // Outside the platform's fetch, so the log shows the counterparty's URLs, not a proxy's.
  const recorder = createExchangeRecorder(options.platform.dependencies.fetch)
  const agent = createAgent(options, recorder.fetch)
  try {
    await agent.initialize()
  } catch (cause) {
    throw new WalletOpenError('Could not open the wallet store: is the key correct?', { cause })
  }
  const store = createExchangeStore(agent)
  return {
    credentials: createCredentialRepository(agent, store, createDeletionNotifier(agent, { recorder, store })),
    issuance: createIssuance(agent, { recorder, store }),
    exchanges: {
      list: (filter) => store.list(filter),
      get: (id) => store.get(id),
      delete: (id) => store.delete(id),
      deleteAll: (filter) => store.deleteAll(filter),
    },
    close: () => agent.shutdown(),
  }
}
