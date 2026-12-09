import { type AgentOptions, createAgent } from './agent.js'
import { type CredentialRepository, createCredentialRepository } from './credentials/repository.js'
import { WalletOpenError } from './errors.js'
import { createExchangeRecorder } from './exchanges/recorder.js'
import { createExchangeStore } from './exchanges/store.js'
import type { ExchangeLog } from './exchanges/types.js'
import { trustAnchorProblem } from './federation/anchors.js'
import { createIssuerTrustCheck } from './federation/issuer-trust.js'
import type { FederationTrustAnchor } from './federation/types.js'
import { createAuthorizationDetailsFetch } from './issuance/authorization-details.js'
import { createCredentialEncryption } from './issuance/encryption.js'
import { createIssuance, type Issuance } from './issuance/issuance.js'
import { createDeletionNotifier } from './issuance/notification.js'

export interface WalletOptions extends AgentOptions {
  /**
   * OpenID Federation trust anchors to resolve issuer trust chains to, besides the built-in
   * `https://federation.credimi.io`; one with the same `entityId` replaces its pinned keys. Report only: an issuer
   * outside every federation is still received from (see `Exchange.issuerTrust`).
   */
  federationTrustAnchors?: FederationTrustAnchor[]
}

export interface Wallet {
  readonly credentials: CredentialRepository
  readonly issuance: Issuance
  /** What the wallet exchanged with issuers, per flow, kept even when the flow failed. */
  readonly exchanges: ExchangeLog
  close(): Promise<void>
}

/** Opens the platform's persistent wallet store, creating it on first use. Call `close()` when done. */
export async function openWallet(options: WalletOptions): Promise<Wallet> {
  for (const anchor of options.federationTrustAnchors ?? []) {
    const problem = trustAnchorProblem(anchor, { allowInsecureHttp: options.allowInsecureHttp ?? false })
    if (problem) throw new TypeError(`Invalid federation trust anchor: ${problem}`)
  }
  await options.platform.prepare?.()
  // Outside the platform's fetch, so the log shows the counterparty's URLs, not a proxy's.
  const recorder = createExchangeRecorder(options.platform.dependencies.fetch)
  // Above the recorder, so the log keeps credential requests and responses as encrypted on the wire.
  const encryption = createCredentialEncryption(recorder)
  // Above encryption, so an encrypted credential request carries its credential_identifier.
  const authorizationDetails = createAuthorizationDetailsFetch(encryption.fetch)
  const agent = createAgent(options, authorizationDetails.fetch)
  try {
    await agent.initialize()
  } catch (cause) {
    throw new WalletOpenError('Could not open the wallet store: is the key correct?', { cause })
  }
  const store = createExchangeStore(agent)
  return {
    credentials: createCredentialRepository(agent, store, createDeletionNotifier(agent, { recorder, store })),
    issuance: createIssuance(agent, {
      recorder,
      store,
      encryption,
      authorizationDetails,
      issuerTrust: createIssuerTrustCheck({
        recorder,
        fetch: agent.config.agentDependencies.fetch,
        ...(options.federationTrustAnchors && { anchors: options.federationTrustAnchors }),
        allowInsecureHttp: options.allowInsecureHttp ?? false,
      }),
    }),
    exchanges: {
      list: (filter) => store.list(filter),
      get: (id) => store.get(id),
      delete: (id) => store.delete(id),
      deleteAll: (filter) => store.deleteAll(filter),
    },
    close: () => agent.shutdown(),
  }
}
