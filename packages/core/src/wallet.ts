import { type AgentOptions, createAgent } from './agent.js'
import { type CredentialRepository, createCredentialRepository } from './credentials/repository.js'
import { createStatusChecker } from './credentials/status.js'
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
import { createPresentation, type Presentation } from './presentation/presentation.js'

export interface WalletOptions extends AgentOptions {
  /**
   * The OpenID Federation trust anchors issuer trust chains are resolved to, and the only ones: core knows no
   * federation of its own. None (the default, or an empty list) skips the check, so an issuance has no `federation`
   * step and no `Exchange.issuerTrust`. Report only: an issuer outside every federation is still received from.
   */
  federationTrustAnchors?: readonly FederationTrustAnchor[]
  /**
   * Enforce credential status as draft-ietf-oauth-status-list has a relying party do (see `STANDARDS.md` for the
   * rules). Off (the default), receiving checks the status of every credential that points at a status list and
   * stores it whatever it finds, every problem a warning on the issuance's `status` step and in
   * `Credential.statusOnReceipt`; `credentials.checkStatus` reports the status with its warnings. On, a credential
   * whose status is not VALID, or whose Status List Token breaks a MUST or cannot be read, fails the issuance with
   * IssuanceError and nothing is stored; `credentials.checkStatus` fails with StatusNotValidError, or StatusCheckError.
   * SHOULD-level problems stay warnings, and a list signed by another key than the credential's is only reported.
   */
  enforceStatus?: boolean
}

export interface Wallet {
  readonly credentials: CredentialRepository
  readonly issuance: Issuance
  /** Answers verifiers' OpenID4VP requests: presents credentials, or declines. */
  readonly presentation: Presentation
  /** What the wallet exchanged with issuers and verifiers, per flow, kept even when the flow failed. */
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
  const anchors = options.federationTrustAnchors ?? []
  const status = createStatusChecker(agent, { recorder, store, enforce: options.enforceStatus ?? false })
  return {
    credentials: createCredentialRepository(agent, store, {
      notifyDeleted: createDeletionNotifier(agent, { recorder, store }),
      checkStatus: status.check,
    }),
    issuance: createIssuance(agent, {
      recorder,
      store,
      encryption,
      authorizationDetails,
      checkStatusOnReceipt: status.checkOnReceipt,
      ...(anchors.length > 0 && {
        issuerTrust: createIssuerTrustCheck({
          recorder,
          fetch: agent.config.agentDependencies.fetch,
          anchors,
          allowInsecureHttp: options.allowInsecureHttp ?? false,
        }),
      }),
    }),
    presentation: createPresentation(agent, { recorder, store, trust: options.trust ?? 'presented-chain' }),
    exchanges: {
      list: (filter) => store.list(filter),
      get: (id) => store.get(id),
      delete: (id) => store.delete(id),
      deleteAll: (filter) => store.deleteAll(filter),
    },
    close: () => agent.shutdown(),
  }
}
