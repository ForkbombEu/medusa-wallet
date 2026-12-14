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
import { STRICT_OFF, type StrictMode } from './findings.js'
import { createAuthorizationDetailsFetch } from './issuance/authorization-details.js'
import { createCredentialEncryption } from './issuance/encryption.js'
import { createIssuance, type Issuance } from './issuance/issuance.js'
import { createDeletionNotifier } from './issuance/notification.js'
import { createDcApiInspector, type DcApiInspector } from './presentation/dc-api.js'
import { createPresentation, type Presentation } from './presentation/presentation.js'
import { createVerifierTransport } from './presentation/transport.js'

export interface WalletOptions extends AgentOptions {
  /**
   * The OpenID Federation trust anchors issuer trust chains are resolved to, and the only ones: core knows no
   * federation of its own. None (the default, or an empty list) skips the check, so an issuance has no `federation`
   * step and no `Exchange.issuerTrust`. Report only: an issuer outside every federation is still received from.
   */
  federationTrustAnchors?: readonly FederationTrustAnchor[]
  /**
   * Strict mode (see `STANDARDS.md`, Findings and strict mode). Off (the default), every finding is reported and kept
   * in the exchange log, and no flow is refused for one: medusa is a test and reporting tool. On, an `error` finding of
   * one of `areas` refuses the flow with StrictModeError, on the protocol's failure path: `status`, a received
   * credential whose status is not VALID or whose Status List Token breaks a MUST is not stored and the issuer hears
   * `credential_failure` (`credentials.checkStatus` fails too); `trust`, an issuer whose federation trust chain is
   * invalid is not received from; `issuance`, an issuance error finding; `presentation`, a request that breaks a MUST
   * of OpenID4VP 1.0 is not answered.
   */
  strict?: StrictMode
}

export interface Wallet {
  readonly credentials: CredentialRepository
  readonly issuance: Issuance
  /** Answers verifiers' OpenID4VP requests: presents credentials, or declines. */
  readonly presentation: Presentation
  /**
   * Inspects OpenID4VP requests over the Digital Credentials API: builds the response a DC API wallet would return,
   * without sending it (a web page cannot register as a DC API wallet).
   */
  readonly dcApi: DcApiInspector
  /** What the wallet exchanged with issuers and verifiers, per flow, kept even when the flow failed. */
  readonly exchanges: ExchangeLog
  close(): Promise<void>
}

// Credo wraps a module's failure in its own error: the platform's reason is the innermost cause.
function rootMessage(error: unknown): string {
  let root = error
  while (root instanceof Error && root.cause instanceof Error) root = root.cause
  return root instanceof Error ? root.message : String(root)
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
  // Above everything else, so the log shows what a verifier endpoint really receives.
  const transport = createVerifierTransport(authorizationDetails.fetch, options.platform.userAgent)
  const agent = createAgent(options, transport.fetch)
  try {
    await agent.initialize()
  } catch (cause) {
    throw new WalletOpenError(`Could not open the wallet store: ${rootMessage(cause)}`, { cause })
  }
  const store = createExchangeStore(agent)
  const anchors = options.federationTrustAnchors ?? []
  const strict = options.strict ?? STRICT_OFF
  const status = createStatusChecker(agent, { recorder, store, strict })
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
      strict,
      ...(anchors.length > 0 && {
        issuerTrust: createIssuerTrustCheck({
          recorder,
          fetch: agent.config.agentDependencies.fetch,
          anchors,
          allowInsecureHttp: options.allowInsecureHttp ?? false,
        }),
      }),
    }),
    presentation: createPresentation(agent, {
      recorder,
      store,
      trust: options.trust ?? 'presented-chain',
      strict,
      transport,
      userAgent: options.platform.userAgent ?? 'runtime',
      federationTrustAnchors: anchors,
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    }),
    dcApi: createDcApiInspector(agent, { recorder, store, trust: options.trust ?? 'presented-chain', strict }),
    exchanges: {
      list: (filter) => store.list(filter),
      get: (id) => store.get(id),
      delete: (id) => store.delete(id),
      deleteAll: (filter) => store.deleteAll(filter),
    },
    close: () => agent.shutdown(),
  }
}
