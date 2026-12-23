import { type AgentOptions, createAgent } from './agent.js'
import { type CredentialRepository, createCredentialRepository } from './credentials/repository.js'
import { createStatusChecker } from './credentials/status.js'
import { WalletOpenError } from './errors.js'
import { createExchangeRecorder } from './exchanges/recorder.js'
import { createExchangeStore } from './exchanges/store.js'
import type { ExchangeLog } from './exchanges/types.js'
import { trustAnchorProblem, trustAnchors } from './federation/anchors.js'
import { createIssuerTrustCheck } from './federation/issuer-trust.js'
import type { FederationTrustAnchor } from './federation/types.js'
import { STRICT_OFF, type StrictMode } from './findings.js'
import { createDocumentReplay } from './issuance/assessment.js'
import { createAuthorizationDetailsFetch } from './issuance/authorization-details.js'
import { createCredentialEncryption } from './issuance/encryption.js'
import { createIssuance, type Issuance } from './issuance/issuance.js'
import { readIssuerTrustAnchors } from './issuance/issuer-x509.js'
import { createDeletionNotifier } from './issuance/notification.js'
import { createReceiptVerification } from './issuance/receipt.js'
import { createAnswerTolerance } from './issuance/tolerance.js'
import type { ExternalAttester, SupplyKeyAttester } from './keys/key-attestation.js'
import { walletProviderUrlProblem } from './keys/wallet-provider.js'
import { createDcApiInspector, type DcApiInspector } from './presentation/dc-api.js'
import { createPresentation, type Presentation } from './presentation/presentation.js'
import { createVerifierTransport } from './presentation/transport.js'
import { readVerifierAttesters, type VerifierAttester } from './presentation/verifier-attesters.js'
import { readVerifierTrustedClientIds } from './presentation/verifier-client-id.js'
import { readVerifierTrustAnchors } from './presentation/verifier-x509.js'

export interface WalletOptions extends AgentOptions {
  /**
   * The OpenID Federation trust anchors issuer trust chains are resolved to, and the only ones: core knows no
   * federation of its own. None (the default, or an empty list) skips the check, so an issuance has no `federation`
   * step and no `Exchange.issuerTrust`. Report only: an issuer outside every federation is still received from.
   */
  federationTrustAnchors?: readonly FederationTrustAnchor[]
  /**
   * The certificates (PEM or base64 DER) verifiers are trusted through, apart from `trust`, the issuer trust
   * anchors: the roots or intermediates a Request Object's `x5c` chain, or a Verifier
   * Attestation's, must reach. None (the default) reports every chain as not checked against anchors. An `x509_*`
   * request whose chain was not checked, or does not reach them, carries an `error` finding (OpenID4VP 1.0 §5.9.3).
   * Report only: an untrusted verifier can still be presented to, unless strict mode is on for `trust`. An unreadable
   * certificate fails `openWallet` with a TypeError. Verifiers with the `openid_federation` client id prefix are
   * resolved to `federationTrustAnchors`.
   */
  verifierTrustAnchors?: readonly string[]
  /**
   * The client ids of verifiers trusted by name (OpenID4VP 1.0 §5.9.3), beside `verifierTrustAnchors`: full client ids,
   * prefix included (`x509_hash:<hash>`, `x509_san_dns:<dns name>`, `decentralized_identifier:<did>`,
   * `verifier_attestation:<id>`, `openid_federation:<entity id>`). A request whose effective client id is one of them,
   * and which authenticates it (signed, its signature and client id binding verified), is trusted by it; an
   * `x509_san_dns` or `verifier_attestation` one only when a verifier trust anchor vouches for its certificate or
   * attester. None (the default) leaves the anchors to decide. Report only, as the anchors. An entry without one of those
   * prefixes (`redirect_uri` included: such a request cannot be signed) fails `openWallet` with a TypeError.
   */
  verifierTrustedClientIds?: readonly string[]
  /**
   * The Verifier Attestation issuers trusted by their keys (OpenID4VP 1.0 §12), beside `verifierTrustAnchors`: each an
   * `issuer`, compared with the attestation's `iss`, and a JWKS of its public keys. An attestation from one of them is
   * verified with those keys (the one its header's `kid` names, else each), whatever key material its header carries,
   * and its issuer is trusted when one verifies. None (the default) leaves the anchors to decide. Report only, as the
   * anchors. An unusable entry, or an issuer listed twice, fails `openWallet` with a TypeError.
   */
  verifierAttesters?: readonly VerifierAttester[]
  /**
   * The key attestation endpoint of the wallet provider that attests the holder keys (OpenID4VCI 1.0 Appendix D), when
   * an issuer requires key attestations or the `attestation` proof type is sent: the provider gets the new holder key's
   * public JWK, and the issuer's `c_nonce` for an `attestation` proof, and answers with the attestation. A provider that
   * fails, or answers anything else, fails the issuance (IssuanceError): medusa never signs in its place. Without it
   * (the default), medusa's own self-signed test attester signs, and core knows no provider of its own. A URL that is
   * not https (http too with `allowInsecureHttp`) fails `openWallet` with a TypeError.
   */
  walletProviderUrl?: string
  /**
   * Gives the attester that signs the key attestations in place of medusa's own: a P-256 private JWK and its
   * certificate, e.g. one every wallet of a deployment shares, so an issuer registers one certificate for them all. It
   * is asked for each time an attestation is needed, never before, so a rotated key signs at once and a missing one
   * keeps no wallet from opening. When it rejects, or gives a key that is not P-256 or not its certificate's, the
   * issuance fails (IssuanceError): medusa never signs in its place. The key signs through WebCrypto and is not stored;
   * medusa's own attester, kept in the wallet store, is left as it is. Not with `walletProviderUrl`: both fail
   * `openWallet` with a TypeError.
   */
  keyAttester?: SupplyKeyAttester
  /**
   * Strict mode (see `STANDARDS.md`, Findings and strict mode). Off (the default), every finding is reported and kept
   * in the exchange log, and no flow is refused for one: medusa is a test and reporting tool. On, an `error` finding of
   * one of `areas` refuses the flow with StrictModeError, on the protocol's failure path: `status`, a received
   * credential whose status is not VALID or whose Status List Token breaks a MUST is not stored and the issuer hears
   * `credential_failure` (`credentials.checkStatus` fails too); `trust`, an issuer whose federation trust chain is
   * invalid is not received from, and a request whose verifier trust breaks a MUST is not answered; `issuance`, an
   * issuer whose offer or metadata breaks a MUST (the issuer assessment of `issuance.resolveOffer`) is refused before
   * any PAR or token request, and any other issuance error finding; `presentation`, a request that breaks a MUST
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
  const verifierAnchors = readVerifierTrustAnchors(options.verifierTrustAnchors ?? [])
  const issuerAnchors = readIssuerTrustAnchors(
    options.trust === undefined || options.trust === 'presented-chain' ? [] : options.trust.certificates,
  )
  const trustedClientIds = readVerifierTrustedClientIds(options.verifierTrustedClientIds ?? [])
  const attesters = readVerifierAttesters(options.verifierAttesters ?? [])
  const { walletProviderUrl } = options
  if (walletProviderUrl !== undefined) {
    const problem = walletProviderUrlProblem(walletProviderUrl, {
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    })
    if (problem) throw new TypeError(`Invalid wallet provider: ${problem}`)
    if (options.keyAttester) throw new TypeError('Give a walletProviderUrl or a keyAttester, not both')
  }
  await options.platform.prepare?.()
  // Outside the platform's fetch, so the log shows the counterparty's URLs, not a proxy's.
  const recorder = createExchangeRecorder(options.platform.dependencies.fetch)
  // Above the recorder, so the log keeps credential requests and responses as encrypted on the wire.
  const encryption = createCredentialEncryption(recorder)
  // Above encryption, so an encrypted credential request carries its credential_identifier.
  const authorizationDetails = createAuthorizationDetailsFetch(encryption.fetch)
  // Above encryption too, so it reads the answers decrypted; the log keeps them as they came.
  const answers = createAnswerTolerance(authorizationDetails.fetch, recorder)
  // Credo's requests for a document the issuer assessment fetched are answered without a second request.
  const documents = createDocumentReplay(answers.fetch)
  // Above everything else, so the log shows what a verifier endpoint really receives.
  const transport = createVerifierTransport(documents.fetch, options.platform.userAgent)
  const agent = createAgent(options, transport.fetch)
  try {
    await agent.initialize()
  } catch (cause) {
    throw new WalletOpenError(`Could not open the wallet store: ${rootMessage(cause)}`, { cause })
  }
  const store = createExchangeStore(agent)
  const anchors = options.federationTrustAnchors ?? []
  const strict = options.strict ?? STRICT_OFF
  let attester: ExternalAttester | undefined
  if (options.keyAttester) attester = { type: 'supplied', supply: options.keyAttester }
  if (walletProviderUrl !== undefined) {
    const provider = { url: walletProviderUrl, fetch: agent.config.agentDependencies.fetch }
    attester = { type: 'wallet_provider', provider }
  }
  const status = createStatusChecker(agent, { recorder, store, strict })
  // One for the wallet: it wraps the agent's verification, which receipt and import share.
  const receipt = createReceiptVerification(agent)
  const verifierTrust = {
    anchors: verifierAnchors,
    trustedClientIds,
    attesters,
    federation: {
      fetch: agent.config.agentDependencies.fetch,
      anchors: trustAnchors(anchors),
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    },
  }
  return {
    credentials: createCredentialRepository(agent, store, {
      notifyDeleted: createDeletionNotifier(agent, { recorder, store }),
      checkStatus: status.check,
      receipt,
      strict,
    }),
    issuance: createIssuance(agent, {
      recorder,
      store,
      encryption,
      authorizationDetails,
      answers,
      documents,
      receipt,
      checkStatusOnReceipt: status.checkOnReceipt,
      issuerAnchors,
      ...(attester && { attester }),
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
      verifierTrust,
      strict,
      transport,
      userAgent: options.platform.userAgent ?? 'runtime',
      federationTrustAnchors: anchors,
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    }),
    dcApi: createDcApiInspector(agent, { recorder, store, verifierTrust, strict }),
    exchanges: {
      list: (filter) => store.list(filter),
      get: (id) => store.get(id),
      delete: (id) => store.delete(id),
      deleteAll: (filter) => store.deleteAll(filter),
    },
    close: () => agent.shutdown(),
  }
}
