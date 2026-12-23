import { MdocRecord, SdJwtVcRecord, type X509Certificate } from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { decodeMdocRecord, decodeSdJwtVcRecord } from '../credentials/decode.js'
import {
  AGGREGATION_METADATA_KEY,
  aggregationEndpointOf,
  STATUS_ON_RECEIPT_METADATA_KEY,
  type StatusChecker,
} from '../credentials/status.js'
import type { Credential, VerificationReport } from '../credentials/types.js'
import {
  IssuanceError,
  OfferResolutionError,
  StrictModeError,
  TxCodeRequiredError,
  UnsupportedCredentialError,
} from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import type { Exchange } from '../exchanges/types.js'
import { issuerTrustFindings } from '../federation/findings.js'
import type { IssuerTrustCheck } from '../federation/issuer-trust.js'
import { type StrictMode, strictRefusals } from '../findings.js'
import { assertProofTypeOffered, type ProofType, p256JwkBinding } from '../keys/holder-binding.js'
import { createKeyAttestations, type ExternalAttester } from '../keys/key-attestation.js'
import { assessIssuer, type DocumentReplay } from './assessment.js'
import { AUTHORIZATION_CODE_GRANT, PRE_AUTHORIZED_GRANT } from './assessment-checks.js'
import {
  type AuthorizationOptions,
  type AuthorizationSession,
  DEFAULT_CLIENT_ID,
  DEFAULT_REDIRECT_URI,
  followAuthorizationRedirects,
  fromAuthorizationSession,
  isRedirectToWallet,
  newState,
  type StartedAuthorization,
  stateFinding,
  toAuthorizationSession,
} from './authorization.js'
import {
  type AttestationInPlace,
  type AuthorizationDetailsFetch,
  authorizationDetailsFor,
  credentialIdentifiers,
  NO_SCOPE,
  planCredentialRequests,
  type RequestRewrite,
  withAuthorizationDetails,
  withoutStandInScope,
} from './authorization-details.js'
import { type CredentialEncryption, planEncryption, withoutEncryptionMetadata } from './encryption.js'
import { issuerAnchorFindings } from './issuer-x509.js'
import { NOTIFICATION_METADATA_KEY, sendNotification, toNotificationContext } from './notification.js'
import { advertisingGrant, credoOfferFor, type ResolvedOffer, toResolvedOffer } from './offer.js'
import { keepReport, type ReceiptVerification, toReport } from './receipt.js'
import { createSignedMetadataVerifier } from './signed-metadata.js'
import { type AnswerTolerance, answeringEndpoints, withMetadataAsServed } from './tolerance.js'

export interface ReceivePreAuthorizedOptions {
  txCode?: string
  /** Subset of the offered configurations to request; defaults to all of them. */
  credentialConfigurationIds?: string[]
  /** Proof type to send; defaults to `jwt`, or `attestation` for a configuration that offers only that. */
  proofType?: ProofType
  /** As `AuthorizationOptions.encrypt`: encrypt the credential request and ask for an encrypted response. */
  encrypt?: boolean
  /** As `AuthorizationOptions.authorizationDetails`, sent with the token request (OpenID4VCI 1.0 §6.1). */
  authorizationDetails?: boolean
}

export interface Issuance {
  /**
   * Parses an offer (by value or by reference, any offer scheme) and resolves the issuer metadata. First, the issuer
   * assessment checks the offer and the metadata documents on its own and reports every problem in
   * `ResolvedOffer.findings`; it never fails the resolution, which fails only where Credo cannot go on
   * (OfferResolutionError, carrying the findings). Strict mode for `issuance` refuses an `error` finding in the flow
   * calls below, before any PAR or token request.
   */
  resolveOffer(offerUri: string): Promise<ResolvedOffer>
  /** Runs the pre-authorized code flow and stores every credential the issuer returns. */
  receivePreAuthorized(offer: ResolvedOffer, options?: ReceivePreAuthorizedOptions): Promise<Credential[]>
  /**
   * Starts the authorization code flow (PAR, PKCE S256, DPoP when the server supports them): returns the URL
   * to log in at and the session `completeAuthorization` needs.
   */
  startAuthorization(offer: ResolvedOffer, options?: AuthorizationOptions): Promise<StartedAuthorization>
  /**
   * Exchanges the code in `redirectUrl`, the URL the authorization server redirected to, for an access token,
   * then stores every credential the issuer returns. A `state` missing from `redirectUrl`, or not the session's, is an
   * `error` finding (`vci.authorization_response.state_missing`, `.state_mismatch`). Strict mode for `issuance` refuses
   * it; otherwise the code is sent when PKCE binds it to this session, and refused (IssuanceError) when nothing does.
   */
  completeAuthorization(session: AuthorizationSession, redirectUrl: string): Promise<Credential[]>
  /**
   * Runs the authorization code flow headless: starts it, follows the redirects of an authorization server
   * that approves without a login (as capture-wallet's does), and completes it.
   */
  receiveWithAuthorization(offer: ResolvedOffer, options?: AuthorizationOptions): Promise<Credential[]>
}

// Credo's OAuth/OpenID4VCI client errors carry the server's error body under one of these keys. A failed
// credential request wraps it in a parse result instead; without a parsed error body the message carries the text.
function issuerResponse(error: unknown): unknown {
  if (typeof error !== 'object' || error === null) return undefined
  const candidate = error as Record<string, unknown>
  if (candidate.errorResponse !== undefined) return candidate.errorResponse
  const response = candidate.response as
    | { ok?: boolean; credentialErrorResponseResult?: { success: boolean; data?: unknown } }
    | undefined
  if (response?.ok === false) {
    return response.credentialErrorResponseResult?.success ? response.credentialErrorResponseResult.data : undefined
  }
  return candidate.response ?? candidate.body
}

/**
 * The refusal of an authorization server that asks the wallet for an OpenID4VP presentation before it issues an
 * authorization code, through `endpoint`: medusa does not present during issuance (`STANDARDS.md`, To confirm).
 */
const PRESENTATION_DURING_ISSUANCE = (endpoint: string) =>
  `The authorization server asks for an OpenID4VP presentation before it issues an authorization code (presentation during issuance, through its ${endpoint}): medusa does not support presentation during issuance`

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

export interface IssuanceExchanges {
  recorder: ExchangeRecorder
  store: ExchangeStore
  /** The wallet's fetch layer that encrypts credential requests. */
  encryption: CredentialEncryption
  /** The wallet's fetch layer that adds `authorization_details` and `credential_identifier` to requests. */
  authorizationDetails: AuthorizationDetailsFetch
  /** The wallet's fetch layer that hands Credo the endpoints' answers as its libraries take them, and reports why. */
  answers: AnswerTolerance
  /** The wallet's fetch layer that answers Credo's requests for the documents the issuer assessment fetched. */
  documents: DocumentReplay
  /**
   * Keeps a received credential that does not verify, or is bound to a key the wallet does not hold, and says what
   * failed; strict mode for `issuance` refuses it before anything is stored.
   */
  receipt: ReceiptVerification
  /** Reports the issuer's federation trust on each exchange, first thing in each flow call; never throws. Absent
   * when the wallet has no trust anchors: no check. */
  issuerTrust?: IssuerTrustCheck
  /**
   * Checks the status of the received credentials that point at a status list before any is stored, as the `status`
   * step of the issuance exchange; throws StrictModeError only with strict mode on for `status`.
   */
  checkStatusOnReceipt: StatusChecker['checkOnReceipt']
  /** The issuer trust anchors (`trust: { certificates }`) each received credential's chain is checked against. */
  issuerAnchors?: readonly X509Certificate[]
  /** The wallet provider or supplied attester that attests the holder keys; absent, medusa's own attester does. */
  attester?: ExternalAttester
  /**
   * Strict mode: an `error` finding of an area it is on for refuses the issuance (StrictModeError); for the issuer
   * assessment (`issuance`) and federation trust (`trust`), before any request that changes state on the issuer.
   */
  strict: StrictMode
}

/**
 * Each flow call records its exchange with the issuer and stores it, whether it succeeds or fails. The offer step,
 * recorded by `resolveOffer`, is stored with the flow call that uses the offer: an offer resolved and never received
 * leaves no exchange, unless resolving it failed.
 */
export function createIssuance(
  agent: MedusaAgent,
  {
    recorder,
    store: exchanges,
    encryption,
    authorizationDetails: details,
    answers,
    documents,
    receipt,
    issuerTrust,
    checkStatusOnReceipt,
    issuerAnchors = [],
    attester,
    strict,
  }: IssuanceExchanges,
): Issuance {
  const holder = agent.openid4vc.holder
  const attestKeys = createKeyAttestations(agent, attester)
  /**
   * What each flow call does before any request that changes state on the issuer (a PAR or token request): resolves
   * the issuer's federation trust (when the wallet has anchors and `exchange` has none yet) and reports it as findings
   * of area `trust`; then, with strict mode on, refuses the issuance for an `error` finding of its areas found so far:
   * an invalid chain (`trust`) or the issuer assessment's, reported when the offer was resolved (`issuance`).
   */
  async function preflight(exchange: Exchange, offer: CredoOffer): Promise<void> {
    if (issuerTrust && !exchange.issuerTrust) {
      await issuerTrust(exchange, offer)
      if (exchange.issuerTrust) recorder.report(...issuerTrustFindings(exchange.issuerTrust))
    }
    const refused = strictRefusals(strict, exchange.findings)
    if (refused.length > 0) throw new StrictModeError(refused, { exchangeId: exchange.id })
  }

  // The exchange each resolved offer started, holding its offer step.
  const offerExchanges = new WeakMap<ResolvedOffer, Exchange>()

  async function store(record: unknown): Promise<Credential> {
    if (record instanceof SdJwtVcRecord) return decodeSdJwtVcRecord(await agent.sdJwtVc.store({ record }))
    if (record instanceof MdocRecord) return decodeMdocRecord(await agent.mdoc.store({ record }))
    throw new UnsupportedCredentialError('The issuer returned a credential format medusa does not store yet')
  }

  // Storing the log must never mask the outcome of the flow it records.
  async function persist(exchange: Exchange): Promise<void> {
    try {
      await exchanges.save(exchange)
    } catch {
      // The flow's own result or error wins.
    }
  }

  /**
   * Runs one flow call as (part of) `exchange` and stores the exchange, whatever the outcome. With `pending`, a
   * successful call leaves the exchange open for the next call of the flow.
   */
  function run<T>(exchange: Exchange, task: () => Promise<T>, { pending = false } = {}): Promise<T> {
    return recorder.record(exchange, async () => {
      try {
        const result = await task()
        if (!pending) settle(exchange)
        return result
      } catch (error) {
        settle(exchange, error)
        // The error tells where it was logged and what the issuer was found with, the assessment's findings included.
        if (error instanceof IssuanceError) {
          error.exchangeId = exchange.id
          error.findings = [...exchange.findings]
        }
        throw error
      } finally {
        await persist(exchange)
      }
    })
  }

  /** `run`, with the answers of the offer's endpoints read as `AnswerTolerance` does. */
  const runFor = <T>(offer: CredoOffer, exchange: Exchange, task: () => Promise<T>, options?: { pending: boolean }) =>
    run(exchange, () => answers.during(answeringEndpoints(offer), task), options)

  // A fresh exchange for each flow call, starting with the offer step of `offer`; reusing an offer copies it.
  function exchangeFor(offer: ResolvedOffer): Exchange {
    const resolved = offerExchanges.get(offer)
    if (!resolved) return newExchange('issuance', { counterparty: offer.credentialIssuer })
    return { ...structuredClone(resolved), id: crypto.randomUUID() }
  }

  // The pending exchange `startAuthorization` stored; a new one when it is gone (deleted, never stored, or settled).
  async function resume(session: AuthorizationSession): Promise<Exchange> {
    const stored =
      session.exchangeId === undefined ? undefined : await exchanges.get(session.exchangeId).catch(() => undefined)
    return stored?.status === 'pending' ? stored : newExchange('issuance', { counterparty: session.credentialIssuer })
  }

  type CredoOffer = ReturnType<typeof credoOfferFor>
  type Token = Awaited<ReturnType<typeof holder.requestToken>>
  type CredentialResponse = Awaited<ReturnType<typeof holder.requestCredentials>>
  /** What the credential requests of one issuance returned, together. */
  interface Issued {
    credentials: CredentialResponse['credentials']
    deferredCredentials: CredentialResponse['deferredCredentials']
    dpop: CredentialResponse['dpop'] | undefined
  }

  /**
   * `authorization_details` for the requested configurations, added to the form body of a POST to one of the
   * authorization servers' `endpoint`s.
   */
  function authorizationDetailsRewrite(
    resolvedCredentialOffer: CredoOffer,
    credentialConfigurationIds: string[] | undefined,
    endpoint: 'token_endpoint' | 'pushed_authorization_request_endpoint',
  ): Extract<RequestRewrite, { kind: 'authorization_details' }> {
    const requested = credentialConfigurationIds ?? Object.keys(resolvedCredentialOffer.offeredCredentialConfigurations)
    return {
      kind: 'authorization_details',
      endpoints: resolvedCredentialOffer.metadata.authorizationServers
        .map((server) => server[endpoint])
        .filter((url) => url !== undefined),
      authorizationDetails: authorizationDetailsFor(requested),
    }
  }

  /**
   * The offer's `issuer_state`, added to the request to the authorization servers' interactive authorization
   * endpoints: `@openid4vc/openid4vci` 0.11.0 leaves it out there, though OpenID4VCI 1.0 §4.1.1 has the wallet send it
   * in the authorization request. Undefined when the offer has none or no server has such an endpoint.
   */
  function issuerStateRewrite(
    resolvedCredentialOffer: CredoOffer,
  ): Extract<RequestRewrite, { kind: 'issuer_state' }> | undefined {
    const issuerState = resolvedCredentialOffer.credentialOfferPayload.grants?.authorization_code?.issuer_state
    const endpoints = resolvedCredentialOffer.metadata.authorizationServers
      .map((server) => server.interactive_authorization_endpoint)
      .filter((url) => url !== undefined)
    return issuerState !== undefined && endpoints.length > 0
      ? { kind: 'issuer_state', endpoints, issuerState }
      : undefined
  }

  /** The endpoints of the authorization servers an authorization request is POSTed to. */
  const authorizationEndpoints = ({ metadata }: CredoOffer): string[] =>
    metadata.authorizationServers
      .flatMap((server) => [
        server.pushed_authorization_request_endpoint,
        server.interactive_authorization_endpoint,
        server.authorization_challenge_endpoint,
      ])
      .filter((url) => url !== undefined)

  /**
   * Shared by both grants: the token request of `grant`, sent even when the authorization server's
   * `grant_types_supported` does not list it (the issuer assessment reports that). A failure says whether anything was
   * sent: Credo refuses some requests before sending them.
   */
  async function requestToken(
    exchange: Exchange,
    grant: string,
    request: (resolvedCredentialOffer: CredoOffer) => Promise<Token>,
    resolvedCredentialOffer: CredoOffer,
  ): Promise<Token> {
    const sent = () => exchange.steps.reduce((count, step) => count + step.messages.length, 0)
    const before = sent()
    try {
      return await request(advertisingGrant(resolvedCredentialOffer, grant))
    } catch (cause) {
      const outcome = sent() > before ? 'failed' : 'not sent'
      throw new IssuanceError(`Token request ${outcome}: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
    }
  }

  // Shared by both grants: the credential request and what medusa accepts as its outcome.
  async function requestAndStore(
    exchange: Exchange,
    resolvedCredentialOffer: CredoOffer,
    token: Token,
    options: {
      credentialConfigurationIds?: string[] | undefined
      clientId?: string
      proofType?: ProofType
      encrypt?: boolean
      authorizationDetails?: boolean
    },
  ): Promise<Credential[]> {
    const verification = receipt.session()
    // The wallet provider's attestations, put in the credential request as they came.
    const attestations: AttestationInPlace[] = []
    const { credential_endpoint: credentialEndpoint } = resolvedCredentialOffer.metadata.credentialIssuer
    const attest = attestKeys({
      inPlace: (attestation) => {
        attestations.push(attestation)
      },
      log: (attestation) => {
        exchange.keyAttestations = [...(exchange.keyAttestations ?? []), attestation]
      },
      report: (...findings) => {
        recorder.report(...findings)
      },
      metadataOf: (id, proofType) =>
        resolvedCredentialOffer.offeredCredentialConfigurations[id]?.proof_types_supported?.[proofType],
    })
    const response = await recorder.step('issuance', async (): Promise<Issued> => {
      const { metadata, offeredCredentialConfigurations } = resolvedCredentialOffer
      const plan = planEncryption(metadata.credentialIssuer, options.encrypt === true)
      const targets = planCredentialRequests(
        options.credentialConfigurationIds,
        Object.keys(offeredCredentialConfigurations),
        credentialIdentifiers(token.accessTokenResponse),
        options.authorizationDetails === true,
      )
      const issued: Issued = { credentials: [], deferredCredentials: [], dpop: token.dpop }
      let cNonce = token.cNonce
      for (const { credentialConfigurationIds, credentialIdentifier } of targets) {
        const rewrites: RequestRewrite[] = [
          ...(credentialIdentifier
            ? [{ kind: 'credential_identifier' as const, credentialEndpoint, credentialIdentifier }]
            : []),
          ...(attester?.type === 'wallet_provider'
            ? [{ kind: 'key_attestation' as const, credentialEndpoint, attestations }]
            : []),
        ]
        let response: CredentialResponse
        try {
          // Credo sees the offer without the issuer's encryption metadata, so medusa's fetch layer alone encrypts.
          response = await details.during(rewrites, () =>
            encryption.during(plan, () =>
              verification.during(() =>
                holder.requestCredentials({
                  resolvedCredentialOffer: withoutEncryptionMetadata(resolvedCredentialOffer),
                  accessToken: token.accessToken,
                  ...(cNonce !== undefined && { cNonce }),
                  ...(issued.dpop !== undefined && { dpop: issued.dpop }),
                  ...(options.clientId !== undefined && { clientId: options.clientId }),
                  ...(credentialConfigurationIds && { credentialConfigurationIds }),
                  allowedProofOfPossessionSignatureAlgorithms: ['ES256'],
                  credentialBindingResolver: p256JwkBinding(attest, options.proofType),
                }),
              ),
            ),
          )
        } catch (cause) {
          // A credential Credo could not decode still has its problems reported, beside the failure.
          recorder.report(...(await verification.unstorable()))
          // medusa's own reason not to send the request, e.g. the wallet provider's failure: nothing failed at the issuer.
          if (cause instanceof IssuanceError) throw cause
          throw new IssuanceError(`Credential request failed: ${errorMessage(cause)}`, issuerResponse(cause), {
            cause,
          })
        }
        // The next request carries the nonces this one moved on.
        cNonce = response.cNonce
        issued.dpop = response.dpop ?? issued.dpop
        issued.credentials.push(...verification.withEveryType(response.credentials))
        issued.deferredCredentials.push(...response.deferredCredentials)
      }
      recorder.report(...verification.mixedTypes())
      return issued
    })

    const credentials: Credential[] = []
    // Kept with each credential, so a status check can find the issuer's Status List Aggregation later.
    const aggregationEndpoint = aggregationEndpointOf(resolvedCredentialOffer.metadata)
    // What verifying each credential found, kept with it and reported whatever strict mode says.
    const verifications = new Map<SdJwtVcRecord | MdocRecord, VerificationReport>()
    for (const { record, credentialConfiguration } of response.credentials) {
      if (!(record instanceof SdJwtVcRecord || record instanceof MdocRecord)) continue
      const report = toReport('receipt', await verification.check(record, credentialConfiguration))
      verifications.set(record, report)
      recorder.report(...report.findings)
    }
    try {
      // What the credential requests found (a response not encrypted as asked) and what verifying each credential
      // found refuse only in strict mode, before anything is stored: none of the issuance's credentials is stored and
      // the issuer hears credential_failure.
      const refused = strictRefusals(strict, exchange.findings)
      if (refused.length > 0) throw new StrictModeError(refused, { exchangeId: exchange.id })
      // Reported only: a chain that reaches no issuer trust anchor is a warning, the credential still received.
      const received = response.credentials
        .map(({ record }) => record)
        .filter((record) => record instanceof SdJwtVcRecord || record instanceof MdocRecord)
      recorder.report(...(await issuerAnchorFindings(agent.context, received, issuerAnchors)))
      // Every credential before the first is stored: with status enforced, one refused leaves the wallet as it was.
      const statusOnReceipt = await checkStatusOnReceipt(received, exchange.id)
      await recorder.step('storage', async () => {
        for (const { record, notificationId } of response.credentials) {
          const found = (record instanceof SdJwtVcRecord || record instanceof MdocRecord) && statusOnReceipt.get(record)
          if (found) {
            record.metadata.set(STATUS_ON_RECEIPT_METADATA_KEY, { ...found, checkedAt: found.checkedAt.toISOString() })
          }
          // Kept with the credential, so deleting it later can tell the issuer.
          const context = toNotificationContext(resolvedCredentialOffer.metadata, notificationId, token)
          if (context) record.metadata.set(NOTIFICATION_METADATA_KEY, context)
          if (aggregationEndpoint) record.metadata.set(AGGREGATION_METADATA_KEY, { endpoint: aggregationEndpoint })
          const report = (record instanceof SdJwtVcRecord || record instanceof MdocRecord) && verifications.get(record)
          if (report) keepReport(record, report)
          const credential = await store(record)
          credentials.push(credential)
          exchange.credentialIds.push(credential.id)
        }
      })
    } finally {
      // Before the outcome below: whatever it is, the issuer learns which credentials the wallet kept.
      await notify(resolvedCredentialOffer, token, response, credentials.length)
    }
    if (response.deferredCredentials.length > 0) {
      const deferred = response.deferredCredentials.map(({ credentialConfigurationId, transactionId, interval }) => ({
        credentialConfigurationId,
        transactionId,
        interval,
      }))
      throw new IssuanceError(
        `The issuer deferred ${deferred.map((entry) => entry.credentialConfigurationId).join(', ')}; medusa does not support deferred issuance yet${credentials.length > 0 ? ` (stored ${credentials.length} credential(s) issued immediately)` : ''}`,
        deferred,
      )
    }
    if (credentials.length === 0) throw new IssuanceError('The issuer returned no credential', undefined)
    return credentials
  }

  /**
   * Tells the issuer's notification endpoint (OpenID4VCI 1.0 Section 11) what became of each credential response
   * that carries a `notification_id`: the first `stored` were stored (`credential_accepted`), the rest were not
   * (`credential_failure`). The credentials are in the wallet whatever the issuer answers, so a failed notification
   * only leaves its error on the `notification` step.
   */
  async function notify(
    resolvedCredentialOffer: CredoOffer,
    token: Token,
    response: Issued,
    stored: number,
  ): Promise<void> {
    const { metadata } = resolvedCredentialOffer
    if (metadata.credentialIssuer.notification_endpoint === undefined) return
    // The credential requests may have moved the DPoP nonce on since the token request.
    const dpop = response.dpop ?? token.dpop
    for (const [index, { notificationId }] of response.credentials.entries()) {
      if (notificationId === undefined) continue
      const notificationEvent = index < stored ? 'credential_accepted' : 'credential_failure'
      await recorder
        .step('notification', () =>
          sendNotification(agent, {
            metadata,
            notificationId,
            notificationEvent,
            accessToken: token.accessToken,
            ...(dpop !== undefined && { dpop }),
          }),
        )
        .catch((error: unknown) => {
          recorder.report({
            code: 'issuance.notification_failed',
            severity: 'warning',
            message: `the issuer was not notified (${notificationEvent}): ${errorMessage(error)}`,
            spec: 'OpenID4VCI 1.0 §11',
            step: 'notification',
            area: 'issuance',
          })
        })
    }
  }

  async function authorize(offer: ResolvedOffer, options: AuthorizationOptions): Promise<StartedAuthorization> {
    const resolvedCredentialOffer = credoOfferFor(offer)
    if (!offer.grants.authorizationCode) throw new IssuanceError('The offer has no authorization_code grant', undefined)
    if (options.proofType) {
      assertProofTypeOffered(resolvedCredentialOffer, options.credentialConfigurationIds, options.proofType)
    }
    const sessionOptions = {
      ...options,
      clientId: options.clientId ?? DEFAULT_CLIENT_ID,
      redirectUri: options.redirectUri ?? DEFAULT_REDIRECT_URI,
    }
    // Credo scopes the request to every offered configuration; narrow it to the requested ones.
    const scope = options.credentialConfigurationIds
      ?.map((id) => resolvedCredentialOffer.offeredCredentialConfigurations[id]?.scope)
      .filter((candidate) => candidate !== undefined)
    const scoped = scope
      ? scope.length > 0
      : Object.values(resolvedCredentialOffer.offeredCredentialConfigurations).some(
          (entry) => entry.scope !== undefined,
        )

    return recorder.step('authorization', async () => {
      let request: Awaited<ReturnType<typeof holder.resolveOpenId4VciAuthorizationRequest>>
      const rewrite = options.authorizationDetails
        ? authorizationDetailsRewrite(
            resolvedCredentialOffer,
            options.credentialConfigurationIds,
            'pushed_authorization_request_endpoint',
          )
        : undefined
      const issuerState = issuerStateRewrite(resolvedCredentialOffer)
      const noScope: RequestRewrite | undefined = scoped
        ? undefined
        : { kind: 'no_scope', endpoints: authorizationEndpoints(resolvedCredentialOffer) }
      const state = newState()
      try {
        request = await details.during(
          [rewrite, issuerState, noScope].filter((entry) => entry !== undefined),
          () =>
            holder.resolveOpenId4VciAuthorizationRequest(resolvedCredentialOffer, {
              clientId: sessionOptions.clientId,
              redirectUri: sessionOptions.redirectUri,
              state,
              ...(scoped ? scope && { scope } : { scope: [NO_SCOPE] }),
            }),
        )
      } catch (cause) {
        // Credo 0.8.0-alpha refuses interactive authorization itself (`STANDARDS.md`, To confirm).
        if (/Interactive Authorization is not supported/.test(errorMessage(cause))) {
          throw new IssuanceError(PRESENTATION_DURING_ISSUANCE('interactive authorization endpoint'), undefined, {
            cause,
          })
        }
        throw new IssuanceError(`Authorization request failed: ${errorMessage(cause)}`, issuerResponse(cause), {
          cause,
        })
      }
      if (!('authorizationRequestUrl' in request)) {
        throw new IssuanceError(PRESENTATION_DURING_ISSUANCE('authorization challenge endpoint'), undefined)
      }
      const authorizationUrl = withoutStandInScope(request.authorizationRequestUrl)
      return {
        authorizationUrl: rewrite
          ? withAuthorizationDetails(authorizationUrl, rewrite.authorizationDetails)
          : authorizationUrl,
        session: toAuthorizationSession(
          resolvedCredentialOffer,
          sessionOptions,
          { codeVerifier: request.codeVerifier, state },
          request.dpop,
        ),
      }
    })
  }

  /**
   * Checks the `state` of the authorization response before its code is used. An error response has no code to protect:
   * its own error, which the caller reads next, is the failure, the finding kept. Strict mode for `issuance` refuses a
   * wrong `state`. Without it, the response is still used, with the finding, where someone else's code could not
   * be redeemed: `followed`, medusa itself was redirected to it from the URL it opened, or the session has a PKCE code
   * verifier, which the token endpoint compares with the challenge the code was issued for (RFC 7636 §4.6). A URL handed
   * in for a session without PKCE is refused: `state` is then all that ties the code to this login (RFC 6749 §10.12).
   */
  function checkState(exchange: Exchange, session: AuthorizationSession, redirectUrl: string, followed: boolean) {
    const finding = stateFinding(redirectUrl, session.state)
    if (!finding) return
    recorder.report(finding)
    if (!new URL(redirectUrl).searchParams.has('code')) return
    const refused = strictRefusals(strict, [finding])
    if (refused.length > 0) throw new StrictModeError(refused, { exchangeId: exchange.id })
    if (followed || session.codeVerifier !== undefined) return
    throw new IssuanceError(
      `Authorization refused: ${finding.message}. The authorization server supports no PKCE, so its code could be someone else's`,
      undefined,
    )
  }

  async function complete(
    exchange: Exchange,
    session: AuthorizationSession,
    redirectUrl: string,
    { followed = false } = {},
  ) {
    const { resolvedCredentialOffer, dpop } = fromAuthorizationSession(session)
    const token = await recorder.step('authorization', async () => {
      checkState(exchange, session, redirectUrl, followed)
      let code: string
      try {
        code = holder.parseAuthorizationCodeFromAuthorizationResponse({
          authorizationResponseRedirectUrl: redirectUrl,
          resolvedCredentialOffer,
        }).authorizationCode
      } catch (cause) {
        throw new IssuanceError(`Authorization failed: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
      }

      return requestToken(
        exchange,
        AUTHORIZATION_CODE_GRANT,
        (offer) =>
          holder.requestToken({
            resolvedCredentialOffer: offer,
            code,
            clientId: session.clientId,
            redirectUri: session.redirectUri,
            ...(session.codeVerifier !== undefined && { codeVerifier: session.codeVerifier }),
            ...(dpop !== undefined && { dpop }),
          }),
        resolvedCredentialOffer,
      )
    })
    return requestAndStore(exchange, resolvedCredentialOffer, token, session)
  }

  return {
    async resolveOffer(offerUri) {
      const exchange = newExchange('issuance', { offer: offerUri })
      return recorder.record(exchange, async () => {
        try {
          const offer = await recorder.step('offer', async () => {
            // medusa's own checks first, which never throw, so every problem is reported even when Credo fails below.
            const assessment = await assessIssuer(offerUri, {
              fetch: agent.config.agentDependencies.fetch,
              allowInsecureHttp: agent.config.allowInsecureHttpUrls,
              verifySignedMetadata: createSignedMetadataVerifier(agent.context, { anchors: issuerAnchors }),
            })
            const findings = recorder.report(...assessment.findings)
            try {
              const resolved = await documents.during(assessment.answers, () =>
                holder.resolveCredentialOffer(assessment.offerUri ?? offerUri.trim()),
              )
              const { issuerMetadata } = assessment
              const credo = issuerMetadata ? withMetadataAsServed(resolved, issuerMetadata) : resolved
              return toResolvedOffer(credo, { findings, documents: assessment.documents })
            } catch (cause) {
              throw new OfferResolutionError(`Could not resolve the credential offer: ${errorMessage(cause)}`, {
                cause,
              })
            }
          })
          exchange.counterparty = offer.credentialIssuer
          offerExchanges.set(offer, exchange)
          return offer
        } catch (error) {
          settle(exchange, error)
          if (error instanceof OfferResolutionError) {
            error.exchangeId = exchange.id
            error.findings = [...exchange.findings]
          }
          await persist(exchange)
          throw error
        }
      })
    },

    async receivePreAuthorized(offer, options = {}) {
      const resolvedCredentialOffer = credoOfferFor(offer)
      const exchange = exchangeFor(offer)
      return runFor(resolvedCredentialOffer, exchange, async () => {
        await preflight(exchange, resolvedCredentialOffer)
        const preAuthorized = offer.grants.preAuthorizedCode
        if (!preAuthorized) throw new IssuanceError('The offer has no pre-authorized_code grant', undefined)
        if (options.proofType) {
          assertProofTypeOffered(resolvedCredentialOffer, options.credentialConfigurationIds, options.proofType)
        }
        if (preAuthorized.txCode && options.txCode === undefined) throw new TxCodeRequiredError(preAuthorized.txCode)

        const rewrite = options.authorizationDetails
          ? authorizationDetailsRewrite(resolvedCredentialOffer, options.credentialConfigurationIds, 'token_endpoint')
          : undefined
        const token = await recorder.step('authorization', () =>
          requestToken(
            exchange,
            PRE_AUTHORIZED_GRANT,
            (offer) =>
              details.during(rewrite ? [rewrite] : [], () =>
                holder.requestToken({
                  resolvedCredentialOffer: offer,
                  ...(options.txCode !== undefined && { txCode: options.txCode }),
                }),
              ),
            resolvedCredentialOffer,
          ),
        )
        return requestAndStore(exchange, resolvedCredentialOffer, token, options)
      })
    },

    async startAuthorization(offer, options = {}) {
      credoOfferFor(offer)
      const exchange = exchangeFor(offer)
      return runFor(
        credoOfferFor(offer),
        exchange,
        async () => {
          await preflight(exchange, credoOfferFor(offer))
          const { authorizationUrl, session } = await authorize(offer, options)
          return { authorizationUrl, session: { ...session, exchangeId: exchange.id } }
        },
        { pending: true },
      )
    },

    async completeAuthorization(session, redirectUrl) {
      const { resolvedCredentialOffer } = fromAuthorizationSession(session)
      // A URL that is not the redirect leaves the exchange pending, so the frontend can ask for it again.
      if (!isRedirectToWallet(redirectUrl, session.redirectUri)) {
        throw new IssuanceError(`${redirectUrl} is not a redirect to ${session.redirectUri}`, undefined)
      }
      const exchange = await resume(session)
      return runFor(resolvedCredentialOffer, exchange, async () => {
        // Trust was resolved by startAuthorization, unless its exchange is gone; strict mode is checked again.
        await preflight(exchange, resolvedCredentialOffer)
        return complete(exchange, session, redirectUrl)
      })
    },

    async receiveWithAuthorization(offer, options = {}) {
      credoOfferFor(offer)
      const exchange = exchangeFor(offer)
      return runFor(credoOfferFor(offer), exchange, async () => {
        await preflight(exchange, credoOfferFor(offer))
        const { authorizationUrl, session } = await authorize(offer, options)
        const redirectUrl = await recorder.step('authorization', () =>
          followAuthorizationRedirects(authorizationUrl, session.redirectUri, {
            fetch: agent.config.agentDependencies.fetch,
            allowInsecureHttp: agent.config.allowInsecureHttpUrls,
          }),
        )
        return complete(exchange, session, redirectUrl, { followed: true })
      })
    },
  }
}
