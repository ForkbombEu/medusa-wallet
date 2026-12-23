import { Kms, MdocRecord, TypedArrayEncoder } from '@credo-ts/core'
import type { OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import type { MedusaAgent } from '../agent.js'
import { NoMatchingCredentialError, PresentationError, PresentationRequestError, StrictModeError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import type { Exchange } from '../exchanges/types.js'
import type { FederationTrustAnchor } from '../federation/types.js'
import { type Finding, type StrictMode, strictRefusals } from '../findings.js'
import {
  keyReused,
  type PresentedCredential,
  presentationFindings,
  requestFindings,
  responseEncryptionKeys,
} from './checks.js'
import { defaultPresentationChoice } from './choice.js'
import { answeredPayload, dcqlShapeFindings, requestDcql, valuesFindings } from './dcql.js'
import { asErrorDescription, responseEncryptionJwk, sendErrorResponse } from './error-response.js'
import {
  haipRequestFindings,
  haipRequestReport,
  isHaipRequestUri,
  profileExchange,
  resolvedHaipRequest,
  unresolvedHaipRequest,
} from './haip.js'
import { decodeVpToken, encryptionLog, requestLog, transactionDataHashes, verificationOf } from './log.js'
import { requestFinding, stateFor, toResolvedRequest } from './request.js'
import {
  decodeRequestUnverified,
  describeRequestFailure,
  joseHeader,
  requestErrorCode,
  requestObjectJwt,
  requestUriErrorBody,
} from './request-errors.js'
import {
  newRequestUriPost,
  postRequestUri,
  type RequestUriPost,
  type RequestUriPostOptions,
  requestUriMethod,
} from './request-uri-post.js'
import {
  resolveAuthorizationRequest,
  type VerifierTrustOptions,
  withClientIdAsSent,
  withStandInClientId,
  withTransactionDataAsSent,
  withVerifierMetadata,
} from './resolve.js'
import { revealResponsePlaintext } from './response.js'
import { planPresentation } from './selection.js'
import { answerableRequest } from './tolerance.js'
import {
  browserHeadersFinding,
  trustedAuthorityUrls,
  type UserAgentControl,
  type VerifierTransport,
} from './transport.js'
import {
  type DeclineResult,
  PRESENTATION_ERROR_CODES,
  type PresentationChoice,
  type PresentationErrorCode,
  type PresentationResult,
  type ResolvedPresentationRequest,
  type SentErrorResponse,
} from './types.js'
import { responseTypeRefusal, withExchange } from './unsupported.js'
import { createVerifierKeyStore } from './verifier-keys.js'

export interface ResolveRequestOptions {
  /**
   * When the request cannot be resolved but names a `response_uri`, tell the verifier: an Authorization Error Response
   * (OpenID4VP 1.0 §8.5) with the failure's `errorCode`, encrypted for `direct_post.jwt` when the request gives a key,
   * sent in the same exchange; `PresentationRequestError.sentErrorResponse` says how it went. Off by default: §15.1 has
   * the wallet ask the user before it answers with an error, so the frontends ask first (an opt-in flag or switch).
   */
  notifyVerifier?: boolean
  /**
   * For a request by reference with `request_uri_method=post` (OpenID4VP 1.0 §5.10): what medusa sends the
   * `request_uri`. Default everything: `wallet_metadata` with an ephemeral encryption key, and a `wallet_nonce`.
   * Turning parts off is for negative tests.
   */
  requestUriPost?: RequestUriPostOptions
  /**
   * DCQL queries by `scope` value (OpenID4VP 1.0 §5.5), from the frontends' settings: a request that asks by a scope
   * is answered with the query mapped to its whole `scope` value. None by default, so such a request fails with
   * PresentationRequestError (`invalid_scope`).
   */
  scopes?: Readonly<Record<string, unknown>>
}

export interface PresentOptions {
  /** What to present; default `defaultPresentationChoice(request)`: the first candidate of each needed query. */
  choice?: PresentationChoice
  /**
   * When presenting fails before anything is sent for a reason the request is answerable for (no credential satisfies
   * it: `access_denied`; `transaction_data` medusa cannot sign: `invalid_transaction_data`), tell the verifier with an
   * Authorization Error Response carrying the error's `errorCode`, as ResolveRequestOptions.notifyVerifier. A choice
   * the caller got wrong tells the verifier nothing.
   */
  notifyVerifier?: boolean
}

export interface DeclineOptions {
  /** The OpenID4VP 1.0 §8.5 code to send; default `access_denied`. */
  error?: PresentationErrorCode
  /** `error_description`, sent as given. */
  errorDescription?: string
}

/**
 * OpenID4VP 1.0 presentation with DCQL: `direct_post` and `direct_post.jwt`, requests plain, by value or by reference.
 *
 * Each `present` or `decline` call is one `verification` exchange, starting with the `request` step `resolveRequest`
 * recorded, and stored whatever its outcome: a request resolved and never answered leaves nothing, unless resolving it
 * failed (its failed exchange is stored, and PresentationRequestError names it). Answering one resolved request twice
 * logs two exchanges; the verifier is likely to refuse the second.
 */
export interface Presentation {
  /**
   * Parses an authorization request URI (`openid4vp://`, `haip-vp://`, `https://`..., any scheme; by value, by
   * reference or plain), fetches and verifies its Request Object, reports the verifier and whether the trust policy
   * trusts it (report only), and matches its DCQL query against the wallet's credentials. Unmatched queries are
   * reported, not errors. Fails with PresentationRequestError, carrying every finding made before the failure.
   */
  resolveRequest(requestUri: string, options?: ResolveRequestOptions): Promise<ResolvedPresentationRequest>
  /**
   * Presents the chosen credentials, disclosing the chosen claims, with a key binding (KB-JWT, mdoc DeviceAuth) to
   * the request's nonce and client id, and the `transaction_data` hashes in the presentation of the first query each
   * entry names that the choice answers. Fails with NoMatchingCredentialError when no credential satisfies a needed
   * query, PresentationError when the choice is not one the request accepts, the presentation cannot be built or
   * sent, or the verifier refuses it (non-2xx).
   */
  present(request: ResolvedPresentationRequest, options?: PresentOptions): Promise<PresentationResult>
  /**
   * Declines the request: sends the verifier an Authorization Error Response (OpenID4VP 1.0 §8.5), encrypted for
   * `direct_post.jwt`, `access_denied` unless `options.error` says otherwise. Fails with PresentationError when it
   * cannot be sent or the verifier refuses it (non-2xx).
   */
  decline(request: ResolvedPresentationRequest, options?: DeclineOptions): Promise<DeclineResult>
}

export interface PresentationExchanges {
  recorder: ExchangeRecorder
  store: ExchangeStore
  /** What verifiers are checked against (`VerifierTrust`), apart from the policy credentials are verified with. */
  verifierTrust: VerifierTrustOptions
  /** Strict mode: with it on for `presentation`, a request with an `error` finding is refused (StrictModeError). */
  strict: StrictMode
  /** Where requests to `request_uri` and `response_uri` go out minimal, and `trusted_authorities` URLs never do. */
  transport?: VerifierTransport
  /** What the platform lets the wallet do with `User-Agent`; `runtime` adds `vp.transport.browser_headers`. */
  userAgent?: UserAgentControl
  /** The trust anchors an `openid_federation` trusted authority of a DCQL query is checked with; none by default. */
  federationTrustAnchors?: readonly FederationTrustAnchor[]
  allowInsecureHttp?: boolean
}

/**
 * The OpenID4VP 1.0 §8.5 code a request refused by strict mode maps to: `invalid_transaction_data` for a
 * `transaction_data` finding, `invalid_request_object` for one about the Request Object (a signature that does not
 * verify, `trust.verifier.signature_invalid`, included), `invalid_request` otherwise: `client_metadata`, a client id
 * its signer does not match, a pre-registered verifier and the verifier's trust (area `trust`) included, since §8.5
 * gives `invalid_client` to `client_metadata` conflicts with metadata the wallet knows only.
 */
export function strictErrorCode(findings: readonly Finding[]): PresentationErrorCode {
  if (findings.some((finding) => finding.code.startsWith('vp.transaction_data.'))) return 'invalid_transaction_data'
  const aboutRequestObject = ({ code }: Finding) =>
    code.startsWith('vp.request_object.') || code === 'trust.verifier.signature_invalid'
  if (findings.some(aboutRequestObject)) return 'invalid_request_object'
  // §8.5 gives `invalid_client` to client_metadata conflicts only; a verifier that does not meet its Client Identifier
  // Prefix's trust requirements is `invalid_request` ("requirements of a certain prefix were violated").
  return 'invalid_request'
}

/** The `request_uri` parameter of an authorization request URI, if it has one. */
function requestUriOf(uri: string): string | undefined {
  try {
    return new URL(uri).searchParams.get('request_uri') ?? undefined
  } catch {
    return undefined
  }
}

/** Whether resolving failed because Credo's `dcql` refused the query's shape (a valibot or DCQL parse error). */
const refusedByDcql = (error: unknown): boolean =>
  error instanceof Error &&
  (/^(ValiError|DcqlError|DcqlParseError)$/.test(error.name) ||
    /^(ValiError|DcqlError|DcqlParseError)$/.test(error.constructor.name) ||
    refusedByDcql(error.cause))

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const VP = 'OpenID4VP 1.0'
const NO_ENCRYPTION_KEY =
  'the request gives no key to encrypt a direct_post.jwt response to: client_metadata.jwks has no ECDH-ES key'

/**
 * Credo 0.8.0-alpha's OpenID4VP holder resolves, matches and presents; core adds what it lacks: the domain mapping, the
 * checks of a choice, verifier trust as a report, Authorization Error Responses, and the exchange log.
 */
export function createPresentation(
  agent: MedusaAgent,
  {
    recorder,
    store,
    verifierTrust,
    strict,
    transport,
    userAgent = 'runtime',
    federationTrustAnchors = [],
    allowInsecureHttp = false,
  }: PresentationExchanges,
): Presentation {
  const holder = agent.openid4vc.holder
  const verifierKeys = createVerifierKeyStore(agent)
  // The exchange each resolved request started, holding its request step.
  const requestExchanges = new WeakMap<ResolvedPresentationRequest, Exchange>()

  // Storing the log must never mask the outcome of the flow it records.
  async function persist(exchange: Exchange): Promise<void> {
    try {
      await store.save(exchange)
    } catch {
      // The flow's own result or error wins.
    }
  }

  // The credential issuer a credential came from: the counterparty of the issuance that stored it.
  async function issuedBy(credentialId: string): Promise<string | undefined> {
    const issuances = await store.list({ kind: 'issuance' })
    return issuances.find((exchange) => exchange.credentialIds.includes(credentialId))?.counterparty
  }

  /** The HAIP 1.0 report of what was sent for `request`, kept on the exchange and reported once; report only. */
  function profile(exchange: Exchange, request: ResolvedPresentationRequest): void {
    if (exchange.findings.some(({ code }) => code === 'haip.met' || code === 'haip.not_met')) return
    recorder.report(...profileExchange(exchange, request))
  }

  /** The HAIP 1.0 report of a request that failed to resolve, from what can be read of it, kept and reported. */
  function profileUnresolved(exchange: Exchange, uri: string): void {
    const jwt = requestObjectJwt(uri, exchange)
    const request = unresolvedHaipRequest(
      uri,
      decodeRequestUnverified(uri, exchange),
      jwt === undefined ? undefined : joseHeader(jwt),
    )
    if (!request) return
    const haip = haipRequestReport(request)
    exchange.profiles = { ...exchange.profiles, haip }
    recorder.report(...haipRequestFindings(haip, isHaipRequestUri(uri)))
  }

  /** Marks what is sent to `request`'s `response_uri` minimal, and its `trusted_authorities` URLs never fetched. */
  function markEndpoints(request: ResolvedPresentationRequest): void {
    transport?.endpoint(request.responseUri)
    transport?.forbid(trustedAuthorityUrls(request.queries))
  }

  /** Runs one answer to `request` as `exchange` and stores it, whatever the outcome. */
  function run<T>(exchange: Exchange, request: ResolvedPresentationRequest, task: () => Promise<T>): Promise<T> {
    return recorder.record(exchange, async () => {
      transport?.clear()
      markEndpoints(request)
      try {
        const result = await task()
        settle(exchange)
        return result
      } catch (error) {
        // What failed after something was sent (a refused presentation, a failure told to the verifier) is profiled.
        profile(exchange, request)
        settle(exchange, error)
        throw error
      } finally {
        transport?.clear()
        await persist(exchange)
      }
    })
  }

  // A fresh exchange for each answer, starting with the request step of `request`; answering twice copies it.
  function exchangeFor(request: ResolvedPresentationRequest): Exchange {
    const resolved = requestExchanges.get(request)
    if (resolved) return { ...structuredClone(resolved), id: crypto.randomUUID() }
    return newExchange('verification', {
      counterparty: request.verifier.clientId,
      verifierTrust: request.verifier.trust,
      findings: [...request.findings],
      ...(request.profiles && { profiles: request.profiles }),
    })
  }

  /**
   * What the request breaks or does that Credo does not check (`checks.ts`), and a response encryption key an earlier
   * request carried, from the request as Credo resolved it and the `request_uri` answer the step recorded.
   */
  async function checkRequest(
    request: ResolvedPresentationRequest,
    credo: OpenId4VpResolvedAuthorizationRequest,
    exchange: Exchange,
  ) {
    const payload = credo.authorizationRequestPayload as Record<string, unknown>
    const delivery = request.requestDelivery
    const answer =
      delivery.type === 'by_reference'
        ? exchange.steps
            .flatMap((step) => step.messages)
            .findLast((message) => message.request.url === delivery.requestUri && message.response)
        : undefined
    const found = requestFindings({
      payload,
      signed: credo.signedAuthorizationRequest !== undefined,
      delivery,
      ...(answer?.response && { requestObjectContentType: answer.response.headers['content-type'] ?? null }),
      responseMode: request.responseMode,
      queries: request.queries,
      transactionData: request.transactionData,
      now: Date.now(),
    })
    for (const jwk of responseEncryptionKeys(payload)) {
      let thumbprint: string
      try {
        thumbprint = TypedArrayEncoder.toBase64Url(Kms.PublicJwk.fromUnknown(jwk).getJwkThumbprint('sha-256'))
      } catch {
        continue
      }
      // A key another request carried; the same request resolved again (inspect, then present) is no reuse.
      const session = { clientId: request.verifier.clientId, nonce: request.nonce }
      if (await verifierKeys.usedByAnotherRequest(thumbprint, session)) found.push(keyReused(thumbprint, jwk.kid))
    }
    return found
  }

  /** What the wallet presented, as `vp_formats_supported` sees it: the issuer's and the key binding's algorithms. */
  function presentedCredentials(state: ReturnType<typeof stateFor>, choice: PresentationChoice): PresentedCredential[] {
    return Object.entries(choice.credentials).flatMap(([queryId, { credentialId }]): PresentedCredential[] => {
      const record = state.candidates.get(queryId)?.get(credentialId)?.record
      if (!record) return []
      if (record instanceof MdocRecord) {
        return [{ queryId, format: 'mso_mdoc' as const, issuerAlg: record.firstCredential.alg, holderAlg: 'ES256' }]
      }
      const alg = (record.firstCredential.header as Record<string, unknown>).alg
      return [
        {
          queryId,
          format: 'dc+sd-jwt' as const,
          issuerAlg: typeof alg === 'string' ? alg : undefined,
          holderAlg: 'ES256',
        },
      ]
    })
  }

  /** Tells the verifier why, in the `presentation` step, when the caller asked for it. */
  function notify(
    exchange: Exchange,
    request: Record<string, unknown> | undefined,
    error: PresentationErrorCode,
    description: string | undefined,
  ): Promise<SentErrorResponse> {
    if (!request) return Promise.resolve({ error, failure: 'the request could not be read: no response_uri known' })
    const errorDescription = description === undefined ? undefined : asErrorDescription(description)
    return recorder.step('presentation', () => sendErrorResponse(agent, { request, error, errorDescription, exchange }))
  }

  /** The failure of a resolution, as PresentationRequestError naming its exchange, once the verifier was told. */
  async function requestFailure(
    error: unknown,
    uri: string,
    exchange: Exchange,
    notifyVerifier: boolean,
    post: RequestUriPost | undefined,
  ): Promise<PresentationRequestError> {
    const request = decodeRequestUnverified(uri, exchange)
    // Already logged in full when the request was checked before it was refused.
    exchange.verification ??= {
      request: { ...requestLog(uri, exchange, request), ...(post && { requestUriPost: post.log }) },
    }
    // A request medusa refuses by design is named, whatever else fails it.
    const named = responseTypeRefusal(request?.response_type)
    // A query Credo refuses outright: say which rule it breaks, rather than the validator's message.
    const shape = refusedByDcql(error) ? dcqlShapeFindings(request) : []
    recorder.report(...shape)
    const failure = named
      ? withExchange(named, { response: requestUriErrorBody(uri, exchange), cause: error })
      : shape.length > 0
        ? new PresentationRequestError(
            `The DCQL query breaks ${shape.map(({ spec }) => spec).join(', ')}: ${shape.map(({ message }) => message).join('; ')}`,
            'invalid_request',
            { cause: error },
          )
        : error instanceof PresentationRequestError
          ? error
          : new PresentationRequestError(
              `Could not resolve the authorization request: ${describeRequestFailure(error)}`,
              requestErrorCode(error, request),
              { response: requestUriErrorBody(uri, exchange), cause: error },
            )
    const sentErrorResponse = notifyVerifier
      ? await notify(exchange, request, failure.errorCode, failure.message)
      : undefined
    return withExchange(failure, {
      exchangeId: exchange.id,
      response: failure.response,
      ...(sentErrorResponse && { sentErrorResponse }),
      cause: failure.cause ?? failure,
    })
  }

  /**
   * A request strict mode refuses: StrictModeError naming its exchange, once the verifier was told, only when the
   * caller asked for it (`notifyVerifier`), as for any other failure to resolve.
   */
  async function strictFailure(
    refused: Finding[],
    exchange: Exchange,
    request: Record<string, unknown>,
    notifyVerifier: boolean,
  ): Promise<StrictModeError> {
    const errorCode = strictErrorCode(refused)
    const unsent = new StrictModeError(refused, { errorCode })
    const sentErrorResponse = notifyVerifier ? await notify(exchange, request, errorCode, unsent.message) : undefined
    return new StrictModeError(refused, {
      exchangeId: exchange.id,
      errorCode,
      ...(sentErrorResponse && { sentErrorResponse }),
    })
  }

  /** A failure before anything was sent, naming its exchange, once the verifier was told when it is answerable. */
  async function presentFailure(
    error: unknown,
    exchange: Exchange,
    request: Record<string, unknown>,
    notifyVerifier: boolean,
  ): Promise<unknown> {
    if (error instanceof NoMatchingCredentialError) {
      // As a decline sends it, so that the verifier cannot tell a credential whose `values` differ, or none at all,
      // from a user who refused (OpenID4VP 1.0 §15.4.1): access_denied with no description.
      const sentErrorResponse = notifyVerifier
        ? await notify(
            exchange,
            request,
            error.errorCode,
            error.errorCode === 'access_denied' ? undefined : error.message,
          )
        : undefined
      return new NoMatchingCredentialError(error.queryIds, {
        exchangeId: exchange.id,
        errorCode: error.errorCode,
        ...(sentErrorResponse && { sentErrorResponse }),
      })
    }
    if (error instanceof PresentationError) {
      // A choice the caller got wrong carries no code, and tells the verifier nothing.
      const sentErrorResponse =
        notifyVerifier && error.errorCode ? await notify(exchange, request, error.errorCode, error.message) : undefined
      return new PresentationError(error.message, undefined, {
        exchangeId: exchange.id,
        errorCode: error.errorCode,
        ...(sentErrorResponse && { sentErrorResponse }),
      })
    }
    return error
  }

  return {
    async resolveRequest(requestUri, options = {}) {
      const uri = requestUri.trim()
      const exchange = newExchange('verification', { request: requestUri })
      // A request_uri_method=post request, POSTed by medusa (`request-uri-post.ts`).
      let post: RequestUriPost | undefined
      const requestUriParameter = requestUriOf(uri)
      // What an earlier request marked is its own: this one marks its request_uri, then its response_uri.
      transport?.clear()
      if (requestUriParameter !== undefined) transport?.endpoint(requestUriParameter)
      // What the resolution found before a failure, reported with it (a resolved request reports its own findings).
      const found: Finding[] = []
      // The request once checked in full, its findings reported.
      let checked: ResolvedPresentationRequest | undefined
      return recorder.record(exchange, async () => {
        try {
          const resolved = await recorder.step('request', async () => {
            let byValue: string | undefined
            if (requestUriMethod(uri) === 'post') {
              post = newRequestUriPost()
              const fetch = agent.config.agentDependencies.fetch
              byValue = await postRequestUri({ fetch, exchange }, uri, options.requestUriPost ?? {}, post)
            }
            const { credo, verifier } = await resolveAuthorizationRequest(
              agent.context,
              byValue ?? uri,
              verifierTrust,
              post?.log.walletNonce.received,
              found,
            )
            const dcql = await requestDcql(agent.context, credo, options.scopes, {
              fetch: agent.config.agentDependencies.fetch,
              anchors: federationTrustAnchors,
              allowInsecureHttp,
              issuedBy,
            })
            found.push(...(dcql?.findings ?? []))
            const request = toResolvedRequest(verifier, uri, answeredPayload(credo, dcql), post?.log, dcql)
            // As sent: a request by scope carries no dcql_query.
            request.raw = JSON.parse(JSON.stringify(credo.authorizationRequestPayload)) as Record<string, unknown>
            request.findings.unshift(...(post?.findings ?? []))
            markEndpoints(request)
            // No response could reach the verifier (§8.3): reported, and `present` fails before sending anything.
            const clientMetadata = (credo.authorizationRequestPayload as Record<string, unknown>).client_metadata
            if (request.responseMode === 'direct_post.jwt' && !responseEncryptionJwk(agent, clientMetadata)) {
              request.findings.push(
                requestFinding('client_metadata.encryption_key_missing', 'error', NO_ENCRYPTION_KEY, `${VP} §8.3`),
              )
            }
            request.findings.push(
              ...(dcql?.findings ?? []),
              ...valuesFindings(request.queries),
              ...(await checkRequest(request, credo, exchange)),
            )
            const haip = haipRequestReport(resolvedHaipRequest(request))
            request.profiles = { haip }
            request.findings.push(...haipRequestFindings(haip, isHaipRequestUri(uri)))
            if (userAgent === 'runtime') request.findings.push(browserHeadersFinding())
            recorder.report(...request.findings)
            checked = request
            return request
          })
          exchange.counterparty = resolved.verifier.clientId
          exchange.verifierTrust = resolved.verifier.trust
          exchange.profiles = { ...resolved.profiles }
          exchange.verification = {
            request: {
              ...requestLog(uri, exchange, resolved.raw, { request: resolved, state: stateFor(resolved) }),
              ...(post && { requestUriPost: post.log }),
            },
          }
          // Checked in full, and refused all the same: medusa answers response_type vp_token only.
          const unsupported = responseTypeRefusal(resolved.raw.response_type)
          if (unsupported) throw unsupported
          const refused = strictRefusals(strict, resolved.findings)
          if (refused.length > 0) {
            const failure = await strictFailure(refused, exchange, resolved.raw, options.notifyVerifier === true)
            profile(exchange, resolved)
            failure.profiles = exchange.profiles
            settle(exchange, failure)
            await persist(exchange)
            throw failure
          }
          requestExchanges.set(resolved, exchange)
          return resolved
        } catch (error) {
          if (error instanceof StrictModeError) throw error
          if (!checked) {
            recorder.report(...(post?.findings ?? []), ...found)
            profileUnresolved(exchange, uri)
          }
          const failure = await requestFailure(error, uri, exchange, options.notifyVerifier === true, post)
          if (checked) profile(exchange, checked)
          settle(exchange, failure)
          // The error carries what the request was found with before it failed, as the exchange log keeps it.
          failure.findings = [...exchange.findings]
          failure.profiles = exchange.profiles
          await persist(exchange)
          throw failure
        } finally {
          transport?.clear()
        }
      })
    },

    async present(request, options = {}) {
      const state = stateFor(request)
      const exchange = exchangeFor(request)
      const payload = state.credo.authorizationRequestPayload as Record<string, unknown>
      return run(exchange, request, () =>
        recorder.step('presentation', async (): Promise<PresentationResult> => {
          let plan: ReturnType<typeof planPresentation>
          try {
            // A request no credential can satisfy fails as such, whatever the choice.
            const fallback: PresentationChoice = defaultPresentationChoice(request)
            plan = planPresentation(request, state, options.choice ?? fallback)
            if (request.responseMode === 'direct_post.jwt' && !responseEncryptionJwk(agent, payload.client_metadata)) {
              throw new PresentationError(`Could not present: ${NO_ENCRYPTION_KEY}`, undefined, {
                errorCode: 'invalid_request',
              })
            }
          } catch (error) {
            throw await presentFailure(error, exchange, payload, options.notifyVerifier === true)
          }

          exchange.credentialIds = [...plan.presentedCredentialIds]
          const log = verificationOf(exchange)
          log.presentation = { choice: plan.choice }
          let result: Awaited<ReturnType<typeof holder.acceptOpenId4VpAuthorizationRequest>>
          try {
            const sent = state.credo.authorizationRequestPayload
            const answerable = answerableRequest(sent)
            const accepted = withStandInClientId(answerable)
            const answer = () =>
              holder.acceptOpenId4VpAuthorizationRequest({
                authorizationRequestPayload: accepted,
                dcql: { credentials: plan.credentials },
                ...(plan.transactionData && { transactionData: plan.transactionData }),
              })
            const accept = () => withTransactionDataAsSent(agent, sent.transaction_data, answer)
            const federationMetadata =
              request.verifier.clientIdPrefix === 'openid_federation' ? answerable.client_metadata : undefined
            result =
              typeof federationMetadata === 'object' && federationMetadata !== null
                ? await withVerifierMetadata(agent, federationMetadata as Record<string, unknown>, accept)
                : accepted === answerable
                  ? await accept()
                  : await withClientIdAsSent(agent, String(sent.client_id), accept)
          } catch (cause) {
            throw new PresentationError(`Could not present: ${errorMessage(cause)}`, undefined, {
              exchangeId: exchange.id,
              cause,
            })
          }
          const responsePayload = JSON.parse(JSON.stringify(result.authorizationResponsePayload)) as Record<
            string,
            unknown
          >
          if (request.responseMode === 'direct_post.jwt') {
            revealResponsePlaintext(exchange, request.responseUri, JSON.stringify(responsePayload))
          }
          const vpToken = decodeVpToken(request, responsePayload.vp_token)
          const transactionData = transactionDataHashes(request, plan.transactionData, plan.choice, vpToken)
          const jwe = (result.authorizationResponse as { response?: unknown }).response
          const clientMetadata = payload.client_metadata
          log.presentation = {
            choice: plan.choice,
            vpToken,
            ...(transactionData && { transactionData }),
            payload: responsePayload,
            ...(typeof jwe === 'string' && {
              encryption: encryptionLog(jwe, clientMetadata, responseEncryptionJwk(agent, clientMetadata)),
            }),
          }
          const verifierResponse = {
            status: result.serverResponse?.status ?? 0,
            body: (result.serverResponse?.body ?? null) as PresentationResult['verifierResponse']['body'],
          }
          log.verifierResponse = verifierResponse
          if (typeof result.redirectUri === 'string') log.redirectUri = result.redirectUri
          recorder.report(
            ...presentationFindings({
              clientMetadata,
              presented: presentedCredentials(state, plan.choice),
              // Only an accepted presentation is expected to carry one.
              redirected: !result.ok || typeof result.redirectUri === 'string',
            }),
          )
          profile(exchange, request)
          if (!result.ok) {
            throw new PresentationError(
              `The verifier refused the presentation: HTTP ${verifierResponse.status}`,
              verifierResponse,
              { exchangeId: exchange.id },
            )
          }
          return {
            exchangeId: exchange.id,
            ok: true,
            verifierResponse,
            ...(typeof result.redirectUri === 'string' && { redirectUri: result.redirectUri }),
            presentedCredentialIds: plan.presentedCredentialIds,
            choice: plan.choice,
            findings: [...exchange.findings],
          }
        }),
      )
    },

    async decline(request, options = {}) {
      const state = stateFor(request)
      const exchange = exchangeFor(request)
      const payload = state.credo.authorizationRequestPayload as Record<string, unknown>
      const error = options.error ?? 'access_denied'
      return run(exchange, request, () =>
        recorder.step('presentation', async (): Promise<DeclineResult> => {
          if (!(PRESENTATION_ERROR_CODES as readonly string[]).includes(error)) {
            throw new PresentationError(`${String(error)} is not an OpenID4VP 1.0 §8.5 error code`, undefined, {
              exchangeId: exchange.id,
            })
          }
          const sent = await sendErrorResponse(agent, {
            request: payload,
            error,
            errorDescription: options.errorDescription,
            exchange,
          })
          profile(exchange, request)
          if (sent.failure !== undefined || !sent.verifierResponse) {
            throw new PresentationError(`Could not decline: ${sent.failure}`, sent.verifierResponse, {
              exchangeId: exchange.id,
              sentErrorResponse: sent,
            })
          }
          const redirectUri =
            typeof sent.verifierResponse.body === 'object' ? sent.verifierResponse.body?.redirect_uri : undefined
          return {
            exchangeId: exchange.id,
            error,
            ...(options.errorDescription !== undefined && { errorDescription: options.errorDescription }),
            verifierResponse: sent.verifierResponse,
            ...(typeof redirectUri === 'string' && { redirectUri }),
          }
        }),
      )
    },
  }
}
