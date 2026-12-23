import { MdocRecord, type SdJwtVcRecord } from '@credo-ts/core'
import { getOid4vcCallbacks, type OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import { getOpenid4vpClientId } from '@openid4vc/openid4vp'
import type { MedusaAgent } from '../agent.js'
import { NoMatchingCredentialError, PresentationError, PresentationRequestError, StrictModeError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import type { Exchange } from '../exchanges/types.js'
import { type Finding, type FindingSeverity, type StrictMode, strictRefusals } from '../findings.js'
import { type PresentedCredential, presentationFindings, requestFindings } from './checks.js'
import { defaultPresentationChoice } from './choice.js'
import { asErrorDescription, responseEncryptionJwk } from './error-response.js'
import { decodeVpToken, encryptionLog, transactionDataHashes, verificationOf } from './log.js'
import { matchDcqlQuery, type RawDcqlQuery } from './matching.js'
import { strictErrorCode } from './presentation.js'
import type { ResolvedRequestState } from './request.js'
import { describeRequestFailure, joseHeader, requestErrorCode } from './request-errors.js'
import {
  authenticated,
  checkVerifier,
  uncheckedVerifier,
  type VerifierCheck,
  type VerifierTrustOptions,
  withTransactionDataAsSent,
} from './resolve.js'
import { planPresentation } from './selection.js'
import {
  acceptedRequest,
  answerableRequest,
  asSent,
  criticalHeaderFindings,
  transactionDataAsSent,
} from './tolerance.js'
import { requestSigner } from './trust.js'
import type {
  DecodedPresentation,
  PresentationCandidate,
  PresentationChoice,
  PresentationCredentialSet,
  PresentationErrorCode,
  PresentationQuery,
  PresentationRequestSigner,
  PresentationTransactionData,
  ResponseEncryptionLog,
  TransactionDataHashLog,
  UnmatchedQuery,
  VerifierClientIdPrefix,
  VerifierTrust,
} from './types.js'
import {
  multisignedRefusal,
  readableParameters,
  responseTypeFindings,
  responseTypeRefusal,
  withExchange,
} from './unsupported.js'
import { checkX509Chain } from './verifier-x509.js'

/*
 * OpenID4VP over the W3C Digital Credentials API (OpenID4VP 1.0 Appendix A), in inspect mode. A web page cannot
 * register as a Digital Credentials API wallet, so medusa never answers one: it takes the request a verifier passed to
 * `navigator.credentials.get` and the origin the browser would report, checks and matches it as it would any request,
 * builds the response the wallet would hand back (`dc_api`, or `dc_api.jwt` encrypted to the verifier's key), bound
 * to the origin, and returns it for inspection. Nothing is sent. Credo 0.8.0-alpha resolves and presents DC API requests
 * (`origin`); core adds the parsing of what the page passed, the checks Credo leaves out, and the log.
 */

/** The protocol identifiers of OpenID4VP over the Digital Credentials API (OpenID4VP 1.0 Appendix A). */
export const DC_API_PROTOCOLS = ['openid4vp-v1-unsigned', 'openid4vp-v1-signed', 'openid4vp-v1-multisigned'] as const
export type DcApiProtocol = (typeof DC_API_PROTOCOLS)[number]

/** The DC API response modes (OpenID4VP 1.0 Appendix A): the response in clear, or encrypted to the verifier's key. */
export type DcApiResponseMode = 'dc_api' | 'dc_api.jwt'

export interface DcApiInspectOptions {
  /**
   * The verifier's web origin, as the browser would give it to the wallet (`https://verifier.example`, no path): what
   * `expected_origins` is checked against and the response is bound to (`origin:<origin>`).
   */
  origin: string
  /** What to present; default `defaultPresentationChoice`: the first candidate of each needed query. */
  choice?: PresentationChoice
}

/** A DC API request, resolved and matched against the wallet: also what the frontends print. */
export interface DcApiRequest {
  /** The protocol of the request inspected: as the page gave it, else the one its `data` reads as. */
  protocol: string
  /** The origin it was inspected for. */
  origin: string
  verifier: {
    /** `origin` for an unsigned request; the Request Object's prefix (`x509_hash`...) for a signed one. */
    clientIdPrefix: string
    /** `origin:<origin>` for an unsigned request, the Request Object's `client_id` for a signed one. */
    clientId: string
    /** Absent for an unsigned request. */
    signer?: PresentationRequestSigner
    trust: VerifierTrust
  }
  responseMode: DcApiResponseMode
  /** `expected_origins`, when given. */
  expectedOrigins?: string[]
  nonce: string
  state?: string
  queries: PresentationQuery[]
  credentialSets?: PresentationCredentialSet[]
  matches: Record<string, PresentationCandidate[]>
  unmatched: UnmatchedQuery[]
  transactionData?: PresentationTransactionData[]
  /** What medusa found resolving it (area `presentation`, step `request`), also kept in `Exchange.findings`. */
  findings: Finding[]
  /** The request's parameters: the Request Object's claims for a signed request, `data` for an unsigned one. */
  raw: Record<string, unknown>
}

/** What the wallet would hand back to the page, never sent: medusa inspects the response, it does not answer. */
export interface DcApiInspection {
  /** The `verification` exchange that logged it. */
  exchangeId: string
  request: DcApiRequest
  /** What was presented, defaults applied. */
  choice: PresentationChoice
  presentedCredentialIds: string[]
  /**
   * The credential the page would get, `{ protocol, data }`: `data` is the Authorization Response, `{ vp_token }` for
   * `dc_api`, `{ response: <JWE> }` for `dc_api.jwt` (OpenID4VP 1.0 Appendix A).
   */
  response: { protocol: string; data: Record<string, unknown> }
  /** The response's parameters as JSON (`vp_token`, `state`): for `dc_api.jwt` what is encrypted. */
  payload: Record<string, unknown>
  /** `vp_token`, per query id, each presentation decoded. */
  vpToken: Record<string, DecodedPresentation[]>
  /** What the presentations are bound to, `origin:<origin>`: the KB-JWT `aud`, and the mdoc SessionTranscript's origin. */
  audience: string
  transactionData?: TransactionDataHashLog[]
  /** For `dc_api.jwt`. */
  encryption?: ResponseEncryptionLog
  /** Every finding of the exchange, those of the request first. */
  findings: Finding[]
}

/** Inspects OpenID4VP requests over the Digital Credentials API. */
export interface DcApiInspector {
  /**
   * Parses the request a page passed to `navigator.credentials.get` (JSON text or its value: the whole options
   * `{ digital: { requests } }`, the `requests` list, one `{ protocol, data }`, or `data` alone), checks it for
   * `options.origin`, matches its DCQL query against the wallet, and builds the response, which it returns instead
   * of sending; one `verification` exchange logs it, settled `succeeded` once the response is built. What would fail
   * fails as `resolveRequest` and `present` do, naming the exchange, which keeps the Error Response the wallet would
   * return (`verification.errorResponse`, never sent): PresentationRequestError (UnsupportedPresentationRequestError
   * for a multi-signed request or a `response_type` other than `vp_token`), StrictModeError, NoMatchingCredentialError,
   * PresentationError.
   */
  inspect(request: unknown, options: DcApiInspectOptions): Promise<DcApiInspection>
}

export interface DcApiExchanges {
  recorder: ExchangeRecorder
  store: ExchangeStore
  /** What verifiers are checked against: a DC API request's `x5c` chain, against the verifier trust anchors. */
  verifierTrust: VerifierTrustOptions
  strict: StrictMode
}

const VP = 'OpenID4VP 1.0'
/** The client id prefix of a verifier known by its OpenID Federation Entity Identifier (OpenID4VP 1.0 §5.9.3). */
const FEDERATION = 'openid_federation:'
const ANNEX_A = `${VP} Appendix A`
const RESPONSE_MODES: readonly string[] = ['dc_api', 'dc_api.jwt']
/** Parameters a DC API request has no use for: the response goes back through the browser, not to a URL. */
const UNUSED_PARAMETERS = ['response_uri', 'redirect_uri', 'request_uri', 'request_uri_method']

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const plainJson = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

const finding = (code: string, severity: FindingSeverity, message: string, spec: string): Finding => ({
  code: `vp.dc_api.${code}`,
  severity,
  message,
  spec,
  step: 'request',
  area: 'presentation',
})

/** Whether `value` is a web origin, `scheme://host[:port]` with nothing after it, as the browser reports one. */
export function isWebOrigin(value: string): boolean {
  try {
    const url = new URL(value)
    return url.origin !== 'null' && url.origin === value
  } catch {
    return false
  }
}

/** The shape of `data`: a Request Object in compact JWS, one in JWS JSON Serialization, or parameters in clear. */
type DataShape = 'signed' | 'multisigned' | 'unsigned'

const SHAPE_PROTOCOL: Record<DataShape, DcApiProtocol> = {
  unsigned: 'openid4vp-v1-unsigned',
  signed: 'openid4vp-v1-signed',
  multisigned: 'openid4vp-v1-multisigned',
}

/** The request picked out of what the page passed, its `data` as an object, and what reading it found. */
interface PickedRequest {
  protocol: string | undefined
  data: Record<string, unknown>
  findings: Finding[]
}

const invalidRequest = (message: string) => new PresentationRequestError(message, 'invalid_request')

/** Reads what the page passed to `navigator.credentials.get`, down to one request. */
export function pickDcApiRequest(input: unknown): PickedRequest {
  let value = input
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value)
    } catch (error) {
      throw invalidRequest(`The DC API request is not JSON: ${errorMessage(error)}`)
    }
  }
  const digital = isObject(value) && isObject(value.digital) ? value.digital : value
  const list: unknown[] = Array.isArray(digital)
    ? digital
    : isObject(digital) && Array.isArray(digital.requests)
      ? digital.requests
      : [isObject(digital) && 'protocol' in digital ? digital : { data: digital }]
  const requests = list.filter(isObject)
  const openid4vp = requests.find((request) => String(request.protocol).startsWith('openid4vp'))
  const picked = openid4vp ?? requests[0]
  if (!picked) throw invalidRequest('The DC API request holds no request: give { protocol, data }')
  const findings: Finding[] = []
  const others = requests.filter((request) => request !== picked).map((request) => String(request.protocol))
  if (others.length > 0) {
    findings.push(
      finding(
        'other_requests',
        'info',
        `the page offers ${others.length} more request${others.length === 1 ? '' : 's'} (${others.join(', ')}); medusa inspects the ${String(picked.protocol ?? 'first')} one`,
        'W3C Digital Credentials API',
      ),
    )
  }
  let data = picked.data
  if (typeof data === 'string') {
    try {
      data = JSON.parse(data)
      findings.push(
        finding('data_not_object', 'warning', 'data is a JSON string, not an object: medusa parses it', ANNEX_A),
      )
    } catch {
      // Not JSON: refused below.
    }
  }
  if (!isObject(data)) throw invalidRequest('The DC API request has no data object to read an OpenID4VP request from')
  const protocol = typeof picked.protocol === 'string' ? picked.protocol : undefined
  return { protocol, data, findings }
}

function shapeOf(data: Record<string, unknown>): DataShape {
  if (typeof data.request === 'string') return 'signed'
  if (isObject(data.request)) return 'multisigned'
  return 'unsigned'
}

/** What the protocol says against what `data` holds (A.1, A.3). */
function protocolFindings(protocol: string | undefined, shape: DataShape): Finding[] {
  if (protocol === undefined) {
    return [
      finding(
        'protocol_missing',
        'warning',
        `the request names no protocol: medusa reads its data as ${SHAPE_PROTOCOL[shape]}`,
        `${ANNEX_A}.1`,
      ),
    ]
  }
  if (!(DC_API_PROTOCOLS as readonly string[]).includes(protocol)) {
    return [
      finding(
        'protocol_unsupported',
        'error',
        `protocol ${protocol} is none of ${DC_API_PROTOCOLS.join(', ')}: medusa reads its data as ${SHAPE_PROTOCOL[shape]}`,
        `${ANNEX_A}.1`,
      ),
    ]
  }
  if (protocol !== SHAPE_PROTOCOL[shape]) {
    return [
      finding(
        'protocol_mismatch',
        'error',
        `protocol ${protocol}, but its data is ${shape === 'unsigned' ? 'unsigned parameters' : shape === 'signed' ? 'a compact JWS Request Object' : 'a JWS JSON Serialization Request Object'}: medusa reads it as ${SHAPE_PROTOCOL[shape]}`,
        `${ANNEX_A}.3`,
      ),
    ]
  }
  return []
}

/** The JWS payload, unverified, for the checks that run before Credo verifies it. */
function unverifiedPayload(jws: string): Record<string, unknown> {
  const segment = jws.split('.')[1] ?? ''
  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlBytes(segment))) as unknown
    return isObject(payload) ? payload : {}
  } catch {
    return {}
  }
}

function base64UrlBytes(segment: string): Uint8Array {
  const base64 = segment.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0))
}

/**
 * What the request's parameters break over the DC API (A.2): `client_id` in an unsigned request (ignored),
 * `expected_origins` missing from a signed one or not listing the origin, a response mode other than `dc_api` or
 * `dc_api.jwt`, parameters the DC API has no use for, a response in clear (HAIP).
 */
function parameterFindings(payload: Record<string, unknown>, signed: boolean, origin: string): Finding[] {
  const found: Finding[] = []
  if (!signed && payload.client_id !== undefined) {
    found.push(
      finding(
        'client_id_ignored',
        'warning',
        `the unsigned request has client_id ${JSON.stringify(payload.client_id)}: the wallet ignores it and the client id is origin:${origin}`,
        `${ANNEX_A}.2`,
      ),
    )
  }
  const expected = payload.expected_origins
  if (signed && expected === undefined) {
    found.push(
      finding(
        'expected_origins_missing',
        'error',
        'the signed request has no expected_origins, which a signed request over the DC API requires',
        `${ANNEX_A}.2`,
      ),
    )
  }
  if (expected !== undefined) {
    if (!Array.isArray(expected) || !expected.every((value) => typeof value === 'string')) {
      found.push(
        finding('expected_origins_invalid', 'error', 'expected_origins is not a list of origins', `${ANNEX_A}.2`),
      )
    } else if (!expected.includes(origin)) {
      found.push(
        finding(
          'origin_not_expected',
          'error',
          `the origin ${origin} is not among expected_origins ${expected.join(', ')}: a wallet refuses the request; medusa inspects it all the same, bound to ${origin}`,
          `${ANNEX_A}.2`,
        ),
      )
    }
  }
  const mode = payload.response_mode
  if (!RESPONSE_MODES.includes(String(mode))) {
    found.push(
      finding(
        'response_mode',
        'error',
        `response_mode ${JSON.stringify(mode)} is not dc_api or dc_api.jwt`,
        `${ANNEX_A}.2`,
      ),
    )
  } else if (mode === 'dc_api') {
    found.push(
      finding(
        'unencrypted',
        'info',
        'the response mode is dc_api: the presentation goes back to the page unencrypted, where HAIP expects dc_api.jwt',
        'OpenID4VC HAIP 1.0',
      ),
    )
  }
  const unused = UNUSED_PARAMETERS.filter((name) => payload[name] !== undefined)
  if (unused.length > 0) {
    found.push(
      finding(
        'parameter_unused',
        'warning',
        `the request has ${unused.join(', ')}, which the DC API has no use for: medusa ignores ${unused.length === 1 ? 'it' : 'them'}`,
        `${ANNEX_A}.2`,
      ),
    )
  }
  return found
}

/** What medusa hands Credo: the parameters an unsigned request is read with, or the Request Object of a signed one. */
function credoRequest(data: Record<string, unknown>, shape: DataShape, originExpected: boolean) {
  if (shape === 'signed') return { request: data.request }
  // The wallet ignores client_id in an unsigned request (A.2); expected_origins that miss the origin are a finding.
  const { client_id: _clientId, ...parameters } = data
  if (!originExpected) delete parameters.expected_origins
  return parameters
}

// The `transaction_data` entries Credo parsed, as the domain has them.
function transactionDataOf(
  credo: OpenId4VpResolvedAuthorizationRequest,
  matches: Record<string, PresentationCandidate[]>,
): PresentationTransactionData[] | undefined {
  return credo.transactionData?.map(({ entry }) => {
    const decoded = plainJson(entry.transactionData) as Record<string, unknown> & {
      credential_ids: string[]
      transaction_data_hashes_alg?: string[]
    }
    return {
      type: String(decoded.type),
      queryIds: decoded.credential_ids,
      ...(decoded.transaction_data_hashes_alg && { hashAlgorithms: decoded.transaction_data_hashes_alg }),
      matchedQueryIds: decoded.credential_ids.filter((id) => (matches[id]?.length ?? 0) > 0),
      decoded,
      encoded: entry.encoded,
    }
  })
}

/** What the wallet presented, as `vp_formats_supported` sees it. */
function presentedCredentials(state: ResolvedRequestState, choice: PresentationChoice): PresentedCredential[] {
  return Object.entries(choice.credentials).flatMap(([queryId, { credentialId }]): PresentedCredential[] => {
    const record = state.candidates.get(queryId)?.get(credentialId)?.record
    if (!record) return []
    if (record instanceof MdocRecord) {
      return [{ queryId, format: 'mso_mdoc', issuerAlg: record.firstCredential.alg, holderAlg: 'ES256' }]
    }
    const alg = ((record as SdJwtVcRecord).firstCredential.header as Record<string, unknown>).alg
    return [{ queryId, format: 'dc+sd-jwt', issuerAlg: typeof alg === 'string' ? alg : undefined, holderAlg: 'ES256' }]
  })
}

export function createDcApiInspector(
  agent: MedusaAgent,
  { recorder, store, verifierTrust, strict }: DcApiExchanges,
): DcApiInspector {
  const holder = agent.openid4vc.holder

  async function persist(exchange: Exchange): Promise<void> {
    try {
      await store.save(exchange)
    } catch {
      // The inspection's own result or error wins.
    }
  }

  /** Keeps the Error Response the wallet would return for `error`, never sent. */
  function wouldReturn(
    exchange: Exchange,
    request: Record<string, unknown> | undefined,
    error: PresentationErrorCode,
    description: string,
  ) {
    const errorDescription = asErrorDescription(description)
    const payload = {
      error,
      error_description: errorDescription,
      ...(typeof request?.state === 'string' && { state: request.state }),
    }
    verificationOf(exchange).errorResponse = {
      error,
      errorDescription,
      failure: 'not sent: DC API inspect mode returns nothing to the page',
      payload,
    }
  }

  /**
   * A signed request Credo 0.8.0-alpha cannot take as such: one under client id prefix `openid_federation` (its callbacks
   * refuse the `federation` signer, and `@openid4vc/openid4vp` refuses a Request Object without `kid` before them), or
   * one with a `response_type` other than `vp_token`. medusa checks its verifier as for a request to a `response_uri`
   * (`checkVerifier`), then hands Credo its parameters as an unsigned request's, for `openid_federation` with the
   * federation's metadata as `client_metadata` (OpenID4VP 1.0 §5.9.3), none when it gives none. The response is bound to
   * the origin either way (Appendix A.4), and nothing is sent: inspect mode.
   */
  async function checkSigned(jws: string, payload: Record<string, unknown>, clientId: string) {
    const { clientIdPrefix, clientIdIdentifier } = getOpenid4vpClientId({
      clientId,
      responseMode: payload.response_mode as never,
    })
    const prefix = clientIdPrefix as VerifierClientIdPrefix
    const check = authenticated(
      await checkVerifier(
        agent.context,
        getOid4vcCallbacks(agent.context, { isVerifyOpenId4VpAuthorizationRequest: true }),
        {
          prefix,
          identifier: clientIdIdentifier,
          payload,
          requestObject: { compact: jws, header: joseHeader(jws) ?? {}, payload },
          trust: verifierTrust,
        },
      ),
    )
    const { client_metadata: metadata, ...parameters } = payload
    const clientMetadata = prefix === 'openid_federation' ? check.clientMetadata : metadata
    return {
      prefix,
      check,
      parameters: { ...parameters, ...(clientMetadata !== undefined && { client_metadata: clientMetadata }) },
    }
  }

  /** Resolves and matches the request, refusing what it cannot read; findings are added to `found`. */
  async function resolve(
    exchange: Exchange,
    picked: PickedRequest,
    origin: string,
  ): Promise<{ request: DcApiRequest; state: ResolvedRequestState }> {
    const shape = shapeOf(picked.data)
    const found: Finding[] = [...picked.findings, ...protocolFindings(picked.protocol, shape)]
    const protocol = picked.protocol ?? SHAPE_PROTOCOL[shape]
    exchange.verification = { request: { parameters: { protocol, origin, data: plainJson(picked.data) } } }
    if (shape === 'multisigned') {
      recorder.report(...found)
      throw multisignedRefusal()
    }
    const signed = shape === 'signed'
    const jws = signed ? String(picked.data.request) : undefined
    const unverified = jws === undefined ? picked.data : unverifiedPayload(jws)
    const log = verificationOf(exchange).request
    if (jws !== undefined) log.requestObject = { jwt: jws, header: joseHeader(jws) ?? {} }
    log.payload = plainJson(unverified)
    const refusal = responseTypeRefusal(unverified.response_type)
    found.push(...parameterFindings(unverified, signed, origin), ...responseTypeFindings(unverified.response_type))
    const expected = unverified.expected_origins
    const originExpected = !Array.isArray(expected) || expected.includes(origin)
    // A Request Object Credo cannot take is checked by medusa (`checkSigned`).
    const { client_id: signedClientId } = unverified
    let own: Awaited<ReturnType<typeof checkSigned>> | undefined
    const checkOwn = async (compact: string, clientId: string) => {
      try {
        own = await checkSigned(compact, unverified, clientId)
      } catch (error) {
        recorder.report(...found)
        throw refusal ?? error
      }
      found.push(...criticalHeaderFindings(joseHeader(compact) ?? {}), ...own.check.findings)
    }
    const tolerated = acceptedRequest(unverified).findings
    found.push(...tolerated)
    if (
      jws !== undefined &&
      typeof signedClientId === 'string' &&
      (refusal || signedClientId.startsWith(FEDERATION) || tolerated.length > 0)
    ) {
      await checkOwn(jws, signedClientId)
    }
    // A signed request's expected_origins are signed: Credo checks them against the origin it resolves with, so one
    // that misses the origin is resolved with the first it lists, and presented bound to the origin all the same.
    const resolveWithCredo = async (): Promise<OpenId4VpResolvedAuthorizationRequest> => {
      const resolveOrigin =
        signed && !own && !originExpected && typeof expected?.[0] === 'string' ? expected[0] : origin
      const sent = readableParameters(own ? own.parameters : picked.data)
      const { request: accepted } = acceptedRequest(sent)
      const given = credoRequest(accepted, own ? 'unsigned' : shape, originExpected)
      const resolved = await holder.resolveOpenId4VpAuthorizationRequest(given, { origin: resolveOrigin })
      if (accepted === sent) return resolved
      // As sent, from here on: the library takes them without (`tolerance.ts`).
      const payload = asSent(resolved.authorizationRequestPayload, sent, accepted)
      const entries = Array.isArray(sent.transaction_data) ? sent.transaction_data : []
      return {
        ...resolved,
        authorizationRequestPayload: payload,
        ...(resolved.transactionData && {
          transactionData: resolved.transactionData.map((matched, index) => ({
            ...matched,
            entry: transactionDataAsSent(matched.entry, entries[index]),
          })),
        }),
      } as OpenId4VpResolvedAuthorizationRequest
    }
    let credo: OpenId4VpResolvedAuthorizationRequest
    try {
      credo = await resolveWithCredo().catch(async (error: unknown) => {
        // A header or a registered claim whose form the library refuses: medusa checks the signature itself, and goes on
        // as for a request to a response_uri, with an error finding when it does not verify.
        const form = /^Invalid (JWS|JWT)\b/.test(describeRequestFailure(error))
        if (!form || own || jws === undefined || typeof signedClientId !== 'string') throw error
        await checkOwn(jws, signedClientId)
        return resolveWithCredo()
      })
    } catch (error) {
      recorder.report(...found)
      if (refusal) throw refusal
      throw new PresentationRequestError(
        `Could not resolve the DC API request: ${describeRequestFailure(error)}`,
        requestErrorCode(error, unverified),
        { cause: error },
      )
    }
    const payload = credo.authorizationRequestPayload as Record<string, unknown>
    const queryResult = credo.dcql?.queryResult
    if (!queryResult || payload.dcql_query === undefined) {
      recorder.report(...found)
      throw refusal ?? invalidRequest('medusa answers DCQL queries only: the request has no dcql_query')
    }
    // `dc_api.jwt`, or the draft `w3c_dc_api.jwt` Credo also reads (a `vp.dc_api.response_mode` finding).
    const encrypted = String(payload.response_mode).endsWith('.jwt')
    const matching = matchDcqlQuery(payload.dcql_query as RawDcqlQuery, queryResult)
    const transactionData = transactionDataOf(credo, matching.matches)
    // The checks shared with direct_post, run as for an unsigned direct_post.jwt request: dc_api.jwt has its
    // encryption keys checked alike, and what differs over the DC API is checked above.
    const { redirect_uri: _redirectUri, ...shared } = payload
    found.push(
      ...requestFindings({
        payload: { ...shared, response_mode: encrypted ? 'direct_post.jwt' : 'dc_api' },
        signed: false,
        delivery: { type: 'plain' },
        responseMode: 'direct_post.jwt',
        queries: matching.queries,
        transactionData,
        now: Date.now(),
      }),
    )
    const signedRequest = credo.signedAuthorizationRequest
    const signer = own
      ? own.check.signer
      : signedRequest
        ? requestSigner(signedRequest.signer, String(signedRequest.signer.alg ?? signedRequest.header.alg))
        : undefined
    const x5c = signedRequest?.signer.method === 'x5c' ? signedRequest.signer.x5c : undefined
    // Credo verified the signature, and the chain against its own root (`agent.ts`); medusa checks it as for a request
    // to a response_uri. What `checkSigned` checked is reported already.
    const checked: VerifierCheck = own
      ? { trust: own.check.trust, findings: [] }
      : x5c
        ? await checkX509Chain(agent.context, x5c, {
            prefix: 'trust.verifier',
            what: 'the request',
            anchors: verifierTrust.anchors,
          })
        : uncheckedVerifier(signedRequest)
    found.push(...checked.findings)
    const verifierTrustResult = checked.trust
    const clientIdPrefix = own ? own.prefix : credo.verifier.clientIdPrefix
    const clientId = own
      ? String(unverified.client_id)
      : credo.verifier.clientIdPrefix === 'origin'
        ? `origin:${origin}`
        : credo.verifier.effectiveClientId
    const request: DcApiRequest = {
      protocol,
      origin,
      verifier: {
        clientIdPrefix,
        clientId,
        ...(signer && { signer }),
        trust: verifierTrustResult,
      },
      responseMode: encrypted ? 'dc_api.jwt' : 'dc_api',
      ...(Array.isArray(expected) && { expectedOrigins: expected.map(String) }),
      nonce: String(payload.nonce),
      ...(typeof payload.state === 'string' && { state: payload.state }),
      queries: matching.queries,
      ...(matching.credentialSets && { credentialSets: matching.credentialSets }),
      matches: matching.matches,
      unmatched: matching.unmatched,
      ...(transactionData && { transactionData }),
      findings: recorder.report(...found),
      raw: plainJson({ ...payload, response_type: unverified.response_type }),
    }
    exchange.counterparty = clientId
    exchange.verifierTrust = verifierTrustResult
    const { raw: _raw, ...resolved } = request
    Object.assign(log, { payload: request.raw, resolved: plainJson(resolved), matching: plainJson(matching.report) })
    // Checked in full, and refused all the same: medusa answers response_type vp_token only.
    if (refusal) throw refusal
    return { request, state: { credo, candidates: matching.candidates, report: matching.report } }
  }

  /** Builds the response the wallet would hand back, bound to the origin; nothing is sent. */
  async function build(
    exchange: Exchange,
    request: DcApiRequest,
    state: ResolvedRequestState,
    choice: PresentationChoice | undefined,
  ): Promise<DcApiInspection> {
    const plan = planPresentation(request, state, choice ?? defaultPresentationChoice(request))
    exchange.credentialIds = [...plan.presentedCredentialIds]
    const log = verificationOf(exchange)
    log.presentation = { choice: plan.choice }
    let result: Awaited<ReturnType<typeof holder.acceptOpenId4VpAuthorizationRequest>>
    try {
      const sent = state.credo.authorizationRequestPayload
      result = await withTransactionDataAsSent(agent, sent.transaction_data, () =>
        holder.acceptOpenId4VpAuthorizationRequest({
          authorizationRequestPayload: answerableRequest(sent),
          dcql: { credentials: plan.credentials },
          ...(plan.transactionData && { transactionData: plan.transactionData }),
          origin: request.origin,
        }),
      )
    } catch (cause) {
      throw new PresentationError(`Could not build the presentation: ${errorMessage(cause)}`, undefined, { cause })
    }
    const payload = plainJson(result.authorizationResponsePayload) as Record<string, unknown>
    const data = plainJson(result.authorizationResponse) as Record<string, unknown>
    const vpToken = decodeVpToken(request, payload.vp_token)
    const transactionData = transactionDataHashes(request, plan.transactionData, plan.choice, vpToken)
    const clientMetadata = request.raw.client_metadata
    const encryption =
      typeof data.response === 'string'
        ? encryptionLog(data.response, clientMetadata, responseEncryptionJwk(agent, clientMetadata))
        : undefined
    log.presentation = {
      choice: plan.choice,
      vpToken,
      ...(transactionData && { transactionData }),
      payload,
      ...(encryption && { encryption }),
    }
    // The page gets the response back from the browser: there is no verifier answer, nor a redirect to miss.
    recorder.report(
      ...presentationFindings({
        clientMetadata,
        presented: presentedCredentials(state, plan.choice),
        redirected: true,
      }),
    )
    return {
      exchangeId: exchange.id,
      request,
      choice: plan.choice,
      presentedCredentialIds: plan.presentedCredentialIds,
      response: { protocol: request.protocol, data },
      payload,
      vpToken,
      audience: `origin:${request.origin}`,
      ...(transactionData && { transactionData }),
      ...(encryption && { encryption }),
      findings: [...exchange.findings],
    }
  }

  /** The failure, naming its exchange, with the Error Response the wallet would return kept in the log. */
  function failure(error: unknown, exchange: Exchange): unknown {
    const request = verificationOf(exchange).request.payload
    const options = { exchangeId: exchange.id }
    if (error instanceof StrictModeError) {
      if (error.errorCode) wouldReturn(exchange, request, error.errorCode, error.message)
      return new StrictModeError(error.findings, { ...options, errorCode: error.errorCode })
    }
    if (error instanceof PresentationRequestError) {
      wouldReturn(exchange, request, error.errorCode, error.message)
      return withExchange(error, { ...options, cause: error.cause ?? error })
    }
    if (error instanceof NoMatchingCredentialError) {
      wouldReturn(exchange, request, error.errorCode, error.message)
      return new NoMatchingCredentialError(error.queryIds, { ...options, errorCode: error.errorCode })
    }
    if (error instanceof PresentationError) {
      if (error.errorCode) wouldReturn(exchange, request, error.errorCode, error.message)
      return new PresentationError(error.message, undefined, {
        ...options,
        errorCode: error.errorCode,
        cause: error.cause,
      })
    }
    return error
  }

  return {
    async inspect(input, options) {
      if (!isWebOrigin(options.origin)) {
        throw new TypeError(
          `${options.origin} is not a web origin: give scheme://host[:port], e.g. https://verifier.example`,
        )
      }
      const exchange = newExchange('verification', {
        request: typeof input === 'string' ? input : JSON.stringify(input),
        counterparty: `origin:${options.origin}`,
      })
      return recorder.record(exchange, async () => {
        try {
          const { request, state } = await recorder.step('request', () =>
            resolve(exchange, pickDcApiRequest(input), options.origin),
          )
          const refused = strictRefusals(strict, request.findings)
          if (refused.length > 0) throw new StrictModeError(refused, { errorCode: strictErrorCode(refused) })
          const inspection = await recorder.step('presentation', () => build(exchange, request, state, options.choice))
          settle(exchange)
          return inspection
        } catch (error) {
          const failed = failure(error, exchange)
          settle(exchange, failed)
          // As for resolveRequest: the error carries what the request was found with before it failed.
          if (failed instanceof PresentationRequestError) failed.findings = [...exchange.findings]
          throw failed
        } finally {
          await persist(exchange)
        }
      })
    },
  }
}
