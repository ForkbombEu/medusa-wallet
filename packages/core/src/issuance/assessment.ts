import { fetchErrorMessage } from '../exchanges/http.js'
import type { Finding, FindingSeverity } from '../findings.js'
import {
  AUTHORIZATION_CODE_GRANT,
  type AuthorizationServerUse,
  assessmentFinding,
  authorizationServerFindings,
  credentialOfferFindings,
  type DocumentAnswer,
  type DocumentKind,
  haipFindings,
  httpsUrlProblem,
  isObject,
  issuerMetadataFindings,
  JSON_MEDIA_TYPE,
  type Json,
  JWT_MEDIA_TYPE,
  mediaType,
  offerAgainstMetadataFindings,
  offerParameterFindings,
  PRE_AUTHORIZED_GRANT,
  readJsonAnswer,
  signedAgainstUnsignedFindings,
  signedMetadataFindings,
  unfetchedFinding,
} from './assessment-checks.js'
import type { SignedMetadataVerifier } from './signed-metadata.js'
import { acceptedIssuerMetadata, acceptedOffer, acceptedServerMetadata, holdsJsonType } from './tolerance.js'

/**
 * The issuer assessment: before Credo resolves an offer, medusa fetches the documents an issuance starts from, the
 * Credential Offer (by reference), the Credential Issuer Metadata and the Authorization Server Metadata, and checks each
 * on its own (`assessment-checks.ts`), so a bad document is a finding rather than the first error Credo's parsing
 * throws. It never throws. What it fetched answers Credo's identical requests (`DocumentReplay`), so the issuer sees
 * each document requested once. Signed Credential Issuer Metadata is verified here too (`signed-metadata.ts`), and
 * Credo is handed its claims only when it verifies; otherwise the unsigned metadata (see `signedIssuerMetadata` below).
 */

/** A document the assessment fetched, or tried to. */
export interface AssessedDocument {
  kind: DocumentKind
  url: string
  /** The `Accept` header the request carried, when it carried one. */
  accept?: string
  /** The credential issuer or authorization server the metadata is about; absent for the offer. */
  identifier?: string
  /** The HTTP status of the answer; absent when there was none. */
  status?: number
  /** The answer's `Content-Type`, when it had one. */
  contentType?: string
  /** Why there is no answer: not fetched (plain http without `allowInsecureHttp`) or the fetch error. */
  error?: string
}

/** What the assessment found, and what it fetched. */
export interface IssuerAssessment {
  findings: Finding[]
  documents: AssessedDocument[]
  /** The answers, for Credo's identical requests (`DocumentReplay.during`), as the libraries take them (`tolerance.ts`). */
  answers: ReplayedAnswer[]
  /** The Credential Issuer Metadata as the issuer serves it, for `withMetadataAsServed`. */
  issuerMetadata?: Record<string, unknown>
  /** The offer URI to hand Credo in place of the one given, when the libraries would refuse that one. */
  offerUri?: string
}

/** An answer as the assessment got it, to answer the same GET again without sending it. */
export interface ReplayedAnswer {
  url: string
  status: number
  statusText: string
  headers: [string, string][]
  body: Uint8Array
}

export interface IssuerAssessmentOptions {
  /** The wallet's fetch, which the exchange recorder sees. */
  fetch: typeof globalThis.fetch
  allowInsecureHttp: boolean
  /** Verifies the signature of signed Credential Issuer Metadata (`createSignedMetadataVerifier`). */
  verifySignedMetadata: SignedMetadataVerifier
  timeoutMs?: number
}

/** As long as a federation request may take (`federation/chain.ts`). */
const DEFAULT_TIMEOUT_MS = 10_000

const CREDENTIAL_ISSUER_SUFFIX = '.well-known/openid-credential-issuer'
const AUTHORIZATION_SERVER_SUFFIX = '.well-known/oauth-authorization-server'
const OPENID_CONFIGURATION_SUFFIX = '.well-known/openid-configuration'

/**
 * What the assessment asks the Credential Issuer Metadata for: signed metadata first, since medusa verifies it
 * (OpenID4VCI 1.0 §12.2.2 recommends the wallet signal that with `Accept`), then, when it is signed, the unsigned form
 * the issuer must also support. Credo asks for unsigned metadata only (`agent.ts`); its request is answered from these.
 */
const ACCEPT_SIGNED = `${JWT_MEDIA_TYPE}, ${JSON_MEDIA_TYPE}`
const ACCEPT_UNSIGNED = JSON_MEDIA_TYPE

/**
 * The well-known URL of `identifier`, the suffix inserted between the host and the path, a terminating `/` removed
 * (OpenID4VCI 1.0 §12.2.2, RFC 8414 §3.1). Built exactly as `@openid4vc` builds it, so the replay matches Credo's.
 */
export function wellKnownUrl(identifier: string, suffix: string): string {
  const url = new URL(identifier)
  const path = url.pathname.replace(/^\/+|\/+$/g, '')
  return `${url.origin}/${suffix}${path === '' ? '' : `/${path}`}`
}

/** The suffix appended to the identifier instead, where `@openid4vc` looks second (and OpenID Connect Discovery). */
export function appendedUrl(identifier: string, suffix: string): string {
  return `${identifier.endsWith('/') ? identifier.slice(0, -1) : identifier}/${suffix}`
}

/** The query parameters of an offer URI of any scheme. */
export function offerParameters(offerUri: string): URLSearchParams {
  const query = offerUri.indexOf('?')
  return new URLSearchParams(query === -1 ? '' : offerUri.slice(query + 1).split('#')[0])
}

/** The issuer follows HAIP 1.0 when it invokes the wallet with the profile's scheme (§4.2). */
const haipSeverity = (offerUri: string): FindingSeverity =>
  offerUri.toLowerCase().startsWith('haip-vci://') ? 'error' : 'warning'

export async function assessIssuer(offerUri: string, options: IssuerAssessmentOptions): Promise<IssuerAssessment> {
  const assessment: IssuerAssessment = { findings: [], documents: [], answers: [] }
  try {
    await assess(offerUri.trim(), options, assessment)
  } catch (error) {
    // A bug, not a verdict on the issuer: say so, and keep what was found.
    assessment.findings.push(
      assessmentFinding(
        'vci.assessment_failed',
        'warning',
        `the issuer assessment stopped: ${error instanceof Error ? error.message : String(error)}`,
      ),
    )
  }
  return assessment
}

async function assess(offerUri: string, options: IssuerAssessmentOptions, assessment: IssuerAssessment) {
  const { findings, documents, answers } = assessment
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  /** GETs `url` (https, or plain http with `allowInsecureHttp`); undefined, with a finding, when there is no answer. */
  async function get(
    kind: DocumentKind,
    url: string,
    identifier?: string,
    accept?: string,
  ): Promise<DocumentAnswer | undefined> {
    const document: AssessedDocument = {
      kind,
      url,
      ...(accept !== undefined && { accept }),
      ...(identifier !== undefined && { identifier }),
    }
    documents.push(document)
    const protocol = new URL(url).protocol
    if (protocol !== 'https:' && !(protocol === 'http:' && options.allowInsecureHttp)) {
      document.error = 'not fetched: plain http needs allowInsecureHttp'
      findings.push(unfetchedFinding(kind, url, 'insecure'))
      return undefined
    }
    let response: Response
    let body: Uint8Array
    try {
      response = await options.fetch(url, {
        signal: AbortSignal.timeout(timeoutMs),
        ...(accept !== undefined && { headers: { Accept: accept } }),
      })
      body = new Uint8Array(await response.arrayBuffer())
    } catch (cause) {
      document.error =
        cause instanceof Error && cause.name === 'TimeoutError'
          ? `no answer within ${timeoutMs} ms`
          : fetchErrorMessage(cause)
      findings.push(unfetchedFinding(kind, url, document.error))
      return undefined
    }
    const contentType = response.headers.get('content-type')
    document.status = response.status
    if (contentType !== null) document.contentType = contentType
    answers.push({
      url,
      status: response.status,
      statusText: response.statusText,
      headers: [...response.headers],
      body,
    })
    return { url, status: response.status, contentType, text: new TextDecoder().decode(body) }
  }

  // The Credential Offer (OpenID4VCI 1.0 §4.1): by value, or fetched from credential_offer_uri.
  const parameters = offerParameters(offerUri)
  findings.push(...offerParameterFindings(parameters, options))
  let offer: Json | undefined
  const byValue = parameters.get('credential_offer')
  const byReference = parameters.get('credential_offer_uri')
  if (byValue !== null) {
    try {
      const parsed: unknown = JSON.parse(byValue)
      if (isObject(parsed)) offer = parsed
    } catch {
      // Reported below.
    }
    if (!offer) {
      findings.push(
        assessmentFinding(
          'vci.offer.not_json',
          'error',
          'credential_offer is not a JSON object',
          'OpenID4VCI 1.0 §4.1',
        ),
      )
    }
  } else if (byReference !== null && httpsUrlProblem(byReference)?.message.startsWith('is not a URL') !== true) {
    const answer = await get('credential_offer', byReference)
    if (answer) {
      const read = readJsonAnswer('credential_offer', answer, { anyOk: true })
      findings.push(...read.findings)
      offer = read.json
    }
  }
  if (!offer) return
  findings.push(...credentialOfferFindings(offer, options))
  const taken = acceptedOffer(offer)
  if (taken !== offer || offerNeedsJsonType(byReference)) {
    assessment.offerUri = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(taken))}`
  }

  // The Credential Issuer Metadata (§12.2), from the identifier the offer names.
  const issuer = offer.credential_issuer
  if (typeof issuer !== 'string' || !canFetch(issuer)) return
  const metadata = await issuerMetadata(issuer)
  if (!metadata) return
  assessment.issuerMetadata = metadata
  handJson(metadata, acceptedIssuerMetadata(metadata))
  const offered = Array.isArray(offer.credential_configuration_ids)
    ? offer.credential_configuration_ids.filter((id): id is string => typeof id === 'string')
    : []
  findings.push(...issuerMetadataFindings(metadata, issuer, offered, options))
  findings.push(...offerAgainstMetadataFindings(offer, metadata))

  // The Authorization Server Metadata (RFC 8414) of every server the issuer names, as Credo fetches each of them.
  const servers =
    Array.isArray(metadata.authorization_servers) && metadata.authorization_servers.length > 0
      ? metadata.authorization_servers.filter((server): server is string => typeof server === 'string')
      : [issuer]
  const grants = isObject(offer.grants) ? offer.grants : {}
  const serverFor = (grant: string): string | undefined => {
    if (!isObject(grants[grant])) return undefined
    const hint = grants[grant].authorization_server
    return typeof hint === 'string' ? hint : servers[0]
  }
  const preAuthorizedServer = serverFor(PRE_AUTHORIZED_GRANT)
  const authorizationCodeServer = serverFor(AUTHORIZATION_CODE_GRANT)
  const assessed = new Map<string, Json>()
  for (const server of servers) {
    if (!canFetch(server)) continue
    const serverMetadata = await authorizationServerMetadata(server, server === issuer)
    if (!serverMetadata) continue
    assessed.set(server, serverMetadata)
    handJson(serverMetadata, acceptedServerMetadata(serverMetadata))
    const use: AuthorizationServerUse = {
      preAuthorized: server === preAuthorizedServer,
      authorizationCode: server === authorizationCodeServer,
    }
    findings.push(...authorizationServerFindings(serverMetadata, server, use, options))
  }

  // HAIP 1.0 §4, against the server the authorization code flow would use.
  const haipServer = authorizationCodeServer ?? servers[0]
  const haipMetadata = haipServer === undefined ? undefined : assessed.get(haipServer)
  findings.push(
    ...haipFindings(
      metadata,
      haipServer !== undefined && haipMetadata ? { identifier: haipServer, metadata: haipMetadata } : undefined,
      haipSeverity(offerUri),
    ),
  )

  /** Whether the offer by reference came with a media type 0.6.0 took and 0.11.0 refuses (reported above). */
  function offerNeedsJsonType(url: string | null): boolean {
    const contentType = documents.find(
      (document) => document.kind === 'credential_offer' && document.url === url,
    )?.contentType
    return mediaType(contentType) !== JSON_MEDIA_TYPE && holdsJsonType(contentType)
  }

  /**
   * Answers Credo's request for the document last fetched, `served`, with `accepted` as plain JSON, when the libraries
   * would refuse it as served: for a member of it, or for a media type that only holds `application/json`.
   */
  function handJson(served: Json, accepted: Json): void {
    const answer = answers.at(-1)
    if (!answer) return
    const contentType = new Headers(answer.headers).get('content-type')
    const retyped = mediaType(contentType) !== JSON_MEDIA_TYPE && holdsJsonType(contentType)
    if (accepted === served && !retyped) return
    answer.headers = [['content-type', JSON_MEDIA_TYPE]]
    if (accepted !== served) answer.body = new TextEncoder().encode(JSON.stringify(accepted))
  }

  /** Whether `identifier` is a URL the assessment can build a well-known URL from (its problems are reported). */
  function canFetch(identifier: string): boolean {
    try {
      const { protocol } = new URL(identifier)
      return protocol === 'https:' || protocol === 'http:'
    } catch {
      return false
    }
  }

  /**
   * The Credential Issuer Metadata at the §12.2.2 location; at the location `@openid4vc` tries next, the suffix
   * appended, only when the first answers 404, as an error of its own.
   */
  async function issuerMetadata(identifier: string): Promise<Json | undefined> {
    const kind = 'credential_issuer_metadata'
    const url = wellKnownUrl(identifier, CREDENTIAL_ISSUER_SUFFIX)
    let answer = await get(kind, url, identifier, ACCEPT_SIGNED)
    const legacy = appendedUrl(identifier, CREDENTIAL_ISSUER_SUFFIX)
    if (answer?.status === 404 && legacy !== url) {
      const second = await get(kind, legacy, identifier, ACCEPT_SIGNED)
      if (second && second.status >= 200 && second.status < 300) {
        findings.push(
          assessmentFinding(
            'vci.issuer_metadata.legacy_location',
            'error',
            `the Credential Issuer Metadata is at ${legacy}, not at ${url}`,
            'OpenID4VCI 1.0 §12.2.2',
          ),
        )
        answer = second
      }
    }
    if (!answer) return undefined
    if (mediaType(answer.contentType) === JWT_MEDIA_TYPE && answer.status === 200) {
      return signedIssuerMetadata(answer, identifier)
    }
    const read = readJsonAnswer(kind, answer)
    // A signed answer with a wrong status still says what it is: report the status, then read it as JSON.
    findings.push(
      ...read.findings.map((finding) =>
        finding.code === 'vci.issuer_metadata.content_type'
          ? { ...finding, message: `${finding.message} or ${JWT_MEDIA_TYPE}` }
          : finding,
      ),
    )
    return read.json
  }

  /**
   * Signed Credential Issuer Metadata (§12.2.3): its claims and signature checked, and the unsigned form fetched from the
   * same URL to compare (§12.2.2: the issuer must support it). The wallet must reject signed metadata whose signer it
   * cannot establish, so Credo, whose request for this URL is answered from the assessment's, gets the signed metadata
   * only when it verifies and breaks no rule of §12.2.3; otherwise the unsigned metadata, or, when the issuer serves
   * none, the signed metadata's claims, unverified. Credo always gets the claims as JSON, never the JWT: it would verify
   * the signature again, and Credo 0.8 refuses signers medusa accepts (a DID, a `jwk` header). When medusa rejects the
   * signed metadata, `vci.issuer_metadata.signed_rejected` says so (a
   * `warning` for the unverified claims, so the default level shows it) and the error findings stand, so strict mode for `issuance` refuses the flow; without it the flow goes on, instead of
   * stopping at Credo's verification error. Returns the metadata Credo is handed, which the other checks read.
   */
  async function signedIssuerMetadata(answer: DocumentAnswer, identifier: string): Promise<Json | undefined> {
    const kind = 'credential_issuer_metadata'
    const signed = signedMetadataFindings(answer.text, identifier)
    findings.push(...signed.findings)
    // A body that is no JWT has no signature to verify and no claims to compare; the unsigned form can still be used.
    const claims = signed.jwt?.payload
    const verification = signed.jwt ? await options.verifySignedMetadata(signed.jwt) : { findings: [], verified: false }
    findings.push(...verification.findings)

    let unsigned: Json | undefined
    const plain = await get(kind, answer.url, identifier, ACCEPT_UNSIGNED)
    if (plain) {
      const read =
        plain.status === 200 && mediaType(plain.contentType) === JSON_MEDIA_TYPE
          ? readJsonAnswer(kind, plain)
          : undefined
      unsigned = read?.json
      if (!unsigned) {
        findings.push(
          assessmentFinding(
            'vci.issuer_metadata.unsigned_unavailable',
            'error',
            `asked for ${ACCEPT_UNSIGNED} only, ${answer.url} answered HTTP ${plain.status} as ${mediaType(plain.contentType) || 'no media type'}${read ? ', not a JSON object' : ''}: the issuer does not serve its metadata unsigned`,
            'OpenID4VCI 1.0 §12.2.2',
          ),
        )
      }
    }
    if (claims && unsigned) findings.push(...signedAgainstUnsignedFindings(claims, unsigned))

    // What makes medusa reject it: a rule of §12.2.3 broken, or a signature not verified with a key it can establish.
    const problems = [
      ...signed.findings.filter((finding) => finding.severity === 'error'),
      ...verification.findings.filter(
        (finding) => finding.severity === 'error' || (!verification.verified && finding.severity === 'warning'),
      ),
    ]
    // Credo is answered from the last answer for a URL (`DocumentReplay`): keep only the one it is handed.
    const replayed = (body: ReplayedAnswer | undefined) => {
      const others = answers.filter((kept) => kept.url !== answer.url)
      answers.splice(0, answers.length, ...others, ...(body ? [body] : []))
    }
    const asJson = (json: Json): ReplayedAnswer => ({
      url: answer.url,
      status: 200,
      statusText: 'OK',
      headers: [['content-type', JSON_MEDIA_TYPE]],
      body: new TextEncoder().encode(JSON.stringify(json)),
    })
    if (claims && problems.length === 0 && verification.verified) {
      replayed(asJson(claims))
      return claims
    }
    const reasons = problems.map((finding) => finding.code).join(', ')
    if (unsigned) {
      replayed([...answers].reverse().find((kept) => kept.url === answer.url))
      findings.push(
        assessmentFinding(
          'vci.issuer_metadata.signed_rejected',
          'info',
          `medusa rejects the signed Credential Issuer Metadata (${reasons}) and goes on with the unsigned metadata the issuer also serves, which Credo is handed in its place`,
          'OpenID4VCI 1.0 §12.2.3',
        ),
      )
      return unsigned
    }
    if (!claims) {
      // Nothing to go on with: Credo gets the answer as served, and fails on it with the findings kept.
      replayed(answers.find((kept) => kept.url === answer.url))
      return undefined
    }
    replayed(asJson(claims))
    findings.push(
      assessmentFinding(
        'vci.issuer_metadata.signed_rejected',
        'warning',
        `medusa rejects the signed Credential Issuer Metadata (${reasons}), and the issuer serves no unsigned metadata: Credo is handed the signed metadata's claims as JSON, unverified, so the assessment and the flow go on`,
        'OpenID4VCI 1.0 §12.2.3',
      ),
    )
    return claims
  }

  /**
   * The Authorization Server Metadata at the RFC 8414 §3 location; when it answers 404, where `@openid4vc` looks next:
   * the suffix appended, then `openid-configuration` appended. For the credential issuer acting as its own server,
   * Credo falls back to the issuer metadata's `token_endpoint` when none answers.
   */
  async function authorizationServerMetadata(identifier: string, isIssuer: boolean): Promise<Json | undefined> {
    const kind = 'authorization_server_metadata'
    const url = wellKnownUrl(identifier, AUTHORIZATION_SERVER_SUFFIX)
    const candidates: [string, 'rfc8414' | 'legacy' | 'openid'][] = [
      [url, 'rfc8414'],
      [appendedUrl(identifier, AUTHORIZATION_SERVER_SUFFIX), 'legacy'],
      [appendedUrl(identifier, OPENID_CONFIGURATION_SUFFIX), 'openid'],
    ]
    const tried = new Set<string>()
    for (const [candidate, where] of candidates) {
      if (tried.has(candidate)) continue
      tried.add(candidate)
      const answer = await get(kind, candidate, identifier)
      if (!answer) return undefined
      if (answer.status === 404) continue
      if (where === 'legacy') {
        findings.push(
          assessmentFinding(
            'vci.as_metadata.legacy_location',
            'error',
            `${identifier}: the Authorization Server Metadata is at ${candidate}, not at ${url}`,
            'RFC 8414 §3, §3.1',
          ),
        )
      }
      if (where === 'openid') {
        findings.push(
          assessmentFinding(
            'vci.as_metadata.openid_configuration',
            'warning',
            `${identifier}: the Authorization Server Metadata is only at ${candidate}, not at ${url}`,
            'OpenID4VCI 1.0 §12.2.4, RFC 8414 §3',
          ),
        )
      }
      return readAuthorizationServer(answer)
    }
    findings.push(
      assessmentFinding(
        'vci.as_metadata.not_found',
        'error',
        `${identifier}: no Authorization Server Metadata at ${[...tried].join(', ')}${isIssuer ? " (Credo falls back to the issuer metadata's token_endpoint)" : ''}`,
        'OpenID4VCI 1.0 §12.2.4, RFC 8414 §3',
      ),
    )
    return undefined
  }

  function readAuthorizationServer(answer: DocumentAnswer): Json | undefined {
    const read = readJsonAnswer('authorization_server_metadata', answer)
    findings.push(...read.findings)
    return read.json
  }
}

/**
 * A fetch layer that answers, while `during` runs, each GET of a URL the assessment fetched with the answer it got,
 * without sending it again; every other request goes on to `next`. Above the exchange recorder, so the log keeps each
 * document once, as the assessment fetched it.
 */
export interface DocumentReplay {
  readonly fetch: typeof globalThis.fetch
  during<T>(answers: readonly ReplayedAnswer[], task: () => Promise<T>): Promise<T>
}

export function createDocumentReplay(next: typeof globalThis.fetch): DocumentReplay {
  let active: Map<string, ReplayedAnswer> | undefined
  const fetch = (async (input, init) => {
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const answer = method === 'GET' && init?.body == null ? active?.get(url) : undefined
    if (!answer) return next(input, init)
    return new Response(answer.status === 204 || answer.status === 304 ? null : answer.body.slice(), {
      status: answer.status,
      statusText: answer.statusText,
      headers: answer.headers,
    })
  }) as typeof globalThis.fetch
  return {
    fetch,
    async during(answers, task) {
      active = new Map(answers.map((answer) => [answer.url, answer]))
      try {
        return await task()
      } finally {
        active = undefined
      }
    },
  }
}
