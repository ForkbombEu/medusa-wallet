import { X509Certificate } from '@credo-ts/core'
import type { Exchange } from '../exchanges/types.js'
import type { Finding } from '../findings.js'
import { requestDelivery } from './request.js'
import { signerCertificate } from './trust.js'
import type {
  DecodedPresentation,
  PresentationQuery,
  PresentationRequestDelivery,
  PresentationRequestSigner,
  ResolvedPresentationRequest,
  ResponseEncryptionLog,
  SignerCertificate,
} from './types.js'

/*
 * The OpenID4VC High Assurance Interoperability Profile (HAIP) 1.0 report of a verification exchange: whether what
 * the verifier asked for, and what medusa sent it, follow HAIP's rules for OpenID4VP (redirect flows). A rule not met
 * is an `error` when the verifier declared the profile, by sending its request as `haip-vp://` (§5.1), a `warning`
 * otherwise, since breaking a profile the verifier never claimed breaks no MUST of OpenID4VP 1.0 itself. The rules the
 * request decides alone are checked when it is resolved, whether or not it is then answered, and when its resolution
 * fails, from what can be read of it; strict mode for `presentation` so refuses a `haip-vp://` request before anything
 * is sent. The others are added once it is answered. A rule that does not apply to the exchange (an unsigned request has no
 * signer to judge, an Error Response no key binding) or that it says nothing about (no `trusted_authorities`, no
 * `redirect_uri` answered) is left out, not counted as met.
 */

const HAIP = 'OpenID4VC HAIP 1.0'
const VP = 'OpenID4VP 1.0'

/** One rule of a profile, and whether the exchange met it. */
export interface ProfileItem {
  /** Stable id, e.g. `response_mode`; a rule not met is reported as the finding `haip.<rule>`. */
  rule: string
  met: boolean
  /** The normative source. */
  spec: string
  /** What the exchange did, in a sentence. */
  detail: string
}

/** What a profile says of one exchange: `met` when every item is. */
export interface ProfileReport {
  met: boolean
  items: ProfileItem[]
}

/** The interoperability profiles an exchange was checked against. */
export interface ExchangeProfiles {
  /**
   * OpenID4VC HAIP 1.0, for a `verification`: the rules the request decides alone, and once medusa sent the verifier a
   * response or an Error Response, those of the answer too. Absent when the request could not be read.
   */
  haip?: ProfileReport
}

/** HAIP 1.0 accepts only these client identifier prefixes for a signed request. */
export const HAIP_CLIENT_ID_PREFIXES: readonly string[] = ['x509_hash']
/** The content encryption algorithms HAIP 1.0 has for a `direct_post.jwt` response. */
export const HAIP_RESPONSE_ENC: readonly string[] = ['A128GCM', 'A256GCM']
/** The content encryption algorithms a HAIP 1.0 verifier lists in `encrypted_response_enc_values_supported`: both. */
export const HAIP_VERIFIER_ENC_VALUES: readonly string[] = ['A128GCM', 'A256GCM']
/** The only credential formats HAIP 1.0 profiles. */
export const HAIP_FORMATS: readonly string[] = ['dc+sd-jwt', 'mso_mdoc']

/** Where HAIP 1.0 (Final, December 2025) and OpenID4VP 1.0 state each rule, kept in one place. */
export const HAIP_SPECS = {
  response_type: `${HAIP} §5`,
  dcql_query: `${HAIP} §5, ${VP} §6`,
  request_uri_signed: `${HAIP} §5.1, ${VP} §5.10`,
  response_mode: `${HAIP} §5.1, ${VP} §8.3`,
  response_encryption: `${HAIP} §5, ${VP} §8.3`,
  encryption_enc_values: `${HAIP} §5, ${VP} §8.3`,
  ephemeral_key: `${HAIP} §5, ${VP} §8.3`,
  client_id_prefix: `${HAIP} §5, ${VP} §5.9`,
  x5c_leaf_not_self_signed: `${HAIP} §5`,
  x5c_no_trust_anchor: `${HAIP} §5`,
  signing_alg: `${HAIP} §7`,
  holder_binding: `${HAIP} §6.1.1.1, §7, ${VP} §6.1`,
  redirect_uri: `${HAIP} §5.1, ${VP} §8.2`,
  trusted_authorities: `${HAIP} §5, ${VP} §6.1.1`,
  credential_formats: `${HAIP} §5.3.1, §5.3.2`,
} as const

export type HaipRule = keyof typeof HAIP_SPECS

/** What the report is computed from: the request as resolved, and what medusa sent and heard back. */
export interface HaipInput {
  request: ResolvedPresentationRequest
  /** What medusa sent: a presentation, or an Authorization Error Response (a decline, a failure it told). */
  sent: 'presentation' | 'error_response'
  /** How the response was encrypted, for `direct_post.jwt`. */
  encryption?: ResponseEncryptionLog | undefined
  /** The presentations sent, by query id. */
  vpToken?: Record<string, DecodedPresentation[]> | undefined
  /** The `redirect_uri` the verifier answered with. */
  redirectUri?: string | undefined
  /** The exchange's findings so far: `vp.client_metadata.key_reused` says a response encryption key was reused. */
  findings?: readonly Finding[] | undefined
}

/** Whether an authorization request URI declares HAIP 1.0: the `haip-vp://` scheme (§5.1). */
export function isHaipRequestUri(uri: string | undefined): boolean {
  return uri?.trim().toLowerCase().startsWith('haip-vp:') === true
}

const item = (rule: HaipRule, met: boolean, detail: string): ProfileItem => ({
  rule,
  met,
  spec: HAIP_SPECS[rule],
  detail,
})

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/**
 * Whether a certificate is self-signed: issued by its own subject, with no Authority Key Identifier naming another key
 * than its own Subject Key Identifier. The signature itself is not checked against the certificate's key.
 */
export function isSelfSigned(certificate: SignerCertificate): boolean {
  if (certificate.subject !== certificate.issuer) return false
  try {
    const x509 = X509Certificate.fromEncodedCertificate(certificate.der)
    const authority = x509.authorityKeyIdentifier
    const subject = x509.subjectKeyIdentifier
    return authority === undefined || subject === undefined || authority === subject
  } catch {
    return true
  }
}

/** What the rules a request decides alone are checked on: a resolved request, or one that failed to resolve. */
export interface HaipRequest {
  raw: Record<string, unknown>
  responseMode: string
  delivery: PresentationRequestDelivery
  clientIdPrefix: string
  /** Who signed it; absent for an unsigned request. */
  signer?: Pick<PresentationRequestSigner, 'alg' | 'chain'> | undefined
  queries: readonly Pick<PresentationQuery, 'id' | 'format' | 'trustedAuthorities'>[]
  /** The findings the request was checked with, a reused encryption key among them; absent when it was not checked. */
  findings?: readonly Finding[] | undefined
}

/** A resolved request, as the request rules read it. */
export function resolvedHaipRequest(
  request: ResolvedPresentationRequest,
  findings: readonly Finding[] = request.findings,
): HaipRequest {
  return {
    raw: request.raw,
    responseMode: request.responseMode,
    delivery: request.requestDelivery,
    clientIdPrefix: request.verifier.clientIdPrefix,
    signer: request.verifier.signer,
    queries: request.queries,
    findings,
  }
}

/**
 * A request that failed to resolve, as the request rules read it: from its parameters (`raw`) and the header of its
 * Request Object, neither verified. Undefined when `raw` is no authorization request.
 */
export function unresolvedHaipRequest(
  uri: string,
  raw: Record<string, unknown> | undefined,
  header: Record<string, unknown> | undefined,
): HaipRequest | undefined {
  if (!raw || (raw.client_id === undefined && raw.response_type === undefined)) return undefined
  const clientId = typeof raw.client_id === 'string' ? raw.client_id : ''
  const credentials =
    isObject(raw.dcql_query) && Array.isArray(raw.dcql_query.credentials) ? raw.dcql_query.credentials : []
  return {
    raw,
    responseMode: typeof raw.response_mode === 'string' ? raw.response_mode : 'missing',
    delivery: requestDelivery(uri),
    clientIdPrefix: clientId.includes(':') ? (clientId.split(':')[0] as string) : 'pre-registered',
    ...(header && { signer: { alg: String(header.alg), chain: readableChain(header.x5c) } }),
    queries: credentials.filter(isObject).map((query) => ({
      id: String(query.id),
      format: String(query.format),
      trustedAuthorities: (Array.isArray(query.trusted_authorities) ? query.trusted_authorities : [])
        .filter(isObject)
        .map((authority) => ({ type: String(authority.type), values: [] })),
    })),
  }
}

/** The certificates of an `x5c` that can be read, leaf first; none when the leaf cannot, so no other passes for it. */
function readableChain(x5c: unknown): SignerCertificate[] {
  const chain = (Array.isArray(x5c) ? x5c : []).map((encoded) => {
    try {
      return signerCertificate(String(encoded))
    } catch {
      return undefined
    }
  })
  return chain[0] === undefined ? [] : chain.filter((certificate) => certificate !== undefined)
}

/** The rules the request alone decides. */
function requestItems(request: HaipRequest): ProfileItem[] {
  const { signer, delivery } = request
  const byReference = delivery.type === 'by_reference'
  const responseType = request.raw.response_type
  const items = [
    item(
      'response_type',
      responseType === 'vp_token',
      `response_type ${JSON.stringify(responseType)}${responseType === 'vp_token' ? '' : ', not vp_token'}`,
    ),
    item(
      'dcql_query',
      isObject(request.raw.dcql_query),
      isObject(request.raw.dcql_query) ? 'the request carries a dcql_query' : 'the request carries no dcql_query',
    ),
    item(
      'request_uri_signed',
      signer !== undefined && byReference,
      signer === undefined
        ? `the request is not signed (${delivery.type})`
        : byReference
          ? `a signed Request Object fetched from request_uri (${delivery.requestUriMethod.toUpperCase()})`
          : 'a signed Request Object passed by value, not by request_uri',
    ),
    item(
      'response_mode',
      request.responseMode === 'direct_post.jwt',
      `response_mode ${request.responseMode}${request.responseMode === 'direct_post.jwt' ? '' : ', not direct_post.jwt'}`,
    ),
    item(
      'client_id_prefix',
      HAIP_CLIENT_ID_PREFIXES.includes(request.clientIdPrefix),
      `client id prefix ${request.clientIdPrefix}${HAIP_CLIENT_ID_PREFIXES.includes(request.clientIdPrefix) ? '' : `, not ${HAIP_CLIENT_ID_PREFIXES.join(' or ')}`}`,
    ),
  ]
  const chain = signer?.chain ?? []
  const leaf = chain[0]
  // No x5c certificate to judge: an unsigned request or a key not in a certificate, already not request_uri_signed or
  // client_id_prefix.
  if (leaf !== undefined) {
    const selfSigned = isSelfSigned(leaf)
    items.push(
      item(
        'x5c_leaf_not_self_signed',
        !selfSigned,
        selfSigned
          ? `the leaf certificate ${leaf.subject} is self-signed (its issuer is its subject)`
          : `the leaf certificate ${leaf.subject} is issued by ${leaf.issuer}`,
      ),
    )
    // A trust anchor is a root: a certificate that issued itself, a self-signed leaf included.
    const anchors = chain.filter(isSelfSigned)
    items.push(
      item(
        'x5c_no_trust_anchor',
        anchors.length === 0,
        anchors.length === 0
          ? `x5c holds ${chain.length} certificate${chain.length === 1 ? '' : 's'}, no self-signed root`
          : `x5c includes the trust anchor ${anchors.map((anchor) => anchor.subject).join(', ')}`,
      ),
    )
  }
  if (signer !== undefined) {
    items.push(
      item(
        'signing_alg',
        signer.alg === 'ES256',
        `the Request Object is signed with ${signer.alg}${signer.alg === 'ES256' ? '' : ', not ES256'}; medusa signs key bindings with ES256`,
      ),
    )
  }
  const foreign = request.queries.filter((query) => !HAIP_FORMATS.includes(query.format))
  if (request.queries.length > 0) {
    items.push(
      item(
        'credential_formats',
        foreign.length === 0,
        foreign.length === 0
          ? `the queries ask for ${[...new Set(request.queries.map((query) => query.format))].join(', ')}`
          : `${foreign.map((query) => `the query ${query.id} asks for ${query.format}`).join('; ')}: HAIP profiles dc+sd-jwt and mso_mdoc only`,
      ),
    )
  }
  // HAIP has wallets support aki (§5): a query naming trusted_authorities should offer it among its authorities.
  const naming = request.queries.filter((query) => (query.trustedAuthorities ?? []).length > 0)
  const withoutAki = naming.filter((query) => !(query.trustedAuthorities ?? []).some(({ type }) => type === 'aki'))
  if (naming.length > 0) {
    items.push(
      item(
        'trusted_authorities',
        withoutAki.length === 0,
        withoutAki.length === 0
          ? 'every query naming trusted_authorities offers aki'
          : `${withoutAki.map((query) => `the query ${query.id} names trusted_authorities of type ${[...new Set((query.trustedAuthorities ?? []).map(({ type }) => type))].join(', ')}`).join('; ')}, where HAIP has aki`,
      ),
    )
  }
  return [...items, ...requestEncryptionItems(request)]
}

/** What a `direct_post.jwt` request offers to encrypt to; nothing for another response mode, already response_mode. */
function requestEncryptionItems({ raw, responseMode, findings }: HaipRequest): ProfileItem[] {
  if (responseMode !== 'direct_post.jwt') return []
  const metadata = raw.client_metadata
  const listed = isObject(metadata) ? metadata.encrypted_response_enc_values_supported : undefined
  const missing = HAIP_VERIFIER_ENC_VALUES.filter((value) => !(Array.isArray(listed) && listed.includes(value)))
  const items = [
    item(
      'encryption_enc_values',
      missing.length === 0,
      missing.length === 0
        ? `encrypted_response_enc_values_supported lists ${HAIP_VERIFIER_ENC_VALUES.join(' and ')}`
        : `encrypted_response_enc_values_supported ${listed === undefined ? 'is absent (A128GCM by default)' : `is ${JSON.stringify(listed)}`}, without ${missing.join(' and ')}`,
    ),
  ]
  // A request that failed before its keys were compared with those of earlier ones: nothing says they are new.
  if (findings !== undefined) {
    const reused = findings.some(({ code }) => code === 'vp.client_metadata.key_reused')
    items.push(
      item(
        'ephemeral_key',
        !reused,
        reused
          ? 'the response encryption key was used in another request (vp.client_metadata.key_reused)'
          : 'the response encryption key was seen in no other request',
      ),
    )
  }
  return items
}

function responseEncryptionItem({ encryption }: HaipInput): ProfileItem {
  if (encryption === undefined) return item('response_encryption', false, 'the response was not encrypted')
  const epk = encryption.header.epk
  const crv = isObject(epk) && typeof epk.crv === 'string' ? epk.crv : undefined
  const problems = [
    ...(encryption.alg === 'ECDH-ES' ? [] : [`alg ${encryption.alg ?? 'missing'}, not ECDH-ES`]),
    ...(crv === 'P-256' ? [] : [`curve ${crv ?? 'missing'}, not P-256`]),
    ...(encryption.enc !== undefined && HAIP_RESPONSE_ENC.includes(encryption.enc)
      ? []
      : [`enc ${encryption.enc ?? 'missing'}, not ${HAIP_RESPONSE_ENC.join(' or ')}`]),
  ]
  return item(
    'response_encryption',
    problems.length === 0,
    problems.length === 0
      ? `encrypted with ECDH-ES on P-256 and ${encryption.enc}`
      : `encrypted with ${problems.join(', ')}`,
  )
}

/** Whether each presentation of a query that requires holder binding carries a KB-JWT or an mdoc DeviceAuth. */
function holderBindingItems({ request, sent, vpToken }: HaipInput): ProfileItem[] {
  // An Error Response carries no presentation.
  if (sent === 'error_response') return []
  const unbound: string[] = []
  let checked = 0
  for (const query of request.queries.filter((candidate) => candidate.requireCryptographicHolderBinding)) {
    for (const presentation of vpToken?.[query.id] ?? []) {
      checked++
      const bound =
        presentation.format === 'dc+sd-jwt'
          ? presentation.keyBinding !== undefined
          : presentation.format === 'mso_mdoc'
            ? presentation.documents.every((document) => document.deviceAuth !== undefined)
            : false
      if (!bound) unbound.push(query.id)
    }
  }
  if (checked === 0) return []
  return [
    item(
      'holder_binding',
      unbound.length === 0,
      unbound.length > 0
        ? `no KB-JWT or DeviceAuth in the presentation for ${[...new Set(unbound)].join(', ')}`
        : `${checked} holder-bound presentation${checked === 1 ? '' : 's'}, each with its KB-JWT or DeviceAuth`,
    ),
  ]
}

/**
 * Whether a `redirect_uri` the verifier answered with is one the wallet can follow: absolute https. HAIP has the
 * verifier answer one in a same-device flow (§5.1), which medusa cannot tell from a cross-device one: an answer
 * without one is left out (`vp.response.no_redirect_uri` reports it).
 */
function redirectItems({ redirectUri }: HaipInput): ProfileItem[] {
  if (redirectUri === undefined) return []
  let https = false
  try {
    https = new URL(redirectUri).protocol === 'https:'
  } catch {
    // Not a URL.
  }
  return [
    item(
      'redirect_uri',
      https,
      https
        ? `the verifier answered with redirect_uri ${redirectUri}, handed to the frontend to follow`
        : `the verifier answered with redirect_uri ${JSON.stringify(redirectUri)}, which is not an https URL to follow`,
    ),
  ]
}

/** The HAIP 1.0 report of a request, answered or not: the rules it decides alone. */
export function haipRequestReport(request: HaipRequest): ProfileReport {
  const items = requestItems(request)
  return { met: items.every((entry) => entry.met), items }
}

/** The HAIP 1.0 report of one answered request: the rules it decides alone, then those of the answer. */
export function haipReport(input: HaipInput): ProfileReport {
  const items = [
    ...requestItems(resolvedHaipRequest(input.request, input.findings ?? [])),
    ...(input.request.responseMode === 'direct_post.jwt' ? [responseEncryptionItem(input)] : []),
    ...holderBindingItems(input),
    ...redirectItems(input),
  ]
  return { met: items.every((entry) => entry.met), items }
}

/**
 * The report as findings: a summary (`info`), and for each rule not met a `warning`, or an `error` when the request
 * declared HAIP (`declared`, see isHaipRequestUri); step `presentation`.
 */
export function haipFindings(report: ProfileReport, declared = false): Finding[] {
  const unmet = report.items.filter((entry) => !entry.met)
  const summary: Finding = {
    code: report.met ? 'haip.met' : 'haip.not_met',
    severity: 'info',
    message: report.met
      ? `the exchange met all ${report.items.length} OpenID4VP rules of HAIP 1.0 checked`
      : `the exchange met ${report.items.length - unmet.length} of ${report.items.length} OpenID4VP rules of HAIP 1.0 checked; not ${unmet.map((entry) => entry.rule).join(', ')}`,
    spec: `${HAIP} §5`,
    step: 'presentation',
    area: 'presentation',
  }
  return [
    summary,
    ...unmet.map(
      (entry): Finding => ({
        code: `haip.${entry.rule}`,
        severity: declared ? 'error' : 'warning',
        message: `HAIP 1.0: ${entry.detail}`,
        spec: entry.spec,
        step: 'presentation',
        area: 'presentation',
      }),
    ),
  ]
}

/**
 * A request report (`haipRequestReport`) as findings: each rule not met, of step `request`, an `error` when the request
 * declared HAIP (`declared`, see isHaipRequestUri), a `warning` otherwise. No summary: the report has it.
 */
export function haipRequestFindings(report: ProfileReport, declared: boolean): Finding[] {
  return report.items
    .filter((entry) => !entry.met)
    .map(
      (entry): Finding => ({
        code: `haip.${entry.rule}`,
        severity: declared ? 'error' : 'warning',
        message: `HAIP 1.0${declared ? ', declared by haip-vp://' : ''}: ${entry.detail}`,
        spec: entry.spec,
        step: 'request',
        area: 'presentation',
      }),
    )
}

/** One line for a report: `HAIP 1.0: met (13/13)` or `HAIP 1.0: not met (12/13): <rules>`. */
export function formatProfileSummary(name: string, report: ProfileReport): string {
  const unmet = report.items.filter((entry) => !entry.met)
  return report.met
    ? `${name}: met (${report.items.length}/${report.items.length})`
    : `${name}: not met (${report.items.length - unmet.length}/${report.items.length}): ${unmet.map((entry) => entry.rule).join(', ')}`
}

/**
 * Computes the HAIP report of `exchange` from what it logged, keeps it in `exchange.profiles.haip` in place of the
 * request's own, and returns its findings for the caller to report, without the rules already reported when the request
 * was resolved. Nothing when medusa sent the verifier nothing: the request's own report stays.
 */
export function profileExchange(exchange: Exchange, request: ResolvedPresentationRequest): Finding[] {
  const log = exchange.verification
  const presentation = log?.presentation?.payload !== undefined ? log.presentation : undefined
  const errorResponse = log?.errorResponse?.verifierResponse !== undefined ? log.errorResponse : undefined
  if (!presentation && !errorResponse) return []
  const report = haipReport({
    request,
    sent: presentation ? 'presentation' : 'error_response',
    encryption: presentation ? presentation.encryption : errorResponse?.encryption,
    vpToken: presentation?.vpToken,
    redirectUri: log?.redirectUri,
    findings: exchange.findings,
  })
  exchange.profiles = { ...exchange.profiles, haip: report }
  const reported = new Set(exchange.findings.filter(({ step }) => step === 'request').map(({ code }) => code))
  return haipFindings(report, isHaipRequestUri(exchange.request)).filter(({ code }) => !reported.has(code))
}
