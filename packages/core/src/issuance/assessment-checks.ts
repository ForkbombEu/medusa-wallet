import type { Finding, FindingSeverity } from '../findings.js'
import { acceptedJwks } from '../keys/jwk-form.js'

/*
 * The checks of the issuer assessment (`assessment.ts`): pure functions over the documents an issuance starts from, the
 * Credential Offer, the Credential Issuer Metadata and the Authorization Server Metadata, each problem a finding of
 * area `issuance` in the `offer` step. They never throw on a bad document, so every problem of an issuer is reported at
 * once, before any request that changes state on it. `STANDARDS.md` (Findings and strict mode) lists every code.
 */

const VCI = 'OpenID4VCI 1.0'
const HAIP = 'OpenID4VC HAIP 1.0'

export const PRE_AUTHORIZED_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'
export const AUTHORIZATION_CODE_GRANT = 'authorization_code'

/** The formats medusa stores (`issuance.ts`); a credential of another format fails with UnsupportedCredentialError. */
const STORED_FORMATS = ['dc+sd-jwt', 'mso_mdoc']

/** The proof types medusa sends (`keys/holder-binding.ts`), each signed with ES256 only. */
const SENT_PROOF_TYPES = ['jwt', 'attestation']

/** The media type of signed Credential Issuer Metadata (OpenID4VCI 1.0 §12.2.2). */
export const JWT_MEDIA_TYPE = 'application/jwt'
export const JSON_MEDIA_TYPE = 'application/json'

export type Json = Record<string, unknown>

/** A finding of the assessment: area `issuance`, step `offer`. */
export const assessmentFinding = (
  code: string,
  severity: FindingSeverity,
  message: string,
  spec?: string,
): Finding => ({ code, severity, message, ...(spec !== undefined && { spec }), step: 'offer', area: 'issuance' })

export const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isNonEmptyArray = (value: unknown): value is unknown[] => Array.isArray(value) && value.length > 0

const isNonEmptyStringArray = (value: unknown): value is string[] =>
  isNonEmptyArray(value) && value.every((item) => typeof item === 'string')

const show = (value: unknown): string => (typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value)))

/** The media type of a `Content-Type` header, lowercase and without parameters; '' when there is none. */
export const mediaType = (contentType: string | null | undefined): string =>
  (contentType ?? '').split(';')[0]?.trim().toLowerCase() ?? ''

/** Why a URL is not one medusa reads as https, and how serious that is. */
export interface UrlProblem {
  message: string
  severity: FindingSeverity
}

/** What the checks of a URL take: plain http is a `warning` when the wallet was told to use it. */
export interface UrlCheckOptions {
  allowInsecureHttp?: boolean
}

/**
 * Why `value` is not an https URL (an identifier also has no query or fragment), or undefined when it is one. The
 * specifications require https, so plain http is an `error`, unless `allowInsecureHttp` is on: the tester chose to
 * test over plain http, and it is then a `warning` (medusa policy). Any other problem is an `error` either way.
 */
export function httpsUrlProblem(
  value: unknown,
  { identifier = false, allowInsecureHttp = false }: UrlCheckOptions & { identifier?: boolean } = {},
): UrlProblem | undefined {
  const error = (message: string): UrlProblem => ({ message, severity: 'error' })
  if (typeof value !== 'string') return error(`is not a string (${show(value)})`)
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return error(`is not a URL (${value})`)
  }
  if (identifier && (value.includes('?') || value.includes('#'))) {
    return error(`has a query or fragment component (${value})`)
  }
  if (url.protocol === 'https:') return undefined
  if (url.protocol === 'http:' && allowInsecureHttp) {
    return { message: `uses plain http (${value}), allowed by allowInsecureHttp`, severity: 'warning' }
  }
  return error(`does not use https (${value})`)
}

// --- Fetched documents -------------------------------------------------------------------------------------------

/** Which document an answer is for, by the prefix of its finding codes and the specification that governs it. */
export type DocumentKind = 'credential_offer' | 'credential_issuer_metadata' | 'authorization_server_metadata'

const PREFIX: Record<DocumentKind, string> = {
  credential_offer: 'vci.offer',
  credential_issuer_metadata: 'vci.issuer_metadata',
  authorization_server_metadata: 'vci.as_metadata',
}

const NAME: Record<DocumentKind, string> = {
  credential_offer: 'the Credential Offer',
  credential_issuer_metadata: 'the Credential Issuer Metadata',
  authorization_server_metadata: 'the Authorization Server Metadata',
}

/** Where each document's retrieval is specified. */
const RETRIEVAL_SPEC: Record<DocumentKind, string> = {
  credential_offer: `${VCI} §4.1.3`,
  credential_issuer_metadata: `${VCI} §12.2.2`,
  authorization_server_metadata: 'RFC 8414 §3.2',
}

/** What a document's URL answered, as the assessment fetched it. */
export interface DocumentAnswer {
  url: string
  status: number
  contentType: string | null
  text: string
}

/** A document that could not be fetched: not tried (plain http without `allowInsecureHttp`), or no answer. */
export function unfetchedFinding(kind: DocumentKind, url: string, reason: 'insecure' | string): Finding {
  if (reason === 'insecure') {
    return assessmentFinding(
      `${PREFIX[kind]}.not_fetched`,
      'info',
      `${NAME[kind]} at ${url} was not fetched: plain http needs allowInsecureHttp`,
    )
  }
  return assessmentFinding(
    `${PREFIX[kind]}.unreachable`,
    'error',
    `${NAME[kind]} at ${url} could not be fetched: ${reason}`,
    RETRIEVAL_SPEC[kind],
  )
}

/** A JWT's header and payload, decoded without verifying anything; undefined when `text` is not a JWS. */
export function decodeJwt(text: string): { header: Json; payload: Json } | undefined {
  const parts = text.trim().split('.')
  if (parts.length !== 3) return undefined
  try {
    const decode = (part: string) =>
      JSON.parse(
        new TextDecoder().decode(
          Uint8Array.from(atob(part.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
        ),
      )
    const header: unknown = decode(parts[0] ?? '')
    const payload: unknown = decode(parts[1] ?? '')
    return isObject(header) && isObject(payload) ? { header, payload } : undefined
  } catch {
    return undefined
  }
}

const parseJsonObject = (text: string): Json | undefined => {
  try {
    const value: unknown = JSON.parse(text)
    return isObject(value) ? value : undefined
  } catch {
    return undefined
  }
}

/**
 * What a JSON document's answer says of itself, the status (`200` required unless `anyOk`), the media type
 * (`application/json`) and the body (a JSON object), and the object, when there is one. Reading goes on past a wrong
 * status or media type, so the document's own checks still run.
 */
export function readJsonAnswer(
  kind: DocumentKind,
  answer: DocumentAnswer,
  { anyOk = false } = {},
): { findings: Finding[]; json: Json | undefined } {
  const findings: Finding[] = []
  const prefix = PREFIX[kind]
  const spec = RETRIEVAL_SPEC[kind]
  const ok = anyOk ? answer.status >= 200 && answer.status < 300 : answer.status === 200
  if (!ok) {
    findings.push(
      assessmentFinding(
        `${prefix}.http_status`,
        'error',
        `${NAME[kind]} at ${answer.url} answered HTTP ${answer.status}${anyOk ? '' : ', not 200'}`,
        spec,
      ),
    )
    if (answer.status < 200 || answer.status >= 300) return { findings, json: undefined }
  }
  const type = mediaType(answer.contentType)
  if (type !== JSON_MEDIA_TYPE) {
    findings.push(
      assessmentFinding(
        `${prefix}.content_type`,
        'error',
        `${NAME[kind]} at ${answer.url} is served as ${type || 'no media type'}, not ${JSON_MEDIA_TYPE}`,
        spec,
      ),
    )
  }
  const json = parseJsonObject(answer.text)
  if (!json) {
    findings.push(
      assessmentFinding(`${prefix}.not_json`, 'error', `${NAME[kind]} at ${answer.url} is not a JSON object`, spec),
    )
  }
  return { findings, json }
}

// --- Credential Offer (OpenID4VCI 1.0 §4.1) ----------------------------------------------------------------------

/** How the offer reached the wallet (§4.1): the parameters of the offer URI. */
export function offerParameterFindings(parameters: URLSearchParams, options: UrlCheckOptions = {}): Finding[] {
  const byValue = parameters.has('credential_offer')
  const byReference = parameters.has('credential_offer_uri')
  if (byValue && byReference) {
    return [
      assessmentFinding(
        'vci.offer.parameters',
        'error',
        'the offer carries both credential_offer and credential_offer_uri',
        `${VCI} §4.1`,
      ),
    ]
  }
  if (!byValue && !byReference) {
    return [
      assessmentFinding(
        'vci.offer.parameters',
        'error',
        'the offer carries neither credential_offer nor credential_offer_uri',
        `${VCI} §4.1`,
      ),
    ]
  }
  const uri = parameters.get('credential_offer_uri')
  const problem = uri === null ? undefined : httpsUrlProblem(uri, options)
  return problem
    ? [
        assessmentFinding(
          'vci.offer.not_https',
          problem.severity,
          `credential_offer_uri ${problem.message}`,
          `${VCI} §4.1`,
        ),
      ]
    : []
}

/** The Credential Offer object's own parameters (§4.1.1), without the issuer metadata. */
export function credentialOfferFindings(offer: Json, options: UrlCheckOptions = {}): Finding[] {
  const found: Finding[] = []
  const spec = `${VCI} §4.1.1`
  const issuerProblem: UrlProblem | undefined =
    offer.credential_issuer === undefined
      ? { message: 'is missing', severity: 'error' }
      : httpsUrlProblem(offer.credential_issuer, { ...options, identifier: true })
  if (issuerProblem) {
    found.push(
      assessmentFinding(
        'vci.offer.credential_issuer_invalid',
        issuerProblem.severity,
        `the offer's credential_issuer ${issuerProblem.message}`,
        `${spec}, §12.2.1`,
      ),
    )
  }
  const ids = offer.credential_configuration_ids
  if (!isNonEmptyStringArray(ids)) {
    found.push(
      assessmentFinding(
        'vci.offer.credential_configuration_ids_invalid',
        'error',
        `credential_configuration_ids is not a non-empty array of strings (${ids === undefined ? 'missing' : show(ids)})`,
        spec,
      ),
    )
  } else if (new Set(ids).size !== ids.length) {
    found.push(
      assessmentFinding(
        'vci.offer.credential_configuration_ids_invalid',
        'error',
        `credential_configuration_ids repeats an identifier (${ids.join(', ')})`,
        spec,
      ),
    )
  }
  found.push(...grantFindings(offer.grants))
  return found
}

function grantFindings(grants: unknown): Finding[] {
  const spec = `${VCI} §4.1.1`
  if (grants === undefined || (isObject(grants) && Object.keys(grants).length === 0)) {
    return [
      assessmentFinding(
        'vci.offer.no_grants',
        'info',
        'the offer names no grant: medusa receives only through a grant the offer names',
        spec,
      ),
    ]
  }
  if (!isObject(grants)) {
    return [assessmentFinding('vci.offer.grants_invalid', 'error', `grants is not an object (${show(grants)})`, spec)]
  }
  const found: Finding[] = []
  for (const [type, grant] of Object.entries(grants)) {
    if (!isObject(grant)) {
      found.push(assessmentFinding('vci.offer.grants_invalid', 'error', `the grant ${type} is not an object`, spec))
      continue
    }
    if (grant.authorization_server !== undefined && typeof grant.authorization_server !== 'string') {
      found.push(
        assessmentFinding(
          'vci.offer.authorization_server_unknown',
          'error',
          `the authorization_server of the grant ${type} is not a string`,
          spec,
        ),
      )
    }
  }
  const preAuthorized = grants[PRE_AUTHORIZED_GRANT]
  if (isObject(preAuthorized)) {
    if (typeof preAuthorized['pre-authorized_code'] !== 'string' || preAuthorized['pre-authorized_code'] === '') {
      found.push(
        assessmentFinding(
          'vci.offer.pre_authorized_code_missing',
          'error',
          'the pre-authorized_code grant has no pre-authorized_code string',
          spec,
        ),
      )
    }
    if (preAuthorized.tx_code !== undefined) found.push(...txCodeFindings(preAuthorized.tx_code))
  }
  const authorizationCode = grants[AUTHORIZATION_CODE_GRANT]
  if (isObject(authorizationCode) && authorizationCode.issuer_state !== undefined) {
    if (typeof authorizationCode.issuer_state !== 'string') {
      found.push(assessmentFinding('vci.offer.issuer_state_invalid', 'error', 'the issuer_state is not a string', spec))
    } else if (authorizationCode.issuer_state === '') {
      const message = 'the issuer_state is empty: medusa sends none'
      found.push(assessmentFinding('vci.offer.issuer_state_invalid', 'warning', message, `${spec}, RFC 6749 §3.1`))
    }
  }
  return found
}

function txCodeFindings(txCode: unknown): Finding[] {
  const spec = `${VCI} §4.1.1`
  const invalid = (message: string) => assessmentFinding('vci.offer.tx_code_invalid', 'error', message, spec)
  if (!isObject(txCode)) return [invalid(`tx_code is not an object (${show(txCode)})`)]
  const found: Finding[] = []
  const { input_mode: inputMode, length, description } = txCode
  if (inputMode !== undefined && inputMode !== 'numeric' && inputMode !== 'text') {
    found.push(invalid(`tx_code input_mode is neither numeric nor text (${show(inputMode)})`))
  }
  if (length !== undefined && !(Number.isInteger(length) && (length as number) > 0)) {
    found.push(invalid(`tx_code length is not a positive integer (${show(length)})`))
  }
  if (description !== undefined) {
    if (typeof description !== 'string') found.push(invalid('tx_code description is not a string'))
    else if (description.length > 300) {
      found.push(invalid(`tx_code description is ${description.length} characters long, more than 300`))
    }
  }
  return found
}

/**
 * The offer against the issuer metadata: every offered configuration defined (§4.1.1), and the `authorization_server`
 * a grant names among the metadata's `authorization_servers` (§4.1.1, §12.2.4).
 */
export function offerAgainstMetadataFindings(offer: Json, metadata: Json): Finding[] {
  const found: Finding[] = []
  const configurations = isObject(metadata.credential_configurations_supported)
    ? metadata.credential_configurations_supported
    : {}
  const ids = isNonEmptyStringArray(offer.credential_configuration_ids) ? offer.credential_configuration_ids : []
  const unknown = ids.filter((id) => !Object.hasOwn(configurations, id))
  if (unknown.length > 0) {
    found.push(
      assessmentFinding(
        'vci.offer.credential_configuration_unknown',
        'error',
        `the issuer metadata does not define the offered credential configuration(s) ${unknown.join(', ')}`,
        `${VCI} §4.1.1`,
      ),
    )
  }
  const servers = isNonEmptyStringArray(metadata.authorization_servers) ? metadata.authorization_servers : undefined
  const grants = isObject(offer.grants) ? offer.grants : {}
  for (const [type, grant] of Object.entries(grants)) {
    const hint = isObject(grant) ? grant.authorization_server : undefined
    if (typeof hint !== 'string') continue
    if (!servers || servers.length < 2) {
      found.push(
        assessmentFinding(
          'vci.offer.authorization_server_unexpected',
          'error',
          `the grant ${type} names authorization_server ${hint}, but the issuer metadata lists ${servers ? 'one authorization server' : 'no authorization_servers'}`,
          `${VCI} §4.1.1`,
        ),
      )
    }
    if (!servers?.includes(hint)) {
      found.push(
        assessmentFinding(
          'vci.offer.authorization_server_unknown',
          'error',
          `the grant ${type} names authorization_server ${hint}, which is not among the issuer metadata's authorization_servers`,
          `${VCI} §4.1.1, §12.2.4`,
        ),
      )
    }
  }
  if (servers && servers.length > 1) {
    const unhinted = Object.entries(grants).filter(
      ([, grant]) => !isObject(grant) || grant.authorization_server === undefined,
    )
    if (unhinted.length > 0) {
      found.push(
        assessmentFinding(
          'vci.offer.authorization_server_ambiguous',
          'info',
          `the issuer metadata lists ${servers.length} authorization servers and the grant ${unhinted.map(([type]) => type).join(', ')} names none: medusa uses the first, ${servers[0]}`,
          `${VCI} §12.2.4`,
        ),
      )
    }
  }
  return found
}

// --- Credential Issuer Metadata (OpenID4VCI 1.0 §12.2) -----------------------------------------------------------

/** Signed Credential Issuer Metadata as served: the compact JWS, its JOSE header and its claims, not verified. */
export interface SignedMetadataJwt {
  compact: string
  header: Json
  payload: Json
}

/** The claims a signed metadata JWT carries beside the metadata parameters (§12.2.3). */
const SIGNED_METADATA_CLAIMS = ['iss', 'sub', 'iat', 'exp']

/**
 * Signed Credential Issuer Metadata (§12.2.3), its JOSE header (`alg`, `typ`) and claims (`iss`, `sub`, `iat`, `exp`)
 * read before its signature is verified (`signed-metadata.ts`). Returns the decoded JWT, whose payload is the metadata.
 */
export function signedMetadataFindings(
  text: string,
  identifier: string,
  now: Date = new Date(),
): { findings: Finding[]; jwt: SignedMetadataJwt | undefined } {
  const spec = `${VCI} §12.2.3`
  const jwt = decodeJwt(text)
  if (!jwt) {
    return {
      findings: [
        assessmentFinding(
          'vci.issuer_metadata.not_json',
          'error',
          `the Credential Issuer Metadata is served as ${JWT_MEDIA_TYPE} but is not a JWT`,
          `${VCI} §12.2.2`,
        ),
      ],
      jwt: undefined,
    }
  }
  const { header, payload } = jwt
  const found = [
    assessmentFinding('vci.issuer_metadata.signed', 'info', 'the Credential Issuer Metadata is signed', spec),
  ]
  const invalid = (message: string, at = spec) =>
    assessmentFinding('vci.issuer_metadata.signed_invalid', 'error', message, at)
  if (typeof header.alg !== 'string' || header.alg === 'none' || /^HS/i.test(header.alg)) {
    found.push(invalid(`the signed metadata's alg is not an asymmetric signature algorithm (${show(header.alg)})`))
  }
  if (header.typ !== 'openidvci-issuer-metadata+jwt') {
    found.push(invalid(`the signed metadata's typ is not openidvci-issuer-metadata+jwt (${show(header.typ)})`))
  }
  if (payload.iss !== undefined && typeof payload.iss !== 'string') {
    found.push(invalid(`the signed metadata's iss is not a string (${show(payload.iss)})`))
  }
  if (payload.sub !== identifier) {
    found.push(
      invalid(`the signed metadata's sub is not the Credential Issuer Identifier ${identifier} (${show(payload.sub)})`),
    )
  }
  if (!Number.isInteger(payload.iat))
    found.push(invalid(`the signed metadata's iat is not an integer (${show(payload.iat)})`))
  if (payload.exp !== undefined) {
    if (!Number.isInteger(payload.exp)) {
      found.push(invalid(`the signed metadata's exp is not an integer (${show(payload.exp)})`))
    } else if ((payload.exp as number) * 1000 <= now.getTime()) {
      found.push(
        invalid(
          `the signed metadata expired at ${new Date((payload.exp as number) * 1000).toISOString()}`,
          `${spec}, RFC 7519 §4.1.4`,
        ),
      )
    }
  }
  return { findings: found, jwt: { compact: text.trim(), header, payload } }
}

/** Structural equality of two JSON values, whatever the order of their members. */
function sameJson(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((item, i) => sameJson(item, b[i]))
  }
  if (isObject(a) || isObject(b)) {
    if (!isObject(a) || !isObject(b)) return false
    const keys = Object.keys(a)
    return keys.length === Object.keys(b).length && keys.every((key) => key in b && sameJson(a[key], b[key]))
  }
  return a === b
}

/**
 * The signed metadata against the unsigned metadata the issuer also serves (§12.2.2): a parameter of the unsigned
 * metadata the signed one lacks breaks §12.2.3 ("All metadata parameters used by the Credential Issuer MUST be added as
 * top-level claims in the JWS payload"), an `error`; any other difference, one finding per parameter, is a `warning`:
 * no specification says which of two different values a wallet uses.
 */
export function signedAgainstUnsignedFindings(signed: Json, unsigned: Json): Finding[] {
  const spec = `${VCI} §12.2.3`
  const found: Finding[] = []
  for (const [parameter, value] of Object.entries(unsigned)) {
    if (!(parameter in signed)) {
      found.push(
        assessmentFinding(
          'vci.issuer_metadata.signed_parameter_missing',
          'error',
          `the unsigned Credential Issuer Metadata has ${parameter}, which the signed metadata does not carry`,
          spec,
        ),
      )
    } else if (!sameJson(signed[parameter], value)) {
      found.push(
        assessmentFinding(
          'vci.issuer_metadata.signed_mismatch',
          'warning',
          `the signed and the unsigned Credential Issuer Metadata differ in ${parameter}${
            isObject(value) || Array.isArray(value) || isObject(signed[parameter]) || Array.isArray(signed[parameter])
              ? ''
              : `: ${show(signed[parameter])} signed, ${show(value)} unsigned`
          }`,
          spec,
        ),
      )
    }
  }
  for (const parameter of Object.keys(signed)) {
    if (parameter in unsigned || SIGNED_METADATA_CLAIMS.includes(parameter)) continue
    found.push(
      assessmentFinding(
        'vci.issuer_metadata.signed_mismatch',
        'warning',
        `the signed Credential Issuer Metadata has ${parameter}, which the unsigned metadata does not carry`,
        spec,
      ),
    )
  }
  return found
}

const ISSUER_ENDPOINTS = [
  'credential_endpoint',
  'nonce_endpoint',
  'deferred_credential_endpoint',
  'notification_endpoint',
]

/** The Credential Issuer Metadata parameters (§12.2.4), for the identifier its URL was built from. */
export function issuerMetadataFindings(
  metadata: Json,
  identifier: string,
  offered: readonly string[],
  options: UrlCheckOptions = {},
): Finding[] {
  const spec = `${VCI} §12.2.4`
  const found: Finding[] = []
  const error = (code: string, message: string, at = spec, severity: FindingSeverity = 'error') =>
    found.push(assessmentFinding(`vci.issuer_metadata.${code}`, severity, message, at))

  if (metadata.credential_issuer === undefined) {
    error('credential_issuer_missing', 'the Credential Issuer Metadata has no credential_issuer')
  } else if (metadata.credential_issuer !== identifier) {
    error(
      'credential_issuer_mismatch',
      `the Credential Issuer Metadata's credential_issuer ${show(metadata.credential_issuer)} is not the identifier its URL was built from, ${identifier}`,
    )
  }
  if (metadata.credential_endpoint === undefined) {
    error('credential_endpoint_missing', 'the Credential Issuer Metadata has no credential_endpoint')
  }
  for (const endpoint of ISSUER_ENDPOINTS) {
    if (metadata[endpoint] === undefined) continue
    const problem = httpsUrlProblem(metadata[endpoint], options)
    if (problem) error('not_https', `${endpoint} ${problem.message}`, spec, problem.severity)
  }
  if (metadata.signed_metadata !== undefined) {
    found.push(
      assessmentFinding(
        'vci.issuer_metadata.signed_metadata_parameter',
        'info',
        `the Credential Issuer Metadata carries a signed_metadata parameter, which ${VCI} does not define (signed metadata is served as ${JWT_MEDIA_TYPE}); medusa does not check it`,
        `${VCI} §12.2.3`,
      ),
    )
  }
  if (metadata.authorization_servers !== undefined) {
    const servers = metadata.authorization_servers
    if (!isNonEmptyStringArray(servers)) {
      error(
        'authorization_servers_invalid',
        `authorization_servers is not a non-empty array of strings (${show(servers)})`,
      )
    } else {
      for (const server of servers) {
        const problem = httpsUrlProblem(server, { ...options, identifier: true })
        if (problem) {
          error(
            'authorization_servers_invalid',
            `the authorization server ${problem.message}`,
            `${spec}, RFC 8414 §2`,
            problem.severity,
          )
        }
      }
    }
  }
  found.push(...encryptionFindings(metadata))
  if (metadata.issuer_info !== undefined && !issuerInfoAccepted(metadata.issuer_info)) {
    const message = 'issuer_info is not a non-empty array of objects with a format and data: medusa leaves it out'
    error('issuer_info_invalid', message, 'ETSI TS 119 472-3 §4.2.3', 'warning')
  }
  if (metadata.batch_credential_issuance !== undefined) {
    const batch = metadata.batch_credential_issuance
    const size = isObject(batch) ? batch.batch_size : undefined
    if (!Number.isInteger(size) || (size as number) < 2) {
      error('batch_invalid', `batch_credential_issuance has no batch_size of 2 or more (${show(batch)})`)
    }
  }
  if (metadata.display !== undefined) {
    const problem = displayProblem(metadata.display, { name: false })
    if (problem) error('display_invalid', `the issuer display ${problem}`)
  }
  const configurations = metadata.credential_configurations_supported
  if (!isObject(configurations)) {
    error('configurations_missing', 'credential_configurations_supported is missing or not an object')
    return found
  }
  for (const [id, configuration] of Object.entries(configurations)) {
    found.push(...configurationFindings(id, configuration, offered.includes(id)))
  }
  return found
}

/** What is wrong with `credential_request_encryption.jwks`, key by key, which the libraries refuse the metadata for. */
export function requestEncryptionKeyProblems(
  encryption: Json,
): { message: string; severity: FindingSeverity; spec: string }[] {
  const keys = isObject(encryption.jwks) && Array.isArray(encryption.jwks.keys) ? encryption.jwks.keys : []
  const required = { kid: `${VCI} §12.2.4`, alg: `${VCI} §10` }
  const problems = acceptedJwks(encryption.jwks, () => required).problems.map(({ key, message, severity, spec }) => ({
    message: `${key} of credential_request_encryption.jwks has ${message}`,
    severity,
    spec,
  }))
  const objects = keys.filter(isObject)
  if (objects.some((key) => typeof key.alg !== 'string')) {
    const message = 'a key of credential_request_encryption.jwks has no alg'
    problems.push({ message, severity: 'error', spec: `${VCI} §10` })
  }
  const kids = objects.map((key) => key.kid).filter((kid) => typeof kid === 'string' && kid !== '')
  if (new Set(kids).size !== kids.length) {
    const message = 'two keys of credential_request_encryption.jwks have the same kid'
    problems.push({ message, severity: 'error', spec: `${VCI} §12.2.4` })
  }
  return problems
}

/** Whether `issuer_info` is what the library reads: a non-empty array of `{ format, data, credential_ids? }`. */
export const issuerInfoAccepted = (value: unknown): boolean =>
  isNonEmptyArray(value) &&
  value.every(
    (entry) =>
      isObject(entry) &&
      typeof entry.format === 'string' &&
      (typeof entry.data === 'string' || isObject(entry.data)) &&
      (entry.credential_ids === undefined || isNonEmptyStringArray(entry.credential_ids)),
  )

function encryptionFindings(metadata: Json): Finding[] {
  const found: Finding[] = []
  const invalid = (message: string, severity: FindingSeverity = 'error', spec = `${VCI} §12.2.4`) =>
    found.push(assessmentFinding('vci.issuer_metadata.encryption_invalid', severity, message, spec))
  const request = metadata.credential_request_encryption
  if (request !== undefined) {
    if (!isObject(request)) invalid('credential_request_encryption is not an object')
    else {
      const keys = isObject(request.jwks) ? request.jwks.keys : undefined
      if (!isNonEmptyArray(keys)) invalid('credential_request_encryption has no jwks with keys')
      else if (!keys.every((key) => isObject(key) && typeof key.kid === 'string')) {
        invalid('a key of credential_request_encryption.jwks has no kid')
      }
      for (const { message, severity, spec } of requestEncryptionKeyProblems(request)) invalid(message, severity, spec)
      if (!isNonEmptyStringArray(request.enc_values_supported)) {
        invalid('credential_request_encryption has no non-empty enc_values_supported')
      }
      if (request.zip_values_supported !== undefined && !isNonEmptyStringArray(request.zip_values_supported)) {
        invalid('credential_request_encryption.zip_values_supported is not a non-empty array')
      }
      if (typeof request.encryption_required !== 'boolean') {
        invalid('credential_request_encryption has no boolean encryption_required')
      }
    }
  }
  const response = metadata.credential_response_encryption
  if (response !== undefined) {
    if (!isObject(response)) invalid('credential_response_encryption is not an object')
    else {
      if (!isNonEmptyStringArray(response.alg_values_supported)) {
        invalid('credential_response_encryption has no non-empty alg_values_supported')
      }
      if (!isNonEmptyStringArray(response.enc_values_supported)) {
        invalid('credential_response_encryption has no non-empty enc_values_supported')
      }
      if (response.zip_values_supported !== undefined && !isNonEmptyStringArray(response.zip_values_supported)) {
        invalid('credential_response_encryption.zip_values_supported is not a non-empty array')
      }
      if (typeof response.encryption_required !== 'boolean') {
        invalid('credential_response_encryption has no boolean encryption_required')
      }
    }
  }
  return found
}

/**
 * Why a `display` array is malformed: not a non-empty array of objects, a locale given twice, a missing `name` (for a
 * Credential's display), a `logo` or `background_image` without `uri`. Undefined when it is well formed.
 */
function displayProblem(display: unknown, { name }: { name: boolean }): string | undefined {
  if (!isNonEmptyArray(display) || !display.every(isObject)) return 'is not a non-empty array of objects'
  const locales = display.map((entry) => entry.locale).filter((locale) => locale !== undefined)
  if (new Set(locales).size !== locales.length) return 'has more than one object for a locale'
  for (const entry of display) {
    if (name && typeof entry.name !== 'string') return 'has an entry without a name'
    for (const image of ['logo', 'background_image']) {
      if (entry[image] !== undefined && !(isObject(entry[image]) && typeof entry[image].uri === 'string')) {
        return `has a ${image} without uri`
      }
    }
  }
  return undefined
}

/** One entry of `credential_configurations_supported` (§12.2.4, Appendix A.2.2, A.3.2, B.2). */
function configurationFindings(id: string, configuration: unknown, offered: boolean): Finding[] {
  const spec = `${VCI} §12.2.4`
  const found: Finding[] = []
  const finding = (code: string, severity: FindingSeverity, message: string, at: string | undefined = spec) =>
    found.push(assessmentFinding(`vci.issuer_metadata.${code}`, severity, `${id}: ${message}`, at))
  if (!isObject(configuration)) {
    finding('format_missing', 'error', 'the configuration is not an object')
    return found
  }
  const { format } = configuration
  const missing = (value: unknown): boolean => typeof value !== 'string' || value === ''
  if (missing(format)) finding('format_missing', 'error', 'the configuration has no format')
  if (format === 'dc+sd-jwt' && missing(configuration.vct)) {
    finding('vct_missing', 'error', 'a dc+sd-jwt configuration without vct', `${VCI} Appendix A.3.2`)
  }
  if (format === 'mso_mdoc' && missing(configuration.doctype)) {
    finding('doctype_missing', 'error', 'an mso_mdoc configuration without doctype', `${VCI} Appendix A.2.2`)
  }
  if (offered && !missing(format) && !STORED_FORMATS.includes(String(format))) {
    finding(
      'format_unsupported',
      'info',
      `medusa stores ${STORED_FORMATS.join(' and ')} only, not ${show(format)}`,
      undefined,
    )
  }
  if (configuration.scope !== undefined && typeof configuration.scope !== 'string') {
    finding('scope_invalid', 'error', 'scope is not a string')
  } else if (configuration.scope === '') {
    // RFC 6749 §3.3 gives a scope at least one character, without a MUST.
    finding('scope_invalid', 'warning', 'scope is empty: medusa reads it as absent', `${spec}, RFC 6749 §3.3`)
  }
  const binding = configuration.cryptographic_binding_methods_supported
  if (binding !== undefined && !isNonEmptyStringArray(binding)) {
    finding(
      'binding_methods_invalid',
      'error',
      'cryptographic_binding_methods_supported is not a non-empty array of strings',
    )
  }
  const signing = configuration.credential_signing_alg_values_supported
  if (signing !== undefined && !isNonEmptyArray(signing)) {
    finding('signing_algs_invalid', 'error', 'credential_signing_alg_values_supported is not a non-empty array')
  }
  const proofTypes = configuration.proof_types_supported
  if (binding !== undefined && proofTypes === undefined) {
    finding('proof_types_invalid', 'error', 'cryptographic_binding_methods_supported without proof_types_supported')
  }
  if (binding === undefined && proofTypes !== undefined) {
    finding('proof_types_invalid', 'error', 'proof_types_supported without cryptographic_binding_methods_supported')
  }
  if (proofTypes !== undefined) {
    if (!isObject(proofTypes)) finding('proof_types_invalid', 'error', 'proof_types_supported is not an object')
    else {
      for (const [type, proof] of Object.entries(proofTypes)) {
        found.push(...proofTypeFindings(id, type, proof))
      }
      const es256 = Object.entries(proofTypes).some(
        ([type, proof]) =>
          SENT_PROOF_TYPES.includes(type) &&
          isObject(proof) &&
          Array.isArray(proof.proof_signing_alg_values_supported) &&
          proof.proof_signing_alg_values_supported.includes('ES256'),
      )
      if (offered && !es256) {
        finding(
          'proof_alg_unsupported',
          'info',
          `medusa sends ${SENT_PROOF_TYPES.join(' or ')} proofs signed with ES256 only, which the configuration does not offer`,
          undefined,
        )
      }
    }
  }
  if (configuration.credential_metadata !== undefined) {
    const problem = credentialMetadataProblem(configuration.credential_metadata)
    if (problem)
      finding('credential_metadata_invalid', 'error', `credential_metadata ${problem}`, `${spec}, Appendix B.2`)
  }
  return found
}

function proofTypeFindings(id: string, type: string, proof: unknown): Finding[] {
  const invalid = (message: string) =>
    assessmentFinding('vci.issuer_metadata.proof_types_invalid', 'error', `${id}: ${message}`, `${VCI} §12.2.4`)
  if (!isObject(proof)) return [invalid(`the proof type ${type} is not an object`)]
  const found: Finding[] = []
  if (!isNonEmptyStringArray(proof.proof_signing_alg_values_supported)) {
    found.push(invalid(`the proof type ${type} has no non-empty proof_signing_alg_values_supported`))
  }
  const required = proof.key_attestations_required
  if (required !== undefined) {
    if (!isObject(required)) found.push(invalid(`the proof type ${type}'s key_attestations_required is not an object`))
    else {
      for (const key of ['key_storage', 'user_authentication']) {
        if (required[key] !== undefined && !isNonEmptyStringArray(required[key])) {
          found.push(invalid(`the proof type ${type}'s key_attestations_required.${key} is not a non-empty array`))
        }
      }
    }
  }
  return found
}

function credentialMetadataProblem(metadata: unknown): string | undefined {
  if (!isObject(metadata)) return 'is not an object'
  if (metadata.display !== undefined) {
    const problem = displayProblem(metadata.display, { name: true })
    if (problem) return `display ${problem}`
  }
  if (metadata.claims !== undefined) {
    const { claims } = metadata
    if (!isNonEmptyArray(claims)) return 'claims is not a non-empty array'
    for (const claim of claims) {
      if (!isObject(claim) || !isNonEmptyArray(claim.path)) return 'has a claim without a non-empty path'
      if (claim.mandatory !== undefined && typeof claim.mandatory !== 'boolean') {
        return `has a claim whose mandatory is not a boolean (${show(claim.path)})`
      }
      if (claim.display !== undefined) {
        const problem = displayProblem(claim.display, { name: false })
        if (problem) return `has a claim whose display ${problem} (${show(claim.path)})`
      }
    }
  }
  return undefined
}

// --- Authorization Server Metadata (RFC 8414; OpenID4VCI 1.0 §12.3) ----------------------------------------------

/** How the offer uses an authorization server: which grants it serves. */
export interface AuthorizationServerUse {
  preAuthorized: boolean
  authorizationCode: boolean
}

const AS_ENDPOINTS: [string, string][] = [
  ['authorization_endpoint', 'RFC 6749 §3.1'],
  ['token_endpoint', 'RFC 6749 §3.2'],
  ['pushed_authorization_request_endpoint', 'RFC 9126 §2'],
  ['jwks_uri', 'RFC 8414 §2'],
]

/** Whether the metadata says the server supports `grant` (RFC 8414 §2: the default is authorization_code, implicit). */
const supportsGrant = (metadata: Json, grant: string): boolean =>
  Array.isArray(metadata.grant_types_supported)
    ? metadata.grant_types_supported.includes(grant)
    : grant === AUTHORIZATION_CODE_GRANT

/** The parameters of the Authorization Server Metadata that list JWS algorithms, and where `none` is ruled out. */
export const SIGNING_ALGORITHMS: Record<string, string> = {
  dpop_signing_alg_values_supported: 'RFC 9449 §4.2, §5.1',
  introspection_endpoint_auth_signing_alg_values_supported: 'RFC 8414 §2',
  // The draft bans `none` from these lists in client metadata (§9) only; a server must refuse an attestation under it.
  client_attestation_signing_alg_values_supported: 'draft-ietf-oauth-attestation-based-client-auth-12 §7.1, §8',
  client_attestation_pop_signing_alg_values_supported: 'draft-ietf-oauth-attestation-based-client-auth-12 §7.2, §8',
}

export const namesNoAlgorithm = (alg: unknown) =>
  typeof alg === 'string' && (alg === '' || alg.toLowerCase() === 'none')

/** The entries of those lists that name no signature algorithm, for `authorizationServerFindings`. */
export function signingAlgorithmProblems(
  metadata: Json,
): { message: string; severity: FindingSeverity; spec: string }[] {
  return Object.entries(SIGNING_ALGORITHMS).flatMap(([name, spec]) => {
    const values = metadata[name]
    if (!Array.isArray(values)) return []
    return values.filter(namesNoAlgorithm).map((alg) => ({
      message: `${name} lists ${JSON.stringify(alg)}, which is no signature algorithm: medusa leaves it out`,
      // `none` is ruled out by the specifications; an empty or miscased value only means nothing.
      severity: alg === 'none' ? ('error' as const) : ('warning' as const),
      spec,
    }))
  })
}

/** The Authorization Server Metadata of `identifier` (RFC 8414 §2, §3.3), for the grants the offer has it serve. */
export function authorizationServerFindings(
  metadata: Json,
  identifier: string,
  use: AuthorizationServerUse,
  options: UrlCheckOptions = {},
): Finding[] {
  const found: Finding[] = []
  const finding = (code: string, severity: FindingSeverity, message: string, spec: string) =>
    found.push(assessmentFinding(`vci.as_metadata.${code}`, severity, `${identifier}: ${message}`, spec))

  if (metadata.issuer === undefined) {
    finding('issuer_missing', 'error', 'the Authorization Server Metadata has no issuer', 'RFC 8414 §2')
  } else if (metadata.issuer !== identifier) {
    finding(
      'issuer_mismatch',
      'error',
      `the Authorization Server Metadata's issuer ${show(metadata.issuer)} is not the identifier its URL was built from`,
      'RFC 8414 §3.3',
    )
  }
  if (metadata.token_endpoint === undefined) {
    finding('token_endpoint_missing', 'error', 'the Authorization Server Metadata has no token_endpoint', 'RFC 8414 §2')
  }
  for (const [endpoint, spec] of AS_ENDPOINTS) {
    if (metadata[endpoint] === undefined) continue
    const problem = httpsUrlProblem(metadata[endpoint], options)
    if (problem) finding('not_https', problem.severity, `${endpoint} ${problem.message}`, spec)
  }
  const authorizationCode = use.authorizationCode || supportsGrant(metadata, AUTHORIZATION_CODE_GRANT)
  if (authorizationCode && metadata.authorization_endpoint === undefined) {
    finding(
      'authorization_endpoint_missing',
      'error',
      'the server supports the authorization code grant but has no authorization_endpoint',
      'RFC 8414 §2',
    )
  }
  if (authorizationCode && metadata.response_types_supported === undefined) {
    finding(
      'response_types_missing',
      'error',
      'the server supports the authorization code grant but has no response_types_supported',
      `RFC 8414 §2, ${VCI} §12.2.4`,
    )
  }
  const advertised = (grant: string, label: string) => {
    if (!supportsGrant(metadata, grant)) {
      finding(
        'grant_type_not_advertised',
        'warning',
        `the offer's ${label} grant is not in grant_types_supported (${Array.isArray(metadata.grant_types_supported) ? metadata.grant_types_supported.join(', ') : 'absent: authorization_code, implicit'}): medusa sends the token request anyway`,
        `${VCI} §4.1.1, RFC 8414 §2`,
      )
    }
  }
  if (use.preAuthorized) advertised(PRE_AUTHORIZED_GRANT, 'pre-authorized_code')
  if (use.authorizationCode) {
    advertised(AUTHORIZATION_CODE_GRANT, 'authorization_code')
    if (metadata.pushed_authorization_request_endpoint === undefined) {
      finding(
        'par_missing',
        'warning',
        'the offer has the authorization code grant, but the server has no pushed_authorization_request_endpoint',
        `${VCI} §5`,
      )
    }
    if (
      !(
        Array.isArray(metadata.code_challenge_methods_supported) &&
        metadata.code_challenge_methods_supported.includes('S256')
      )
    ) {
      finding(
        'pkce_s256_missing',
        'warning',
        'the offer has the authorization code grant, but code_challenge_methods_supported does not list S256',
        `${VCI} §5, RFC 8414 §2`,
      )
    }
  }
  if (
    metadata.require_pushed_authorization_requests === true &&
    metadata.pushed_authorization_request_endpoint === undefined
  ) {
    finding(
      'par_required_without_endpoint',
      'warning',
      'require_pushed_authorization_requests is true, but there is no pushed_authorization_request_endpoint',
      'RFC 9126 §5',
    )
  }
  const anonymous = metadata['pre-authorized_grant_anonymous_access_supported']
  if (anonymous !== undefined && typeof anonymous !== 'boolean') {
    finding(
      'anonymous_access_invalid',
      'error',
      'pre-authorized_grant_anonymous_access_supported is not a boolean',
      `${VCI} §12.3`,
    )
  } else if (use.preAuthorized && anonymous !== true) {
    finding(
      'anonymous_access_unsupported',
      'info',
      'the server does not accept a pre-authorized Token Request without client_id (pre-authorized_grant_anonymous_access_supported is not true), and medusa sends none',
      `${VCI} §12.3`,
    )
  }
  for (const { message, severity, spec } of signingAlgorithmProblems(metadata)) {
    finding('alg_invalid', severity, message, spec)
  }
  if (metadata.signed_metadata !== undefined) {
    finding(
      'signed_metadata_ignored',
      'info',
      'the server publishes signed_metadata, which medusa does not check',
      'RFC 8414 §2.1',
    )
  }
  return found
}

// --- OpenID4VC HAIP 1.0 §4 ----------------------------------------------------------------------------------------

/**
 * What HAIP 1.0 §4 (and §7) requires of the Credential Issuer and its Authorization Server, as findings `haip.vci.*`.
 * `severity` is `error` when the issuer follows the profile (its offer came as `haip-vci://`, §4.2), `warning`
 * otherwise: a MUST of a profile the issuer does not claim.
 */
export function haipFindings(
  issuer: Json,
  authorizationServer: { identifier: string; metadata: Json } | undefined,
  severity: FindingSeverity,
): Finding[] {
  const found: Finding[] = []
  const finding = (code: string, message: string, section: string, level: FindingSeverity = severity) =>
    found.push(assessmentFinding(`haip.vci.${code}`, level, message, `${HAIP} ${section}`))
  const configurations = isObject(issuer.credential_configurations_supported)
    ? Object.entries(issuer.credential_configurations_supported).filter((entry): entry is [string, Json] =>
        isObject(entry[1]),
      )
    : []

  if (!configurations.some(([, configuration]) => STORED_FORMATS.includes(String(configuration.format)))) {
    finding('format_unsupported', 'no credential configuration is dc+sd-jwt or mso_mdoc', '§4')
  }
  const unscoped = configurations
    .filter(([, configuration]) => typeof configuration.scope !== 'string')
    .map(([id]) => id)
  if (unscoped.length > 0)
    finding('scope_missing', `credential configuration(s) without scope: ${unscoped.join(', ')}`, '§4.1')
  const bound = configurations.some(
    ([, configuration]) => configuration.cryptographic_binding_methods_supported !== undefined,
  )
  if (bound && issuer.nonce_endpoint === undefined) {
    finding('nonce_endpoint_missing', 'a configuration requires key binding, but there is no nonce_endpoint', '§4.1')
  }
  for (const [id, configuration] of configurations) {
    const proofTypes = isObject(configuration.proof_types_supported) ? configuration.proof_types_supported : {}
    for (const type of SENT_PROOF_TYPES) {
      const proof = proofTypes[type]
      if (!isObject(proof)) continue
      const algs = proof.proof_signing_alg_values_supported
      if (!(Array.isArray(algs) && algs.includes('ES256'))) {
        finding('proof_es256_missing', `${id}: the ${type} proof type does not accept ES256`, '§7')
      }
    }
  }
  if (!authorizationServer) return found
  const { identifier, metadata } = authorizationServer
  if (!supportsGrant(metadata, AUTHORIZATION_CODE_GRANT) || metadata.authorization_endpoint === undefined) {
    finding('authorization_code_unsupported', `${identifier} does not support the authorization code flow`, '§4')
  }
  if (metadata.pushed_authorization_request_endpoint === undefined) {
    finding('par_missing', `${identifier} has no pushed_authorization_request_endpoint`, '§4')
  }
  if (
    !(
      Array.isArray(metadata.code_challenge_methods_supported) &&
      metadata.code_challenge_methods_supported.includes('S256')
    )
  ) {
    finding('pkce_s256_missing', `${identifier} does not list S256 in code_challenge_methods_supported`, '§4')
  }
  if (!isNonEmptyArray(metadata.dpop_signing_alg_values_supported)) {
    finding('dpop_missing', `${identifier} has no dpop_signing_alg_values_supported`, '§4')
  }
  if (metadata.authorization_response_iss_parameter_supported !== true) {
    finding(
      'iss_not_advertised',
      `${identifier} does not set authorization_response_iss_parameter_supported to true (RFC 9207 §2.3)`,
      '§4',
    )
  }
  const methods = metadata.token_endpoint_auth_methods_supported
  if (!(Array.isArray(methods) && methods.includes('attest_jwt_client_auth'))) {
    finding(
      'wallet_attestation_not_advertised',
      `${identifier} does not list attest_jwt_client_auth in token_endpoint_auth_methods_supported; medusa sends no Wallet Attestation`,
      '§4.4.1',
      'info',
    )
  }
  return found
}
