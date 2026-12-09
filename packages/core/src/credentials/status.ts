import {
  JsonEncoder,
  JwsService,
  Kms,
  MdocRecord,
  SdJwtVcRecord,
  StatusListCwt,
  TypedArrayEncoder,
  X509Certificate,
  X509Service,
} from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { IssuanceError, StatusCheckError, StatusNotValidError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import {
  decodeStatusList,
  inflateStatusList,
  readStatusReference,
  type StatusList,
  type StatusName,
  type StatusReference,
  statusAt,
  statusName,
} from './status-list.js'
import type { StatusOnReceipt } from './types.js'

/** The media type of a Status List Token in JWT format. */
export const STATUS_LIST_JWT = 'application/statuslist+jwt'
/** The media type of a Status List Token in CWT format. */
export const STATUS_LIST_CWT = 'application/statuslist+cwt'

/** The format of a Status List Token: JWT (`application/statuslist+jwt`) or CWT (`application/statuslist+cwt`). */
export type StatusListFormat = 'jwt' | 'cwt'

/** Who signed a Status List Token, from the key material the token carries. */
export interface StatusListSigner {
  /**
   * `x5c`: the leaf of the certificate chain in the JWT header; `x5chain`: the leaf of the certificate chain in the
   * CWT's COSE header; `jwk`: the key in the JWT header.
   */
  method: 'x5c' | 'x5chain' | 'jwk'
  /** Subject and issuer of the leaf certificate, for `x5c` and `x5chain`. */
  subject?: string
  issuer?: string
  /** RFC 7638 JWK thumbprint (SHA-256, base64url) of the signing key. */
  thumbprint: string
}

/** The outcome of checking a credential's status against its Status List Token, fetched fresh. */
export interface CredentialStatus {
  credentialId: string
  status: StatusName
  /** The raw value at `idx`. */
  value: number
  idx: number
  uri: string
  signer: StatusListSigner
  /**
   * Whether the Status List Token is signed by the key that signed the credential (the leaf of the SD-JWT VC's
   * `x5c`, or of the mdoc's issuer certificate chain). False when another key signed it, even one certified by the
   * same CA, or when the credential names no key medusa can compare.
   */
  signerLinkedToIssuer: boolean
  /**
   * What the token says about itself: its `format`, `iat`, `exp` and `ttl` (seconds) when present, `bits` per entry,
   * and the `aggregation_uri` of its list when it has one.
   */
  list: {
    format: StatusListFormat
    /** Absent when the token has no `iat`, which is then a warning. */
    issuedAt?: Date
    expiresAt?: Date
    ttl?: number
    bits: number
    aggregationUri?: string
  }
  /** With `aggregation`: the Status List Aggregation, when the token or the issuer metadata advertises one. */
  aggregation?: StatusListAggregation
  /**
   * What is wrong with the Status List Token or its answer although the status could be read from it, each naming the
   * rule it breaks and how hard (e.g. `(Token Status List §5.1: MUST)`). Without `enforceStatus` the status is
   * reported all the same, with these warnings; with it, a MUST (or ISO "shall") broken fails the check instead, and
   * only the SHOULD-level ones are left here. Empty when nothing is wrong. See `STANDARDS.md` for the rules.
   */
  warnings: string[]
  checkedAt: Date
  /** The `status` exchange holding the request for the token and its answer. */
  exchangeId: string
}

/**
 * A Status List Aggregation (draft-ietf-oauth-status-list, Section 9): the URIs of every Status List Token of an
 * issuer, found in the token's `aggregation_uri` or in the issuer metadata's `status_list_aggregation_endpoint`.
 */
export interface StatusListAggregation {
  /** `status_list`: the token's `aggregation_uri`; `issuer_metadata`: `status_list_aggregation_endpoint`. */
  source: 'status_list' | 'issuer_metadata'
  uri: string
  /** The `status_lists` it answered with; absent when it could not be fetched or read. */
  statusLists?: string[]
  /** Why it could not be fetched or read. It does not fail the check: the status is established already. */
  error?: { name: string; message: string }
}

export interface CheckStatusOptions {
  /**
   * Also fetch the Status List Aggregation, in the same `status` exchange. The result carries it as `aggregation`,
   * or leaves it out when neither the token nor the issuer metadata advertises one.
   */
  aggregation?: boolean
}

/** Checks the status of a stored credential. */
export type CheckStatus = (
  record: SdJwtVcRecord | MdocRecord,
  options?: CheckStatusOptions,
) => Promise<CredentialStatus>

/**
 * The credential record metadata key under which the wallet keeps the `status_list_aggregation_endpoint` the issuer
 * metadata advertised when the credential was received: `{ endpoint }`.
 */
export const AGGREGATION_METADATA_KEY = 'medusa:status-list-aggregation'

const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value !== ''

/**
 * The `status_list_aggregation_endpoint` of the issuer metadata: the authorization server's (RFC 8414 metadata, where
 * the draft recommends it), else the credential issuer's own.
 */
export function aggregationEndpointOf(metadata: {
  credentialIssuer: unknown
  authorizationServers?: unknown[]
}): string | undefined {
  for (const candidate of [...(metadata.authorizationServers ?? []), metadata.credentialIssuer]) {
    const endpoint = isRecord(candidate) ? candidate.status_list_aggregation_endpoint : undefined
    if (isNonEmptyString(endpoint)) return endpoint
  }
  return undefined
}

// Accepted clock skew for `exp` and `iat`, as Credo's default.
const SKEW_SECONDS = 30

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const thumbprint = (jwk: Kms.PublicJwk) => TypedArrayEncoder.toBase64Url(jwk.getJwkThumbprint('sha-256'))

function decodeJwtPart(part: string | undefined, name: string): Record<string, unknown> {
  try {
    const value: unknown = JsonEncoder.fromBase64Url(part ?? '')
    if (isRecord(value)) return value
  } catch {
    // Reported below.
  }
  throw new Error(`the Status List Token ${name} is not a base64url JSON object`)
}

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.every((entry) => typeof entry === 'string')

/**
 * Something wrong with a Status List Token, its answer or the credential's reference. `must`: it breaks a MUST (or an
 * ISO "shall") of the specification its message names, so with status enforced no statement about the status can be
 * made; otherwise it breaks a SHOULD or a relying party policy, a warning whatever the mode.
 */
interface Finding {
  message: string
  must: boolean
}

/** The Token Status List draft medusa follows, as Credo's `@owf/token-status-list` 0.4 does: draft 16. */
const TSL = 'Token Status List'
const must = (message: string, rule: string): Finding => ({ message: `${message} (${rule}: MUST)`, must: true })
const should = (message: string, rule: string): Finding => ({ message: `${message} (${rule}: SHOULD)`, must: false })

/** What a verified Status List Token says, in either format; its claims are checked by `assess`. */
interface VerifiedToken {
  format: StatusListFormat
  signer: StatusListSigner
  key: Kms.PublicJwk
  subject: unknown
  /** Seconds since the epoch, as the token has them. */
  iat: unknown
  exp: unknown
  nbf: unknown
  ttl: unknown
  list: StatusList
  aggregationUri: string | undefined
  /** What is wrong with the token although it could be read. */
  findings: Finding[]
}

/** The key that signed the token, from its own `x5c` chain or `jwk`; the chain is checked against its own root. */
async function verifyJwtSignature(
  agent: MedusaAgent,
  token: string,
  header: Record<string, unknown>,
): Promise<{ signer: StatusListSigner; key: Kms.PublicJwk }> {
  const jws = agent.dependencyManager.resolve(JwsService)
  if (header.x5c !== undefined) {
    if (!isStringArray(header.x5c))
      throw new Error('the Status List Token `x5c` header is not an array of certificates')
    const chain = header.x5c.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
    const leaf = chain[0] as X509Certificate
    const { isValid } = await jws.verifyJws(agent.context, {
      jws: token,
      jwsSigner: { method: 'x5c', x5c: header.x5c, jwk: leaf.publicJwk },
      // As the `presented-chain` trust policy: the anchor is the root of the chain the token carries.
      trustedCertificates: header.x5c.slice(-1),
    })
    if (!isValid) throw new Error('the Status List Token signature does not verify with its x5c certificate')
    return {
      key: leaf.publicJwk,
      signer: { method: 'x5c', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(leaf.publicJwk) },
    }
  }
  if (isRecord(header.jwk)) {
    const key = Kms.PublicJwk.fromUnknown(header.jwk)
    const { isValid } = await jws.verifyJws(agent.context, { jws: token, jwsSigner: { method: 'jwk', jwk: key } })
    if (!isValid) throw new Error('the Status List Token signature does not verify with its jwk header')
    return { key, signer: { method: 'jwk', thumbprint: thumbprint(key) } }
  }
  throw new Error(
    `the Status List Token carries no x5c or jwk header to verify it with${typeof header.kid === 'string' ? ` (kid ${header.kid} alone is not resolved)` : ''}`,
  )
}

/** The JWT `typ` of a Status List Token; RFC 7515 §4.1.9 lets it carry the `application/` prefix, in any case. */
const isStatusListJwtType = (typ: unknown) =>
  typeof typ === 'string' && ['statuslist+jwt', STATUS_LIST_JWT].includes(typ.toLowerCase())

/** A Status List Token in JWT format: `typ` `statuslist+jwt`, signed with the key its header carries. */
async function readJwt(agent: MedusaAgent, token: string): Promise<VerifiedToken> {
  const [header64, payload64] = token.split('.')
  const header = decodeJwtPart(header64, 'header')
  const payload = decodeJwtPart(payload64, 'payload')
  const findings: Finding[] = []
  if (!isStatusListJwtType(header.typ)) {
    findings.push(
      must(`the Status List Token \`typ\` is ${JSON.stringify(header.typ)}, not "statuslist+jwt"`, `${TSL} §5.1`),
    )
  }
  const { signer, key } = await verifyJwtSignature(agent, token, header)
  const { aggregationUri, ...list } = await decodeStatusList(payload.status_list)
  return {
    format: 'jwt',
    signer,
    key,
    subject: payload.sub,
    iat: payload.iat,
    exp: payload.exp,
    nbf: payload.nbf,
    ttl: payload.ttl,
    list,
    aggregationUri,
    findings,
  }
}

const toSeconds = (date: Date | undefined) => (date === undefined ? undefined : date.getTime() / 1000)

/**
 * A Status List Token in CWT format: a COSE_Sign1 whose protected header has `typ` (16)
 * `application/statuslist+cwt`, signed by the leaf of the `x5chain` (33) it carries, which is checked against its own
 * root. Decoding and the claims set come from `@owf/token-status-list` (Credo's `StatusListCwt`); the signature is
 * verified here, with Credo's KMS, as Credo's own COSE context does.
 */
async function readCwt(agent: MedusaAgent, token: Uint8Array): Promise<VerifiedToken> {
  let cwt: StatusListCwt
  try {
    cwt = StatusListCwt.fromToken(token)
  } catch (cause) {
    throw new Error(`the Status List Token is not a status list CWT: ${errorMessage(cause)}`, { cause })
  }
  const findings: Finding[] = []
  if (cwt.typ !== STATUS_LIST_CWT) {
    findings.push(
      must(`the Status List Token \`typ\` (16) is ${JSON.stringify(cwt.typ)}, not "${STATUS_LIST_CWT}"`, `${TSL} §5.2`),
    )
  }
  if (cwt.signature === undefined) {
    throw new Error('the Status List Token is not a COSE_Sign1: a MAC (COSE_Mac0) cannot be verified by a holder')
  }
  const sign1 = cwt.asSign1
  const x5chain = sign1.x5chain
  if (!x5chain) {
    throw new Error(
      `the Status List Token carries no x5chain to verify it with${cwt.keyId === undefined ? '' : ' (kid alone is not resolved)'}`,
    )
  }
  const chain = x5chain.map((certificate) => X509Certificate.fromRawCertificate(certificate))
  const leaf = chain[0] as X509Certificate
  // As the `presented-chain` trust policy: the anchor is the root of the chain the token carries.
  await X509Service.validateCertificateChain(agent.context, {
    certificateChain: chain.map((certificate) => certificate.toString('base64')),
    trustedCertificates: [(chain.at(-1) as X509Certificate).toString('base64')],
  })
  const algorithm = sign1.jwaAlgorithm
  if (algorithm === undefined) throw new Error('the Status List Token has no `alg` (1) in its protected header')
  const { verified } = await agent.kms.verify({
    key: { publicJwk: leaf.publicJwk.toJson() },
    algorithm: algorithm as Kms.KnownJwaSignatureAlgorithm,
    data: sign1.toBeSigned(),
    signature: sign1.signature,
  })
  if (!verified) throw new Error('the Status List Token signature does not verify with its x5chain certificate')
  const { payload } = cwt
  const statusList = payload.getClaim(65533)
  return {
    format: 'cwt',
    signer: { method: 'x5chain', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(leaf.publicJwk) },
    key: leaf.publicJwk,
    subject: payload.subject,
    iat: toSeconds(payload.issuedAt),
    exp: toSeconds(payload.expirationTime),
    nbf: toSeconds(payload.notBefore),
    ttl: payload.timeToLive,
    list: await inflateStatusList(statusList.bits, statusList.compressedStatusList),
    aggregationUri: statusList.aggregationUri,
    findings,
  }
}

/** A claim that must be a number of seconds; anything else breaks the draft and reads as absent. */
function seconds(value: unknown, name: string, rule: string, findings: Finding[]): number | undefined {
  if (value === undefined) return undefined
  if (typeof value === 'number' && Number.isFinite(value)) return value
  findings.push(must(`the Status List Token \`${name}\` is not a number`, rule))
  return undefined
}

/**
 * The value at the credential's index, and what the token's claims say about it (draft §8.3 steps 3b and 4). The
 * status is read whenever the list can be, beside what the claims break: `sub` missing or not the credential's `uri`,
 * no `iat`, an `exp` passed, an `nbf` to come, a `ttl` that is not a positive number (each a MUST), or an `iat` in the
 * future (a SHOULD: freshness is local policy). An index beyond the list leaves no status to read and throws.
 */
function assess(token: VerifiedToken, reference: StatusReference, now: Date) {
  const findings = [...token.findings]
  // The claims of each format: §5.1 for a JWT, §5.2 for a CWT.
  const claims = `${TSL} ${token.format === 'jwt' ? '§5.1' : '§5.2'}`
  if (token.subject === undefined) findings.push(must('the Status List Token has no `sub`', claims))
  else if (token.subject !== reference.uri) {
    findings.push(
      must(`the Status List Token \`sub\` ${JSON.stringify(token.subject)} is not the credential's uri`, `${TSL} §8.3`),
    )
  }
  const nowSeconds = now.getTime() / 1000
  const iat = seconds(token.iat, 'iat', claims, findings)
  if (token.iat === undefined) findings.push(must('the Status List Token has no `iat`', claims))
  else if (iat !== undefined && iat - SKEW_SECONDS > nowSeconds) {
    findings.push(
      should(`the Status List Token was issued in the future, at ${new Date(iat * 1000).toISOString()}`, `${TSL} §8.3`),
    )
  }
  const exp = seconds(token.exp, 'exp', claims, findings)
  if (exp !== undefined && exp + SKEW_SECONDS < nowSeconds) {
    findings.push(must(`the Status List Token expired at ${new Date(exp * 1000).toISOString()}`, `${TSL} §8.3`))
  }
  const nbf = seconds(token.nbf, 'nbf', claims, findings)
  if (nbf !== undefined && nbf - SKEW_SECONDS > nowSeconds) {
    findings.push(
      must(
        `the Status List Token is not valid before ${new Date(nbf * 1000).toISOString()}`,
        `${claims}, ${token.format === 'jwt' ? 'RFC 7519' : 'RFC 8392'}`,
      ),
    )
  }
  let ttl = seconds(token.ttl, 'ttl', claims, findings)
  if (ttl !== undefined && ttl <= 0) {
    findings.push(must('the Status List Token `ttl` is not positive', claims))
    ttl = undefined
  }
  let value: number
  try {
    value = statusAt(token.list, reference.idx)
  } catch (cause) {
    throw new Error(`${errorMessage(cause)}: the credential must be rejected (${TSL} §8.3)`, { cause })
  }
  return {
    signer: token.signer,
    key: token.key,
    value,
    list: {
      format: token.format,
      ...(iat !== undefined && { issuedAt: new Date(iat * 1000) }),
      ...(exp !== undefined && { expiresAt: new Date(exp * 1000) }),
      ...(ttl !== undefined && { ttl }),
      bits: token.list.bits,
      ...(token.aggregationUri !== undefined && { aggregationUri: token.aggregationUri }),
    },
    findings,
  }
}

/** The media type of a response, lowercase and without parameters. */
const mediaType = (contentType: string | null) => contentType?.split(';')[0]?.trim().toLowerCase()

/** COSE_Sign1 (tag 18) and COSE_Mac0 (tag 17), as the first byte of a tagged CBOR item. */
const COSE_TAGS = [0xd2, 0xd1]

/**
 * Reads the answer of the status list `uri` by its content type, the media type the draft has the server answer with
 * (§8.2). The status is read whenever it can be, beside what breaks a rule: an answer whose content type is missing or
 * another is read by its shape (a tagged COSE structure as a CWT, three dot-separated parts as a JWT); a JWT list for
 * an mdoc, which ISO/IEC 18013-5 requires to be a CWT; and a CWT list for an SD-JWT VC, which the SD-JWT VC draft
 * (§3.2.2.2) requires to be a JWT.
 */
async function readAnswer(agent: MedusaAgent, response: Response, mdoc: boolean): Promise<VerifiedToken> {
  const contentType = response.headers.get('content-type')
  const type = mediaType(contentType)
  const bytes = new Uint8Array(await response.arrayBuffer())
  const findings: Finding[] = []
  let format: StatusListFormat
  if (type === STATUS_LIST_CWT) format = 'cwt'
  else if (type === STATUS_LIST_JWT) format = 'jwt'
  else {
    const text = new TextDecoder().decode(bytes).trim()
    if (COSE_TAGS.includes(bytes[0] ?? -1)) format = 'cwt'
    else if (/^[\w-]+\.[\w-]+\.[\w-]*$/.test(text)) format = 'jwt'
    else {
      throw new Error(
        `the answer's content type is ${JSON.stringify(contentType)}, and its body is neither a CWT nor a JWT`,
      )
    }
    findings.push(
      must(
        `the answer's content type is ${JSON.stringify(contentType)}, not ${format === 'cwt' ? STATUS_LIST_CWT : STATUS_LIST_JWT}`,
        `${TSL} §8.2`,
      ),
    )
  }
  if (format === 'jwt' && mdoc) {
    findings.push({
      message: "an mdoc's status list must be a CWT, and this one is a JWT (ISO/IEC 18013-5: shall)",
      must: true,
    })
  }
  if (format === 'cwt' && !mdoc) {
    findings.push(must("an SD-JWT VC's status list must be a JWT, and this one is a CWT", 'SD-JWT VC §3.2.2.2'))
  }
  const token =
    format === 'cwt' ? await readCwt(agent, bytes) : await readJwt(agent, new TextDecoder().decode(bytes).trim())
  return { ...token, findings: [...findings, ...token.findings] }
}

/** The `status` of an mdoc's MSO, as the plain object `readStatusReference` reads; undefined when it has none. */
function mdocStatus(record: MdocRecord): unknown {
  const statusList = record.firstCredential.issuerSigned.issuerAuth.mobileSecurityObject.status?.statusList
  return statusList === undefined ? undefined : { status_list: { uri: statusList.uri, idx: statusList.idx } }
}

/** The status list reference a credential carries: in its SD-JWT VC payload, or in its mdoc MSO. */
export function statusReferenceOf(record: SdJwtVcRecord | MdocRecord): ReturnType<typeof readStatusReference> {
  try {
    return readStatusReference(
      record instanceof SdJwtVcRecord
        ? (record.firstCredential.payload as Record<string, unknown>).status
        : mdocStatus(record),
    )
  } catch (cause) {
    return { problem: `the MSO \`status\` could not be read: ${errorMessage(cause)}` }
  }
}

/** The credential's reference, or StatusCheckError when it has none medusa can check. */
function referenceOf(record: SdJwtVcRecord | MdocRecord): StatusReference {
  const read = statusReferenceOf(record)
  if (read === undefined) throw new StatusCheckError('The credential carries no status list reference')
  if ('problem' in read)
    throw new StatusCheckError(`The credential's status list reference is malformed: ${read.problem}`)
  return read.reference
}

/** The aggregation advertised for `record`: by its Status List Token first, else by the issuer metadata it kept. */
function aggregationFor(
  record: SdJwtVcRecord | MdocRecord,
  aggregationUri: string | undefined,
): Pick<StatusListAggregation, 'source' | 'uri'> | undefined {
  if (aggregationUri !== undefined) return { source: 'status_list', uri: aggregationUri }
  const kept: unknown = record.metadata.get(AGGREGATION_METADATA_KEY)
  const endpoint = isRecord(kept) ? kept.endpoint : undefined
  return isNonEmptyString(endpoint) ? { source: 'issuer_metadata', uri: endpoint } : undefined
}

/** Fetches a Status List Aggregation: `application/json` holding `status_lists`, an array of URIs. */
async function fetchAggregation(agent: MedusaAgent, uri: string): Promise<string[]> {
  if (!URL.canParse(uri)) throw new StatusCheckError(`The status list aggregation uri is not a URL: ${uri}`)
  const { protocol } = new URL(uri)
  if (protocol !== 'https:' && !(protocol === 'http:' && agent.config.allowInsecureHttpUrls)) {
    throw new StatusCheckError(`The status list aggregation uri is not https: ${uri}`)
  }
  let response: Response
  try {
    response = await agent.config.agentDependencies.fetch(uri, {
      headers: { accept: 'application/json' },
      cache: 'no-store',
    })
  } catch (cause) {
    throw new StatusCheckError(`The status list aggregation could not be fetched: ${errorMessage(cause)}`, { cause })
  }
  const body = await response.text()
  if (!response.ok) {
    throw new StatusCheckError(`The status list aggregation answered HTTP ${response.status}`, { response: body })
  }
  const type = response.headers.get('content-type')
  if (mediaType(type) !== 'application/json') {
    throw new StatusCheckError(
      `The status list aggregation's content type is ${JSON.stringify(type)}, not application/json`,
      { response: body },
    )
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch (cause) {
    throw new StatusCheckError('The status list aggregation is not JSON', { cause, response: body })
  }
  const lists = isRecord(parsed) ? parsed.status_lists : undefined
  if (!Array.isArray(lists) || !lists.every((entry) => typeof entry === 'string' && URL.canParse(entry))) {
    throw new StatusCheckError('The status list aggregation has no `status_lists` array of URIs', {
      response: parsed,
    })
  }
  return lists as string[]
}

/** The key that signed the credential: the leaf of its SD-JWT VC `x5c`, or of its mdoc issuer certificate chain. */
function credentialKey(record: SdJwtVcRecord | MdocRecord): Kms.PublicJwk | undefined {
  try {
    if (record instanceof MdocRecord) {
      return X509Certificate.fromRawCertificate(record.firstCredential.signingCertificate).publicJwk
    }
    const x5c = (record.firstCredential.header as Record<string, unknown>).x5c
    if (!isStringArray(x5c)) return undefined
    return X509Certificate.fromEncodedCertificate(x5c[0] as string).publicJwk
  } catch {
    // An imported credential is not verified: its certificate may not be one, and then nothing links to it.
    return undefined
  }
}

/**
 * What the check on receipt found wrong without status enforced: recorded as the error of the issuance's `status` step,
 * so frontends warn about it. It never fails the issuance.
 */
class StatusListWarning extends Error {
  override name = 'StatusListWarning'
}

/** Checks stored credentials on demand, and every received one that points at a status list. */
export interface StatusChecker {
  check: CheckStatus
  /**
   * On receipt, inside the running issuance exchange as its `status` step, before anything is stored: checks the
   * status of each credential that carries a status list reference, as `check` does, and returns what it found for
   * each. Without status enforced it never fails: a status that is not VALID, a rule the token breaks, or a status
   * that cannot be established at all is a warning, left as the error of the `status` step. With status enforced, any
   * of those but a SHOULD-level warning fails with IssuanceError, and nothing is stored.
   */
  checkOnReceipt(
    records: ReadonlyArray<SdJwtVcRecord | MdocRecord>,
  ): Promise<Map<SdJwtVcRecord | MdocRecord, StatusOnReceipt>>
}

/** Refuses a status list `uri` medusa may not fetch: anything but https, or http without `allowInsecureHttp`. */
function assertFetchable(agent: MedusaAgent, uri: string): void {
  const { protocol } = new URL(uri)
  if (protocol !== 'https:' && !(protocol === 'http:' && agent.config.allowInsecureHttpUrls)) {
    throw new StatusCheckError(`The status list uri is not https: ${uri}`)
  }
}

const hex = (value: number) => `0x${value.toString(16).padStart(2, '0')}`

/**
 * The credential record metadata key under which the wallet keeps what the status check on receipt found, as
 * `StatusOnReceipt` with `checkedAt` an ISO string.
 */
export const STATUS_ON_RECEIPT_METADATA_KEY = 'medusa:status-on-receipt'

/** What the check on receipt found for `record`, when it was checked. */
export function statusOnReceiptOf(record: SdJwtVcRecord | MdocRecord): StatusOnReceipt | undefined {
  const kept: unknown = record.metadata.get(STATUS_ON_RECEIPT_METADATA_KEY)
  if (!isRecord(kept) || typeof kept.checkedAt !== 'string' || !Array.isArray(kept.warnings)) return undefined
  return { ...(kept as unknown as StatusOnReceipt), checkedAt: new Date(kept.checkedAt) }
}

/**
 * Each check is its own `status` exchange, naming the credential, with a single `status` step: the request for the
 * Status List Token, sent past every HTTP cache, and its answer (and the aggregation's, when asked for). Nothing else
 * changes: the credential stays stored whatever its status. With `enforce` (the wallet's `enforceStatus`), a check
 * fails as a relying party must refuse the credential: StatusCheckError when the token breaks a MUST, so no statement
 * about the status can be made, and StatusNotValidError when the status is not VALID.
 */
export function createStatusChecker(
  agent: MedusaAgent,
  { recorder, store, enforce = false }: { recorder: ExchangeRecorder; store: ExchangeStore; enforce?: boolean },
): StatusChecker {
  /** Fetches and verifies the token `reference` names, in the step that runs; StatusCheckError when it cannot. */
  async function establish(record: SdJwtVcRecord | MdocRecord, reference: StatusReference, now: Date) {
    const mdoc = record instanceof MdocRecord
    let response: Response
    try {
      // Always fresh: a cached list could hide a revocation for as long as its max-age. An mdoc asks for the CWT
      // ISO/IEC 18013-5 requires; an SD-JWT VC for the JWT the SD-JWT VC draft requires.
      response = await agent.config.agentDependencies.fetch(reference.uri, {
        headers: { accept: mdoc ? STATUS_LIST_CWT : STATUS_LIST_JWT },
        cache: 'no-store',
      })
    } catch (cause) {
      throw new StatusCheckError(`The status list could not be fetched: ${errorMessage(cause)}`, { cause })
    }
    if (!response.ok) {
      throw new StatusCheckError(`The status list answered HTTP ${response.status}`, {
        response: await response.text(),
      })
    }
    try {
      return assess(await readAnswer(agent, response, mdoc), reference, now)
    } catch (cause) {
      throw new StatusCheckError(`The status list could not be verified: ${errorMessage(cause)}`, { cause })
    }
  }

  /** Whether the key that signed the list is the one that signed the credential. */
  const linked = (record: SdJwtVcRecord | MdocRecord, key: Kms.PublicJwk) => {
    const issuerKey = credentialKey(record)
    return issuerKey !== undefined && thumbprint(issuerKey) === thumbprint(key)
  }

  async function check(record: SdJwtVcRecord | MdocRecord, { aggregation: withAggregation = false } = {}) {
    const reference = referenceOf(record)
    assertFetchable(agent, reference.uri)
    const exchange = newExchange('status', { counterparty: reference.uri, credentialIds: [record.id] })
    const checkedAt = new Date()
    let checked: CredentialStatus | undefined
    let failure: unknown
    try {
      checked = await recorder.record(exchange, async () => {
        const established = await recorder.step('status', () => establish(record, reference, checkedAt))
        let aggregation: StatusListAggregation | undefined
        const advertised = withAggregation ? aggregationFor(record, established.list.aggregationUri) : undefined
        if (advertised) {
          // Its failure stays on the step, not on the check: the status is established already.
          aggregation = await recorder
            .step('status', () => fetchAggregation(agent, advertised.uri))
            .then(
              (statusLists) => ({ ...advertised, statusLists }),
              (error: unknown) => ({
                ...advertised,
                error: { name: error instanceof Error ? error.name : 'Error', message: errorMessage(error) },
              }),
            )
        }
        const broken = established.findings.filter((finding) => finding.must).map((finding) => finding.message)
        if (enforce && broken.length > 0) {
          throw new StatusCheckError(
            `Status is enforced, and no statement about the status can be made: ${broken.join('; ')}`,
          )
        }
        const result: CredentialStatus = {
          credentialId: record.id,
          status: statusName(established.value),
          value: established.value,
          idx: reference.idx,
          uri: reference.uri,
          signer: established.signer,
          signerLinkedToIssuer: linked(record, established.key),
          list: established.list,
          ...(aggregation && { aggregation }),
          warnings: established.findings.map((finding) => finding.message),
          checkedAt,
          exchangeId: exchange.id,
        }
        if (enforce && established.value !== 0) throw new StatusNotValidError(result)
        return result
      })
      settle(exchange)
    } catch (error) {
      failure = error
      settle(exchange, error)
    }
    try {
      await store.save(exchange)
    } catch {
      // The check's own result or error matters more than its log.
    }
    if (checked) return checked
    if (failure instanceof StatusNotValidError) throw failure
    throw new StatusCheckError(errorMessage(failure), {
      exchangeId: exchange.id,
      response: failure instanceof StatusCheckError ? failure.response : undefined,
      cause: failure,
    })
  }

  /** One credential on receipt: what was found, and what makes a relying party refuse it. */
  async function receipt(record: SdJwtVcRecord | MdocRecord) {
    const checkedAt = new Date()
    try {
      const reference = referenceOf(record)
      assertFetchable(agent, reference.uri)
      const { value, key, findings } = await establish(record, reference, checkedAt)
      const notValid =
        value === 0
          ? []
          : [
              `The credential's status is ${statusName(value)} (${hex(value)}) in ${reference.uri} at index ${reference.idx}`,
            ]
      const found: StatusOnReceipt = {
        checkedAt,
        enforced: enforce,
        status: statusName(value),
        value,
        signerLinkedToIssuer: linked(record, key),
        warnings: [...notValid, ...findings.map((finding) => finding.message)],
      }
      return { found, refused: [...notValid, ...findings.filter((finding) => finding.must).map((f) => f.message)] }
    } catch (error) {
      // No status could be established: the reference is malformed, or the list unreachable or unverifiable.
      return {
        found: { checkedAt, enforced: enforce, warnings: [errorMessage(error)] },
        refused: [errorMessage(error)],
      }
    }
  }

  async function checkOnReceipt(records: ReadonlyArray<SdJwtVcRecord | MdocRecord>) {
    const found = new Map<SdJwtVcRecord | MdocRecord, StatusOnReceipt>()
    const checked = records.filter((record) => statusReferenceOf(record) !== undefined)
    if (checked.length === 0) return found
    await recorder
      .step('status', async () => {
        const warnings: string[] = []
        const refusals: string[] = []
        for (const [index, record] of checked.entries()) {
          const { found: what, refused } = await receipt(record)
          found.set(record, what)
          const which = checked.length > 1 ? `credential ${index + 1} of ${checked.length}: ` : ''
          if (what.warnings.length > 0) warnings.push(`${which}${what.warnings.join('; ')}`)
          if (refused.length > 0) refusals.push(`${which}${refused.join('; ')}`)
        }
        if (enforce && refusals.length > 0) {
          throw new IssuanceError(`Status is enforced, and nothing was stored: ${refusals.join(' | ')}`, undefined)
        }
        if (warnings.length > 0) throw new StatusListWarning(warnings.join(' | '))
      })
      .catch((error: unknown) => {
        // A warning stays on the step for frontends: the credentials are stored all the same.
        if (!(error instanceof StatusListWarning)) throw error
      })
    return found
  }

  return { check, checkOnReceipt }
}
