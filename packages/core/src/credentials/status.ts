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
import { StatusCheckError, StrictModeError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import { type Finding, type FindingSeverity, type StrictMode, strictRefusals, TSL_SPEC } from '../findings.js'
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

/** What a Status List Token says about itself: its `format`, `iat`, `exp` and `ttl` (seconds), `bits` per entry. */
export interface StatusListInfo {
  format: StatusListFormat
  /** Absent when the token has no `iat`, which is then a finding. */
  issuedAt?: Date
  expiresAt?: Date
  ttl?: number
  bits: number
  /** The `aggregation_uri` of its list, when it has one. */
  aggregationUri?: string
}

/** What every status check returns, whether it established a status or not. */
interface CredentialStatusCheck {
  credentialId: string
  /** With `aggregation`: the Status List Aggregation, when the token or the issuer metadata advertises one. */
  aggregation?: StatusListAggregation
  /**
   * What the check found (area `status`): a status that is not VALID (`status.not_valid`, an error), each rule the
   * Status List Token or its answer breaks (`error` for a MUST or an ISO "shall", `warning` for a SHOULD), a list
   * signed by another key than the credential's (`status.signer_not_linked`, info), why no status could be
   * established, and with `aggregation` what became of it. The same findings are in the exchange log. With strict
   * mode on for `status`, any `error` among them fails the check with StrictModeError instead. See `STANDARDS.md` for
   * the rules.
   */
  findings: Finding[]
  checkedAt: Date
  /** The `status` exchange holding the request for the token and its answer. */
  exchangeId: string
}

/** A status read from a Status List Token that was fetched and verified, fresh. */
export interface EstablishedCredentialStatus extends CredentialStatusCheck {
  established: true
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
  list: StatusListInfo
}

/**
 * A check that established no status: the credential carries no reference, or a malformed one; the list was not
 * fetched (a uri that is not https, without `allowInsecureHttp`), could not be fetched, or answered an error; or the
 * token could not be read or verified, or has no entry at `idx`. The status is unknown, not invalid. Everything the
 * check could still read is kept, and every rule it found broken is among `findings`.
 */
export interface UnestablishedCredentialStatus extends CredentialStatusCheck {
  established: false
  status?: never
  value?: never
  /** Never compared: a key that did not verify the token links it to nothing. */
  signerLinkedToIssuer?: never
  /** Why no status was established: the code and message of the finding that says so, and an error answer's body. */
  reason: { code: string; message: string; response?: unknown }
  /** The reference, when the credential carries a well-formed one. */
  idx?: number
  uri?: string
  /** Who the token says signed it, when it names a key medusa can read; not verified unless `unverified` is absent. */
  signer?: StatusListSigner
  /** What the token says about itself, when its list could be read. */
  list?: StatusListInfo
  /**
   * The status at `idx` in a token whose signature or certificate chain does not verify: what it says, which
   * establishes nothing.
   */
  unverified?: { status: StatusName; value: number }
}

/**
 * The outcome of checking a credential's status against its Status List Token, fetched fresh: `established` tells
 * whether a status could be read from a verified token.
 */
export type CredentialStatus = EstablishedCredentialStatus | UnestablishedCredentialStatus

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
  /** Why it could not be fetched or read. It does not fail the check, and changes nothing of the status. */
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

/** What carries a status list reference: it decides the format its list must have. */
export type StatusCarrier = 'mdoc' | 'sd-jwt' | 'key attestation'
const ATTESTATION_LIST_TIMEOUT_MS = 5_000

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
  throw new StatusRuleError('status.not_a_token', `the Status List Token ${name} is not a base64url JSON object`)
}

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.every((entry) => typeof entry === 'string')

/** A finding of area `status`, its code under `status.`. */
const statusFinding = (code: string, severity: FindingSeverity, message: string, spec?: string): Finding => ({
  code: `status.${code}`,
  severity,
  message,
  area: 'status',
  ...(spec !== undefined && { spec }),
})
/** A finding of the `status` step, for one reported once the step is done. */
const inStatusStep = (finding: Finding): Finding => ({ ...finding, step: 'status' })
/** Breaks a MUST (or an ISO "shall"): with strict mode on for `status`, no statement about the status can be made. */
const must = (code: string, message: string, spec: string) => statusFinding(code, 'error', message, spec)
/** Breaks a SHOULD or a relying party policy: never refuses. */
const should = (code: string, message: string, spec: string) => statusFinding(code, 'warning', message, spec)
/** A section of the Token Status List draft medusa follows (draft 16, as Credo's `@owf/token-status-list` 0.4). */
const tsl = (section: string) => `${TSL_SPEC} ${section}`

/** Why no status could be read from a token, with the finding code it is reported under. */
class StatusRuleError extends Error {
  constructor(
    readonly code: string,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options)
  }
}

/**
 * What a Status List Token says, in either format, verified or not; its claims are checked by `assess`. Each rule its
 * reading breaks is among `findings`, and reading goes on past it as far as it can.
 */
interface ReadToken {
  format: StatusListFormat
  /** Who the token says signed it; absent when it names no key medusa can read. */
  signer?: StatusListSigner
  key?: Kms.PublicJwk
  /** Whether the signature, and the certificate chain the token carries, verify with that key. */
  verified: boolean
  /** Its claims; absent when they cannot be read. */
  claims: TokenClaims | undefined
  /** Absent when its `bits` or `lst` cannot be read. */
  list: StatusList | undefined
  aggregationUri: string | undefined
  /** What is wrong with the token. */
  findings: Finding[]
}

/** The claims of a Status List Token `assess` checks; times in seconds since the epoch, as the token has them. */
interface TokenClaims {
  subject: unknown
  iat: unknown
  exp: unknown
  nbf: unknown
  ttl: unknown
}

/**
 * Runs one part of reading a token: its result, or undefined with the rule it breaks added to `findings`, so reading
 * goes on without it.
 */
async function orFinding<T>(findings: Finding[], task: () => Promise<T>): Promise<T | undefined> {
  try {
    return await task()
  } catch (cause) {
    findings.push(unknownStatus(cause))
    return undefined
  }
}

/** Who a JWT says signed it, unverified: the leaf of its `x5c`, or its `jwk`; nothing when neither can be read. */
function presentedJwtSigner(header: Record<string, unknown>): { signer?: StatusListSigner; key?: Kms.PublicJwk } {
  try {
    if (isStringArray(header.x5c)) {
      const leaf = X509Certificate.fromEncodedCertificate(header.x5c[0] as string)
      const key = leaf.publicJwk
      return { key, signer: { method: 'x5c', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(key) } }
    }
    if (isRecord(header.jwk)) {
      const key = Kms.PublicJwk.fromUnknown(header.jwk)
      return { key, signer: { method: 'jwk', thumbprint: thumbprint(key) } }
    }
  } catch {
    // Not a certificate or a key medusa can read: the token names no signer.
  }
  return {}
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
      throw new StatusRuleError(
        'status.unverifiable',
        'the Status List Token `x5c` header is not an array of certificates',
      )
    const chain = header.x5c.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
    const leaf = chain[0] as X509Certificate
    const { isValid } = await jws.verifyJws(agent.context, {
      jws: token,
      jwsSigner: { method: 'x5c', x5c: header.x5c, jwk: leaf.publicJwk },
      // As the `presented-chain` trust policy: the anchor is the root of the chain the token carries.
      trustedCertificates: header.x5c.slice(-1),
    })
    if (!isValid) {
      throw new StatusRuleError(
        'status.unverifiable',
        'the Status List Token signature does not verify with its x5c certificate',
      )
    }
    return {
      key: leaf.publicJwk,
      signer: { method: 'x5c', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(leaf.publicJwk) },
    }
  }
  if (isRecord(header.jwk)) {
    const key = Kms.PublicJwk.fromUnknown(header.jwk)
    const { isValid } = await jws.verifyJws(agent.context, { jws: token, jwsSigner: { method: 'jwk', jwk: key } })
    if (!isValid) {
      throw new StatusRuleError(
        'status.unverifiable',
        'the Status List Token signature does not verify with its jwk header',
      )
    }
    return { key, signer: { method: 'jwk', thumbprint: thumbprint(key) } }
  }
  throw new StatusRuleError(
    'status.unverifiable',
    `the Status List Token carries no x5c or jwk header to verify it with${typeof header.kid === 'string' ? ` (kid ${header.kid} alone is not resolved)` : ''}`,
  )
}

/** The JWT `typ` of a Status List Token; RFC 7515 §4.1.9 lets it carry the `application/` prefix, in any case. */
const isStatusListJwtType = (typ: unknown) =>
  typeof typ === 'string' && ['statuslist+jwt', STATUS_LIST_JWT].includes(typ.toLowerCase())

/** A Status List Token in JWT format: `typ` `statuslist+jwt`, signed with the key its header carries. */
async function readJwt(agent: MedusaAgent, token: string): Promise<ReadToken> {
  const [header64, payload64] = token.split('.')
  const header = decodeJwtPart(header64, 'header')
  const payload = decodeJwtPart(payload64, 'payload')
  const findings: Finding[] = []
  if (!isStatusListJwtType(header.typ)) {
    findings.push(
      must('typ', `the Status List Token \`typ\` is ${JSON.stringify(header.typ)}, not "statuslist+jwt"`, tsl('§5.1')),
    )
  }
  const signed = await orFinding(findings, () => verifyJwtSignature(agent, token, header))
  const decoded = await orFinding(findings, () => malformedList(() => decodeStatusList(payload.status_list)))
  return {
    format: 'jwt',
    ...(signed ?? presentedJwtSigner(header)),
    verified: signed !== undefined,
    claims: { subject: payload.sub, iat: payload.iat, exp: payload.exp, nbf: payload.nbf, ttl: payload.ttl },
    list: decoded && { bits: decoded.bits, bytes: decoded.bytes },
    aggregationUri: decoded?.aggregationUri,
    findings,
  }
}

const toSeconds = (date: Date | undefined) => (date === undefined ? undefined : date.getTime() / 1000)

/**
 * The key that signed a status list CWT: the leaf of the `x5chain` (33) it carries, which is checked against its own
 * root, verifying the COSE_Sign1 signature with Credo's KMS, as Credo's own COSE context does.
 */
async function verifyCwtSignature(
  agent: MedusaAgent,
  cwt: StatusListCwt,
): Promise<{ signer: StatusListSigner; key: Kms.PublicJwk }> {
  if (cwt.signature === undefined) {
    throw new StatusRuleError(
      'status.unverifiable',
      'the Status List Token is not a COSE_Sign1: a MAC (COSE_Mac0) cannot be verified by a holder',
    )
  }
  const sign1 = cwt.asSign1
  const x5chain = sign1.x5chain
  if (!x5chain) {
    throw new StatusRuleError(
      'status.unverifiable',
      `the Status List Token carries no x5chain to verify it with${cwt.keyId === undefined ? '' : ' (kid alone is not resolved)'}`,
    )
  }
  const chain = x5chain.map((certificate) => X509Certificate.fromRawCertificate(certificate))
  const leaf = chain[0] as X509Certificate
  // As the `presented-chain` trust policy: the anchor is the root of the chain the token carries.
  try {
    await X509Service.validateCertificateChain(agent.context, {
      certificateChain: chain.map((certificate) => certificate.toString('base64')),
      trustedCertificates: [(chain.at(-1) as X509Certificate).toString('base64')],
    })
  } catch (cause) {
    throw new StatusRuleError('status.unverifiable', errorMessage(cause), { cause })
  }
  const algorithm = sign1.jwaAlgorithm
  if (algorithm === undefined) {
    throw new StatusRuleError('status.unverifiable', 'the Status List Token has no `alg` (1) in its protected header')
  }
  const { verified } = await agent.kms.verify({
    key: { publicJwk: leaf.publicJwk.toJson() },
    algorithm: algorithm as Kms.KnownJwaSignatureAlgorithm,
    data: sign1.toBeSigned(),
    signature: sign1.signature,
  })
  if (!verified) {
    throw new StatusRuleError(
      'status.unverifiable',
      'the Status List Token signature does not verify with its x5chain certificate',
    )
  }
  return {
    signer: { method: 'x5chain', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(leaf.publicJwk) },
    key: leaf.publicJwk,
  }
}

/** Who a status list CWT says signed it, unverified: the leaf of its `x5chain`; nothing when it has none. */
function presentedCwtSigner(cwt: StatusListCwt): { signer?: StatusListSigner; key?: Kms.PublicJwk } {
  try {
    const first = cwt.signature === undefined ? undefined : cwt.asSign1.x5chain?.[0]
    if (first === undefined) return {}
    const leaf = X509Certificate.fromRawCertificate(first)
    const key = leaf.publicJwk
    return {
      key,
      signer: { method: 'x5chain', subject: leaf.subject, issuer: leaf.issuer, thumbprint: thumbprint(key) },
    }
  } catch {
    // Not a certificate medusa can read: the token names no signer.
    return {}
  }
}

/**
 * A Status List Token in CWT format: a COSE_Sign1 whose protected header has `typ` (16)
 * `application/statuslist+cwt`, signed by the leaf of the `x5chain` (33) it carries. Decoding and the claims set come
 * from `@owf/token-status-list` (Credo's `StatusListCwt`).
 */
async function readCwt(agent: MedusaAgent, token: Uint8Array): Promise<ReadToken> {
  let cwt: StatusListCwt
  try {
    cwt = StatusListCwt.fromToken(token)
  } catch (cause) {
    throw new StatusRuleError(
      'status.not_a_token',
      `the Status List Token is not a status list CWT: ${errorMessage(cause)}`,
      {
        cause,
      },
    )
  }
  const findings: Finding[] = []
  if (cwt.typ !== STATUS_LIST_CWT) {
    findings.push(
      must(
        'typ',
        `the Status List Token \`typ\` (16) is ${JSON.stringify(cwt.typ)}, not "${STATUS_LIST_CWT}"`,
        tsl('§5.2'),
      ),
    )
  }
  const signed = await orFinding(findings, () => verifyCwtSignature(agent, cwt))
  const read = await orFinding(findings, async () => {
    try {
      const { payload } = cwt
      const claims: TokenClaims = {
        subject: payload.subject,
        iat: toSeconds(payload.issuedAt),
        exp: toSeconds(payload.expirationTime),
        nbf: toSeconds(payload.notBefore),
        ttl: payload.timeToLive,
      }
      return { claims, statusList: payload.getClaim(65533) }
    } catch (cause) {
      throw new StatusRuleError(
        'status.not_a_token',
        `the Status List Token claims cannot be read: ${errorMessage(cause)}`,
        {
          cause,
        },
      )
    }
  })
  const statusList = read?.statusList
  const list =
    statusList &&
    (await orFinding(findings, () =>
      malformedList(() => inflateStatusList(statusList.bits, statusList.compressedStatusList)),
    ))
  return {
    format: 'cwt',
    ...(signed ?? presentedCwtSigner(cwt)),
    verified: signed !== undefined,
    claims: read?.claims,
    list,
    aggregationUri: statusList?.aggregationUri,
    findings,
  }
}

/** The list of a token, or StatusRuleError when its `bits` or `lst` cannot be read (draft §4.1). */
async function malformedList<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read()
  } catch (cause) {
    throw new StatusRuleError('status.list_malformed', errorMessage(cause), { cause })
  }
}

/** A claim that must be a number of seconds; anything else breaks the draft and reads as absent. */
function seconds(value: unknown, name: string, spec: string, findings: Finding[]): number | undefined {
  if (value === undefined) return undefined
  if (typeof value === 'number' && Number.isFinite(value)) return value
  findings.push(must('claim_not_number', `the Status List Token \`${name}\` is not a number`, spec))
  return undefined
}

/**
 * The value at the credential's index, and what the token's claims say about it (draft §8.3 steps 3b and 4). The
 * status is read whenever the list can be, beside what the claims break: `sub` missing or not the credential's `uri`,
 * no `iat`, an `exp` passed, an `nbf` to come, a `ttl` that is not a positive number (each a MUST), or an `iat` in the
 * future (a SHOULD: freshness is local policy). An index beyond the list leaves no status to read
 * (`status.index_out_of_range`).
 */
function assess(token: ReadToken, reference: StatusReference, now: Date, carrier: StatusCarrier) {
  const what = carrier === 'key attestation' ? carrier : 'credential'
  const findings = [...token.findings]
  // The claims of each format: §5.1 for a JWT, §5.2 for a CWT.
  const spec = tsl(token.format === 'jwt' ? '§5.1' : '§5.2')
  let iat: number | undefined
  let exp: number | undefined
  let ttl: number | undefined
  const { claims } = token
  if (claims) {
    if (claims.subject === undefined) findings.push(must('sub_missing', 'the Status List Token has no `sub`', spec))
    else if (claims.subject !== reference.uri) {
      findings.push(
        must(
          'sub_mismatch',
          `the Status List Token \`sub\` ${JSON.stringify(claims.subject)} is not the ${what}'s uri`,
          tsl('§8.3'),
        ),
      )
    }
    const nowSeconds = now.getTime() / 1000
    iat = seconds(claims.iat, 'iat', spec, findings)
    if (claims.iat === undefined) findings.push(must('iat_missing', 'the Status List Token has no `iat`', spec))
    else if (iat !== undefined && iat - SKEW_SECONDS > nowSeconds) {
      findings.push(
        should(
          'iat_future',
          `the Status List Token was issued in the future, at ${new Date(iat * 1000).toISOString()}`,
          tsl('§8.3'),
        ),
      )
    }
    exp = seconds(claims.exp, 'exp', spec, findings)
    if (exp !== undefined && exp + SKEW_SECONDS < nowSeconds) {
      findings.push(
        must('list_expired', `the Status List Token expired at ${new Date(exp * 1000).toISOString()}`, tsl('§8.3')),
      )
    }
    const nbf = seconds(claims.nbf, 'nbf', spec, findings)
    if (nbf !== undefined && nbf - SKEW_SECONDS > nowSeconds) {
      findings.push(
        must(
          'not_yet_valid',
          `the Status List Token is not valid before ${new Date(nbf * 1000).toISOString()}`,
          `${spec}, ${token.format === 'jwt' ? 'RFC 7519' : 'RFC 8392'}`,
        ),
      )
    }
    ttl = seconds(claims.ttl, 'ttl', spec, findings)
    if (ttl !== undefined && ttl <= 0) {
      findings.push(must('ttl_invalid', 'the Status List Token `ttl` is not positive', spec))
      ttl = undefined
    }
  }
  let value: number | undefined
  if (token.list) {
    try {
      value = statusAt(token.list, reference.idx)
    } catch (cause) {
      findings.push(must('index_out_of_range', `${errorMessage(cause)}: the ${what} must be rejected`, tsl('§8.3')))
    }
  }
  const list: StatusListInfo | undefined = token.list && {
    format: token.format,
    ...(iat !== undefined && { issuedAt: new Date(iat * 1000) }),
    ...(exp !== undefined && { expiresAt: new Date(exp * 1000) }),
    ...(ttl !== undefined && { ttl }),
    bits: token.list.bits,
    ...(token.aggregationUri !== undefined && { aggregationUri: token.aggregationUri }),
  }
  return { signer: token.signer, key: token.key, verified: token.verified, value, list, findings }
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
async function readAnswer(agent: MedusaAgent, response: Response, carrier: StatusCarrier): Promise<ReadToken> {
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
      throw new StatusRuleError(
        'status.not_a_token',
        `the answer's content type is ${JSON.stringify(contentType)}, and its body is neither a CWT nor a JWT`,
      )
    }
    findings.push(
      must(
        'content_type',
        `the answer's content type is ${JSON.stringify(contentType)}, not ${format === 'cwt' ? STATUS_LIST_CWT : STATUS_LIST_JWT}`,
        tsl('§8.2'),
      ),
    )
  }
  if (format === 'jwt' && carrier === 'mdoc') {
    findings.push(must('jwt_for_mdoc', "an mdoc's status list must be a CWT, and this one is a JWT", 'ISO/IEC 18013-5'))
  }
  if (format === 'cwt' && carrier === 'sd-jwt') {
    findings.push(
      must(
        'cwt_for_sd_jwt',
        "an SD-JWT VC's status list must be a JWT, and this one is a CWT",
        'draft-ietf-oauth-sd-jwt-vc-13 §3.2.2.2',
      ),
    )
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

/**
 * The finding for a credential whose reference medusa cannot follow: none (info: the status mechanism is optional), or
 * a malformed one (an error, §8.3 step 1).
 */
function referenceProblem(read: ReturnType<typeof statusReferenceOf>): Finding | undefined {
  if (read === undefined) {
    return statusFinding('no_reference', 'info', 'The credential carries no status list reference', tsl('§8.3'))
  }
  if ('problem' in read) {
    return must(
      'reference_malformed',
      `The credential's status list reference is malformed: ${read.problem}`,
      tsl('§8.3'),
    )
  }
  return undefined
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
  assertFetchable(agent, uri, 'status list aggregation')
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
    // An imported credential may not verify: its certificate may not be one, and then nothing links to it.
    return undefined
  }
}

/**
 * What the check on receipt found wrong (its warnings and errors): recorded as the error of the issuance's `status`
 * step, beside `Exchange.findings`. It never fails the issuance.
 */
class StatusListWarning extends Error {
  override name = 'StatusListWarning'
}

/** Checks stored credentials on demand, and every received one that points at a status list. */
export interface StatusChecker {
  check: CheckStatus
  /**
   * On receipt, inside the running issuance exchange (`exchangeId`) as its `status` step, before anything is stored:
   * checks the status of each credential that carries a status list reference, as `check` does, reports what it found
   * to the exchange and returns it for each. A status that is not VALID, a rule the token breaks, or a status that
   * cannot be established at all is a finding; with strict mode on for `status`, an `error` among them fails the step
   * with StrictModeError, and nothing is stored.
   */
  checkOnReceipt(
    records: ReadonlyArray<SdJwtVcRecord | MdocRecord>,
    exchangeId?: string,
  ): Promise<Map<SdJwtVcRecord | MdocRecord, StatusOnReceipt>>
}

/**
 * Refuses a `uri` medusa may not fetch: anything but https, or http without `allowInsecureHttp`. Nothing is sent, so
 * no status is established (reported as a warning, see `insecureUri`): the draft has no https requirement.
 */
function assertFetchable(agent: MedusaAgent, uri: string, what = 'status list'): void {
  const { protocol } = new URL(uri)
  if (protocol !== 'https:' && !(protocol === 'http:' && agent.config.allowInsecureHttpUrls)) {
    throw new StatusCheckError(
      `The ${what} uri is not https and plain http is not allowed, so it is not fetched: ${uri}`,
      {
        code: 'status.uri_insecure',
      },
    )
  }
}

/**
 * The warning for a status list (or aggregation) `uri` that is not https, fetched or not. Medusa policy, not the
 * draft's: the token is signed, "without relying on other factors such as transport security or web PKI" (§11).
 */
const insecureUri = (uri: string, what = 'status list'): Finding[] =>
  URL.canParse(uri) && new URL(uri).protocol !== 'https:'
    ? [statusFinding('uri_insecure', 'warning', `the ${what} uri is not https: ${uri}`)]
    : []

const isInsecureUri = ({ code }: Finding) => code === 'status.uri_insecure'

const hex = (value: number) => `0x${value.toString(16).padStart(2, '0')}`

/** The finding for a status that is not VALID. */
const notValid = (value: number, reference: StatusReference) =>
  must(
    'not_valid',
    `The credential's status is ${statusName(value)} (${hex(value)}) in ${reference.uri} at index ${reference.idx}`,
    tsl('§8.3'),
  )

/** The finding for a list signed by another key than the credential's: reported, never refused (§11.3). */
const signerNotLinked = (signer: StatusListSigner) =>
  statusFinding(
    'signer_not_linked',
    'info',
    `the status list is not signed by the credential's issuer key: ${signer.subject ?? signer.thumbprint}`,
    tsl('§11.3'),
  )

/** The finding for what kept a status from being established: the reference, the fetch or the token failed. */
const unknownStatus = (error: unknown) =>
  error instanceof StatusCheckError && error.code === 'status.uri_insecure'
    ? statusFinding('uri_insecure', 'warning', errorMessage(error))
    : must(
        error instanceof StatusCheckError || error instanceof StatusRuleError
          ? error.code.replace(/^status\./, '')
          : 'unverifiable',
        errorMessage(error),
        tsl('§8.3'),
      )

/** The finding codes that say why no status was established, the first of them being `reason`. */
const NOT_ESTABLISHED = new Set(
  [
    'no_reference',
    'reference_malformed',
    'uri_insecure',
    'unreachable',
    'http_error',
    'not_a_token',
    'unverifiable',
    'list_malformed',
    'index_out_of_range',
  ].map((code) => `status.${code}`),
)

/** What one check found: the status when it was established, and every finding either way. */
interface Outcome {
  findings: Finding[]
  signer?: StatusListSigner
  /** Only for a verified token. */
  signerLinkedToIssuer?: boolean
  list?: StatusListInfo
  /** The value at `idx`, read from a token that verified or not (`verified`). */
  value?: number
  verified: boolean
  /** The body of an error answer. */
  response?: unknown
}

const isEstablished = (outcome: Outcome): outcome is Outcome & { value: number; signer: StatusListSigner } =>
  outcome.verified && outcome.value !== undefined && outcome.signer !== undefined

/**
 * Why `outcome` established no status: the first `error` finding that says so, else the first that does (a `uri`
 * medusa did not fetch, a warning; one it fetched over http is warned about too, and is no reason).
 */
function reasonOf(outcome: Outcome): UnestablishedCredentialStatus['reason'] {
  const reasons = outcome.findings.filter((found) => NOT_ESTABLISHED.has(found.code))
  const finding = reasons.find((found) => found.severity === 'error') ?? reasons[0]
  return {
    code: finding?.code ?? 'status.unverifiable',
    message: finding?.message ?? 'No status could be established',
    ...(outcome.response !== undefined && { response: outcome.response }),
  }
}

/**
 * A check that established no status, carrying what it found: the error of its `status` step and of its exchange,
 * never thrown to the caller.
 */
class StatusNotEstablished extends StatusCheckError {
  constructor(readonly outcome: Outcome) {
    const reason = reasonOf(outcome)
    super(reason.message, { code: reason.code, response: reason.response })
  }
}

/**
 * The credential record metadata key under which the wallet keeps what the status check on receipt found, as
 * `StatusOnReceipt` with `checkedAt` an ISO string.
 */
export const STATUS_ON_RECEIPT_METADATA_KEY = 'medusa:status-on-receipt'

/**
 * What the check on receipt found for `record`, when it was checked. One kept before findings existed has its
 * `warnings` as findings of code `status.unclassified`, and `enforced` as `strict`.
 */
export function statusOnReceiptOf(record: SdJwtVcRecord | MdocRecord): StatusOnReceipt | undefined {
  const kept: unknown = record.metadata.get(STATUS_ON_RECEIPT_METADATA_KEY)
  if (!isRecord(kept) || typeof kept.checkedAt !== 'string') return undefined
  const { warnings, enforced, ...rest } = kept
  const findings = Array.isArray(kept.findings)
    ? (kept.findings as Finding[])
    : Array.isArray(warnings)
      ? warnings.map((message) => statusFinding('unclassified', 'warning', String(message)))
      : undefined
  if (!findings) return undefined
  return {
    ...(rest as unknown as StatusOnReceipt),
    strict: typeof kept.strict === 'boolean' ? kept.strict : enforced === true,
    findings,
    checkedAt: new Date(kept.checkedAt),
  }
}

/** A status read from the list a reference names, and what is wrong with that list. */
export interface ListedStatus {
  findings: Finding[]
  signer?: StatusListSigner
  key?: Kms.PublicJwk
  list?: StatusListInfo
  /** The value at `idx`, read from a token that verified or not (`verified`). */
  value?: number
  verified: boolean
  /** The body of an error answer. */
  response?: unknown
}

/**
 * Fetches and reads the token `reference` names, in the step that runs, collecting every finding on the way: a `uri`
 * medusa may not fetch, a fetch that fails, an answer that is not a token, a signature that does not verify, a list or
 * an index that cannot be read each end what can be read, and say so as a finding. What the value means is left to the
 * caller. `carrier` is what holds the reference.
 */
export async function readListedStatus(
  agent: MedusaAgent,
  reference: StatusReference,
  { carrier, now }: { carrier: StatusCarrier; now: Date },
): Promise<ListedStatus> {
  try {
    assertFetchable(agent, reference.uri)
  } catch (error) {
    return { findings: [unknownStatus(error)], verified: false }
  }
  const findings = insecureUri(reference.uri)
  let response: Response
  try {
    // Always fresh: a cached list could hide a revocation for as long as its max-age. An mdoc asks for the CWT
    // ISO/IEC 18013-5 requires; an SD-JWT VC for the JWT the SD-JWT VC draft requires.
    response = await agent.config.agentDependencies.fetch(reference.uri, {
      headers: { accept: carrier === 'mdoc' ? STATUS_LIST_CWT : STATUS_LIST_JWT },
      cache: 'no-store',
      // The credential request waits for a key attestation's: its c_nonce must not expire behind a list that hangs.
      ...(carrier === 'key attestation' && { signal: AbortSignal.timeout(ATTESTATION_LIST_TIMEOUT_MS) }),
    })
  } catch (cause) {
    const message = `The status list could not be fetched: ${errorMessage(cause)}`
    return { findings: [...findings, must('unreachable', message, tsl('§8.3'))], verified: false }
  }
  try {
    if (!response.ok) {
      const message = `The status list answered HTTP ${response.status}`
      const body = await response.text()
      return { findings: [...findings, must('http_error', message, tsl('§8.3'))], verified: false, response: body }
    }
    const { findings: broken, ...read } = assess(await readAnswer(agent, response, carrier), reference, now, carrier)
    return {
      findings: [...findings, ...broken],
      verified: read.verified,
      ...(read.signer && { signer: read.signer }),
      ...(read.key && { key: read.key }),
      ...(read.list && { list: read.list }),
      ...(read.value !== undefined && { value: read.value }),
    }
  } catch (cause) {
    const finding = unknownStatus(cause)
    return {
      findings: [...findings, { ...finding, message: `The status list could not be read: ${finding.message}` }],
      verified: false,
    }
  }
}

/**
 * Each check is its own `status` exchange, naming the credential, with a single `status` step: the request for the
 * Status List Token, sent past every HTTP cache, and its answer (and the aggregation's, when asked for). Nothing else
 * changes: the credential stays stored whatever its status. A check that establishes no status still returns, with
 * `established: false` and every finding it collected; its exchange is `failed`. With strict mode on for `status`
 * (`strict`), a check fails as a relying party must refuse the credential: StrictModeError for any `error` finding, a
 * status that is not VALID or a rule the token or its answer breaks, including one that leaves no status established.
 */
export function createStatusChecker(
  agent: MedusaAgent,
  { recorder, store, strict }: { recorder: ExchangeRecorder; store: ExchangeStore; strict: StrictMode },
): StatusChecker {
  /** Whether the key that signed the list is the one that signed the credential. */
  const linked = (record: SdJwtVcRecord | MdocRecord, key: Kms.PublicJwk) => {
    const issuerKey = credentialKey(record)
    return issuerKey !== undefined && thumbprint(issuerKey) === thumbprint(key)
  }

  /** What the list `reference` names says of `record`: its status, and who signed the list. */
  async function establish(
    record: SdJwtVcRecord | MdocRecord,
    reference: StatusReference,
    now: Date,
  ): Promise<Outcome> {
    const carrier = record instanceof MdocRecord ? 'mdoc' : 'sd-jwt'
    const { key, findings, ...read } = await readListedStatus(agent, reference, { carrier, now })
    const signerLinkedToIssuer = read.verified && key !== undefined ? linked(record, key) : undefined
    return {
      ...read,
      findings: [
        ...findings.filter(isInsecureUri),
        ...(read.verified && read.value !== undefined && read.value !== 0 ? [notValid(read.value, reference)] : []),
        ...findings.filter((finding) => !isInsecureUri(finding)),
        ...(signerLinkedToIssuer === false && read.signer ? [signerNotLinked(read.signer)] : []),
      ],
      ...(signerLinkedToIssuer !== undefined && { signerLinkedToIssuer }),
    }
  }

  /** What checking `record` found, its reference first; an unexpected failure is a finding too. */
  async function outcomeOf(record: SdJwtVcRecord | MdocRecord, now: Date): Promise<Outcome> {
    const read = statusReferenceOf(record)
    const problem = referenceProblem(read)
    if (problem || read === undefined || 'problem' in read)
      return { findings: problem ? [problem] : [], verified: false }
    try {
      return await establish(record, read.reference, now)
    } catch (error) {
      return { findings: [unknownStatus(error)], verified: false }
    }
  }

  async function check(record: SdJwtVcRecord | MdocRecord, { aggregation: withAggregation = false } = {}) {
    const read = statusReferenceOf(record)
    const reference = read !== undefined && !('problem' in read) ? read.reference : undefined
    const exchange = newExchange('status', {
      ...(reference && { counterparty: reference.uri }),
      credentialIds: [record.id],
    })
    const checkedAt = new Date()
    let checked: CredentialStatus | undefined
    let unestablished: StatusNotEstablished | undefined
    let failure: unknown
    try {
      checked = await recorder.record(exchange, async () => {
        let outcome: Outcome
        try {
          // A status not established is the error of the step, which the exchange log shows, and not of the check.
          outcome = await recorder.step('status', async () => {
            const found = await outcomeOf(record, checkedAt)
            if (!isEstablished(found)) throw new StatusNotEstablished(found)
            return found
          })
        } catch (error) {
          if (!(error instanceof StatusNotEstablished)) throw error
          unestablished = error
          outcome = error.outcome
        }
        const findings = recorder.report(...outcome.findings.map(inStatusStep))
        let aggregation: StatusListAggregation | undefined
        const advertised = withAggregation ? aggregationFor(record, outcome.list?.aggregationUri) : undefined
        if (withAggregation && !advertised) {
          findings.push(
            ...recorder.report(
              inStatusStep(
                statusFinding(
                  'aggregation_not_advertised',
                  'info',
                  'no status list aggregation is advertised (no aggregation_uri in the status list, no status_list_aggregation_endpoint in the issuer metadata)',
                  tsl('§9'),
                ),
              ),
            ),
          )
        }
        if (advertised) {
          findings.push(...recorder.report(...insecureUri(advertised.uri, 'status list aggregation').map(inStatusStep)))
          // Its failure stays on the step, not on the check: it changes nothing of the status.
          aggregation = await recorder
            .step('status', () => fetchAggregation(agent, advertised.uri))
            .then(
              (statusLists) => ({ ...advertised, statusLists }),
              (error: unknown) => {
                // Not fetched because it is not https: the uri_insecure warning above says so already.
                if (!(error instanceof StatusCheckError && error.code === 'status.uri_insecure')) {
                  findings.push(
                    ...recorder.report(
                      inStatusStep(
                        statusFinding(
                          'aggregation_unavailable',
                          'warning',
                          `the status list aggregation could not be fetched: ${errorMessage(error)}`,
                          tsl('§9'),
                        ),
                      ),
                    ),
                  )
                }
                return {
                  ...advertised,
                  error: { name: error instanceof Error ? error.name : 'Error', message: errorMessage(error) },
                }
              },
            )
        }
        const common = {
          credentialId: record.id,
          ...(aggregation && { aggregation }),
          findings,
          checkedAt,
          exchangeId: exchange.id,
        }
        const result: CredentialStatus = isEstablished(outcome)
          ? {
              ...common,
              established: true,
              status: statusName(outcome.value),
              value: outcome.value,
              idx: (reference as StatusReference).idx,
              uri: (reference as StatusReference).uri,
              signer: outcome.signer,
              signerLinkedToIssuer: outcome.signerLinkedToIssuer ?? false,
              list: outcome.list as StatusListInfo,
            }
          : {
              ...common,
              established: false,
              reason: reasonOf(outcome),
              ...(reference && { idx: reference.idx, uri: reference.uri }),
              ...(outcome.signer && { signer: outcome.signer }),
              ...(outcome.list && { list: outcome.list }),
              ...(outcome.value !== undefined && {
                unverified: { status: statusName(outcome.value), value: outcome.value },
              }),
            }
        const refused = strictRefusals(strict, findings)
        if (refused.length > 0) throw new StrictModeError(refused, { exchangeId: exchange.id, status: result })
        return result
      })
      settle(exchange, unestablished)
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
    throw failure
  }

  /** One credential on receipt: what was found. */
  async function receipt(record: SdJwtVcRecord | MdocRecord): Promise<StatusOnReceipt> {
    const checkedAt = new Date()
    const strictStatus = strict.enabled && strict.areas.includes('status')
    const outcome = await outcomeOf(record, checkedAt)
    if (!isEstablished(outcome)) return { checkedAt, strict: strictStatus, findings: outcome.findings }
    return {
      checkedAt,
      strict: strictStatus,
      status: statusName(outcome.value),
      value: outcome.value,
      signerLinkedToIssuer: outcome.signerLinkedToIssuer ?? false,
      findings: outcome.findings,
    }
  }

  async function checkOnReceipt(records: ReadonlyArray<SdJwtVcRecord | MdocRecord>, exchangeId?: string) {
    const found = new Map<SdJwtVcRecord | MdocRecord, StatusOnReceipt>()
    const checked = records.filter((record) => statusReferenceOf(record) !== undefined)
    if (checked.length === 0) return found
    await recorder
      .step('status', async () => {
        const reported: Finding[] = []
        for (const [index, record] of checked.entries()) {
          const what = await receipt(record)
          const which = checked.length > 1 ? `credential ${index + 1} of ${checked.length}: ` : ''
          what.findings = recorder.report(
            ...what.findings.map((finding) => ({ ...finding, message: `${which}${finding.message}` })),
          )
          found.set(record, what)
          reported.push(...what.findings)
        }
        const refused = strictRefusals(strict, reported)
        if (refused.length > 0) throw new StrictModeError(refused, { exchangeId })
        const warned = reported.filter((finding) => finding.severity !== 'info')
        if (warned.length > 0) throw new StatusListWarning(warned.map((finding) => finding.message).join(' | '))
      })
      .catch((error: unknown) => {
        // A warning stays on the step for frontends: the credentials are stored all the same.
        if (!(error instanceof StatusListWarning)) throw error
      })
    return found
  }

  return { check, checkOnReceipt }
}
