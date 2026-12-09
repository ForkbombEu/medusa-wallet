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
import { StatusCheckError } from '../errors.js'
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
    issuedAt: Date
    expiresAt?: Date
    ttl?: number
    bits: number
    aggregationUri?: string
  }
  /** With `aggregation`: the Status List Aggregation, when the token or the issuer metadata advertises one. */
  aggregation?: StatusListAggregation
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

/** What a verified Status List Token says, in either format; its claims are checked by `assess`. */
interface VerifiedToken {
  format: StatusListFormat
  signer: StatusListSigner
  key: Kms.PublicJwk
  subject: unknown
  /** Seconds since the epoch, as the token has them. */
  iat: unknown
  exp: unknown
  ttl: unknown
  list: StatusList
  aggregationUri: string | undefined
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

/** A Status List Token in JWT format: `typ` `statuslist+jwt`, signed with the key its header carries. */
async function readJwt(agent: MedusaAgent, token: string): Promise<VerifiedToken> {
  const [header64, payload64] = token.split('.')
  const header = decodeJwtPart(header64, 'header')
  const payload = decodeJwtPart(payload64, 'payload')
  if (header.typ !== 'statuslist+jwt') {
    throw new Error(`the Status List Token \`typ\` is ${JSON.stringify(header.typ)}, not "statuslist+jwt"`)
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
    ttl: payload.ttl,
    list,
    aggregationUri,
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
  if (cwt.typ !== STATUS_LIST_CWT) {
    throw new Error(`the Status List Token \`typ\` (16) is ${JSON.stringify(cwt.typ)}, not "${STATUS_LIST_CWT}"`)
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
    ttl: payload.timeToLive,
    list: await inflateStatusList(statusList.bits, statusList.compressedStatusList),
    aggregationUri: statusList.aggregationUri,
  }
}

const seconds = (value: unknown, name: string): number | undefined => {
  if (value === undefined) return undefined
  if (typeof value !== 'number' || !Number.isFinite(value))
    throw new Error(`the Status List Token \`${name}\` is not a number`)
  return value
}

/** The claims every Status List Token must satisfy for `reference`, then the value at its index. */
function assess(token: VerifiedToken, reference: StatusReference, now: Date) {
  if (token.subject !== reference.uri) {
    throw new Error(`the Status List Token \`sub\` ${JSON.stringify(token.subject)} is not the credential's uri`)
  }
  const iat = seconds(token.iat, 'iat')
  if (iat === undefined) throw new Error('the Status List Token has no `iat`')
  const exp = seconds(token.exp, 'exp')
  if (exp !== undefined && exp + SKEW_SECONDS < now.getTime() / 1000) {
    throw new Error(`the Status List Token expired at ${new Date(exp * 1000).toISOString()}`)
  }
  const ttl = seconds(token.ttl, 'ttl')
  if (ttl !== undefined && ttl <= 0) throw new Error('the Status List Token `ttl` is not positive')
  return {
    signer: token.signer,
    key: token.key,
    value: statusAt(token.list, reference.idx),
    list: {
      format: token.format,
      issuedAt: new Date(iat * 1000),
      ...(exp !== undefined && { expiresAt: new Date(exp * 1000) }),
      ...(ttl !== undefined && { ttl }),
      bits: token.list.bits,
      ...(token.aggregationUri !== undefined && { aggregationUri: token.aggregationUri }),
    },
  }
}

/** The media type of a response, lowercase and without parameters. */
const mediaType = (contentType: string | null) => contentType?.split(';')[0]?.trim().toLowerCase()

/**
 * Verifies the answer of the status list `uri` by its content type, the media type the draft has the server answer
 * with. ISO/IEC 18013-5 requires a list in CWT format for an mdoc, so a JWT is refused there.
 */
async function readAnswer(agent: MedusaAgent, response: Response, mdoc: boolean): Promise<VerifiedToken> {
  const type = mediaType(response.headers.get('content-type'))
  if (type === STATUS_LIST_CWT) return readCwt(agent, new Uint8Array(await response.arrayBuffer()))
  if (type === STATUS_LIST_JWT) {
    if (mdoc) throw new Error(`an mdoc's status list must be a CWT (ISO/IEC 18013-5), and this one is a JWT`)
    return readJwt(agent, (await response.text()).trim())
  }
  throw new Error(
    `the answer's content type is ${JSON.stringify(response.headers.get('content-type'))}, not ${mdoc ? STATUS_LIST_CWT : `${STATUS_LIST_JWT} or ${STATUS_LIST_CWT}`}`,
  )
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
 * Each check is its own `status` exchange, naming the credential, with a single `status` step: the request for the
 * Status List Token, sent past every HTTP cache, and its answer. Nothing else changes: the credential stays stored
 * whatever its status.
 */
export function createStatusChecker(
  agent: MedusaAgent,
  { recorder, store }: { recorder: ExchangeRecorder; store: ExchangeStore },
): CheckStatus {
  return async (record, { aggregation: withAggregation = false } = {}) => {
    const reference = referenceOf(record)
    const url = new URL(reference.uri)
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && agent.config.allowInsecureHttpUrls)) {
      throw new StatusCheckError(`The status list uri is not https: ${reference.uri}`)
    }
    const mdoc = record instanceof MdocRecord
    const fetch = agent.config.agentDependencies.fetch
    const exchange = newExchange('status', { counterparty: reference.uri, credentialIds: [record.id] })
    const checkedAt = new Date()
    let result: ReturnType<typeof assess> | undefined
    let aggregation: StatusListAggregation | undefined
    let failure: unknown
    try {
      result = await recorder.record(exchange, async () => {
        const established = await recorder.step('status', async () => {
          let response: Response
          try {
            // Always fresh: a cached list could hide a revocation for as long as its max-age. An mdoc asks for the
            // CWT ISO/IEC 18013-5 requires; an SD-JWT VC for a JWT.
            response = await fetch(reference.uri, {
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
            return assess(await readAnswer(agent, response, mdoc), reference, checkedAt)
          } catch (cause) {
            throw new StatusCheckError(`The status list could not be verified: ${errorMessage(cause)}`, { cause })
          }
        })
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
        return established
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
    if (!result) {
      throw new StatusCheckError(errorMessage(failure), {
        exchangeId: exchange.id,
        response: failure instanceof StatusCheckError ? failure.response : undefined,
        cause: failure,
      })
    }
    const issuerKey = credentialKey(record)
    return {
      credentialId: record.id,
      status: statusName(result.value),
      value: result.value,
      idx: reference.idx,
      uri: reference.uri,
      signer: result.signer,
      signerLinkedToIssuer: issuerKey !== undefined && thumbprint(issuerKey) === thumbprint(result.key),
      list: result.list,
      ...(aggregation && { aggregation }),
      checkedAt,
      exchangeId: exchange.id,
    }
  }
}
