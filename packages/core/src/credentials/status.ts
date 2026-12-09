import {
  JsonEncoder,
  JwsService,
  Kms,
  type MdocRecord,
  SdJwtVcRecord,
  TypedArrayEncoder,
  X509Certificate,
} from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { StatusCheckError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'
import {
  decodeStatusList,
  readStatusReference,
  type StatusName,
  type StatusReference,
  statusAt,
  statusName,
} from './status-list.js'

/** The media type of a Status List Token in JWT format. */
export const STATUS_LIST_JWT = 'application/statuslist+jwt'

/** Who signed a Status List Token, from the key material the token carries. */
export interface StatusListSigner {
  /** `x5c`: the leaf of the certificate chain in the token header; `jwk`: the key in the header. */
  method: 'x5c' | 'jwk'
  /** Subject and issuer of the leaf certificate, for `x5c`. */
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
   * Whether the Status List Token is signed by the key that signed the credential. False when another key signed it,
   * even one certified by the same CA, or when the credential names no key medusa can compare (no `x5c`).
   */
  signerLinkedToIssuer: boolean
  /** What the token says about itself: `iat`, `exp` and `ttl` (seconds) when present, and `bits` per entry. */
  list: { issuedAt: Date; expiresAt?: Date; ttl?: number; bits: number }
  checkedAt: Date
  /** The `status` exchange holding the request for the token and its answer. */
  exchangeId: string
}

/** Checks the status of a stored credential. */
export type CheckStatus = (record: SdJwtVcRecord | MdocRecord) => Promise<CredentialStatus>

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

/** The key that signed the token, from its own `x5c` chain or `jwk`; the chain is checked against its own root. */
async function verifySignature(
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

/** The key that signed the credential, from the `x5c` chain of its SD-JWT VC header. */
function credentialKey(record: SdJwtVcRecord): Kms.PublicJwk | undefined {
  const x5c = (record.firstCredential.header as Record<string, unknown>).x5c
  if (!isStringArray(x5c)) return undefined
  try {
    return X509Certificate.fromEncodedCertificate(x5c[0] as string).publicJwk
  } catch {
    // An imported credential is not verified: its x5c may not be a certificate, and then nothing links to it.
    return undefined
  }
}

const seconds = (value: unknown, name: string): number | undefined => {
  if (value === undefined) return undefined
  if (typeof value !== 'number' || !Number.isFinite(value))
    throw new Error(`the Status List Token \`${name}\` is not a number`)
  return value
}

/** Verifies a Status List Token in JWT format for `reference` and reads the credential's status from it. */
async function readToken(agent: MedusaAgent, token: string, reference: StatusReference, now: Date) {
  const [header64, payload64] = token.split('.')
  const header = decodeJwtPart(header64, 'header')
  const payload = decodeJwtPart(payload64, 'payload')
  if (header.typ !== 'statuslist+jwt') {
    throw new Error(`the Status List Token \`typ\` is ${JSON.stringify(header.typ)}, not "statuslist+jwt"`)
  }
  const { signer, key } = await verifySignature(agent, token, header)
  if (payload.sub !== reference.uri) {
    throw new Error(`the Status List Token \`sub\` ${JSON.stringify(payload.sub)} is not the credential's uri`)
  }
  const iat = seconds(payload.iat, 'iat')
  if (iat === undefined) throw new Error('the Status List Token has no `iat`')
  const exp = seconds(payload.exp, 'exp')
  const nowSeconds = now.getTime() / 1000
  if (exp !== undefined && exp + SKEW_SECONDS < nowSeconds) {
    throw new Error(`the Status List Token expired at ${new Date(exp * 1000).toISOString()}`)
  }
  const ttl = seconds(payload.ttl, 'ttl')
  if (ttl !== undefined && ttl <= 0) throw new Error('the Status List Token `ttl` is not positive')
  const list = await decodeStatusList(payload.status_list)
  const value = statusAt(list, reference.idx)
  return {
    signer,
    key,
    value,
    list: {
      issuedAt: new Date(iat * 1000),
      ...(exp !== undefined && { expiresAt: new Date(exp * 1000) }),
      ...(ttl !== undefined && { ttl }),
      bits: list.bits,
    },
  }
}

/** The credential's reference, or StatusCheckError when it has none medusa can check. */
function referenceOf(record: SdJwtVcRecord | MdocRecord): StatusReference {
  if (!(record instanceof SdJwtVcRecord)) {
    throw new StatusCheckError('Checking the status of an mdoc credential is not implemented')
  }
  const read = readStatusReference((record.firstCredential.payload as Record<string, unknown>).status)
  if (read === undefined) throw new StatusCheckError('The credential carries no status list reference')
  if ('problem' in read)
    throw new StatusCheckError(`The credential's status list reference is malformed: ${read.problem}`)
  return read.reference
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
  return async (record) => {
    const reference = referenceOf(record)
    const url = new URL(reference.uri)
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && agent.config.allowInsecureHttpUrls)) {
      throw new StatusCheckError(`The status list uri is not https: ${reference.uri}`)
    }
    const fetch = agent.config.agentDependencies.fetch
    const exchange = newExchange('status', { counterparty: reference.uri, credentialIds: [record.id] })
    const checkedAt = new Date()
    let result: Awaited<ReturnType<typeof readToken>> | undefined
    let failure: unknown
    try {
      result = await recorder.record(exchange, () =>
        recorder.step('status', async () => {
          let response: Response
          try {
            // Always fresh: a cached list could hide a revocation for as long as its max-age.
            response = await fetch(reference.uri, { headers: { accept: STATUS_LIST_JWT }, cache: 'no-store' })
          } catch (cause) {
            throw new StatusCheckError(`The status list could not be fetched: ${errorMessage(cause)}`, { cause })
          }
          const body = await response.text()
          if (!response.ok)
            throw new StatusCheckError(`The status list answered HTTP ${response.status}`, { response: body })
          try {
            return await readToken(agent, body.trim(), reference, checkedAt)
          } catch (cause) {
            throw new StatusCheckError(`The status list could not be verified: ${errorMessage(cause)}`, { cause })
          }
        }),
      )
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
    const issuerKey = credentialKey(record as SdJwtVcRecord)
    return {
      credentialId: record.id,
      status: statusName(result.value),
      value: result.value,
      idx: reference.idx,
      uri: reference.uri,
      signer: result.signer,
      signerLinkedToIssuer: issuerKey !== undefined && thumbprint(issuerKey) === thumbprint(result.key),
      list: result.list,
      checkedAt,
      exchangeId: exchange.id,
    }
  }
}
