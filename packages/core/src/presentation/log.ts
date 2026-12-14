import { DateOnly, Hasher, type HashName, Kms, MdocDeviceResponse, TypedArrayEncoder } from '@credo-ts/core'
import type { Exchange } from '../exchanges/types.js'
import type { ResolvedRequestState } from './request.js'
import { joseHeader, requestObjectJwt, requestUriParameters } from './request-errors.js'
import { signerCertificate } from './trust.js'
import type {
  DecodedDisclosure,
  DecodedPresentation,
  PresentationChoice,
  ResolvedPresentationRequest,
  ResponseEncryptionLog,
  SignerCertificate,
  TransactionDataHashLog,
  VerificationLog,
  VerificationRequestLog,
} from './types.js'

/*
 * The decoded record of a `verification` exchange (`Exchange.verification`): what the verifier asked, what medusa
 * made of it and what it answered, so that the log alone tells the whole interaction. Decoding never throws: what
 * cannot be read is left out, or recorded with why.
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

// Plain JSON, so the log survives storage: whatever does not serialize is dropped.
function plainJson<T>(value: T): T | undefined {
  try {
    const json = JSON.stringify(value)
    return json === undefined ? undefined : (JSON.parse(json) as T)
  } catch {
    return undefined
  }
}

function base64UrlJson(segment: string | undefined): unknown {
  if (segment === undefined) return undefined
  try {
    return JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(segment)))
  } catch {
    return undefined
  }
}

const jsonObject = (segment: string | undefined): Record<string, unknown> => {
  const value = base64UrlJson(segment)
  return isObject(value) ? value : {}
}

/** The log of `exchange`, created with an empty request when it has none yet. */
export function verificationOf(exchange: Exchange): VerificationLog {
  exchange.verification ??= { request: { parameters: {} } }
  return exchange.verification
}

function certificates(header: Record<string, unknown> | undefined): SignerCertificate[] | undefined {
  const x5c = header?.x5c
  if (!Array.isArray(x5c) || x5c.length === 0) return undefined
  try {
    return x5c.map((certificate) => signerCertificate(String(certificate)))
  } catch {
    return undefined
  }
}

/**
 * The request as received, from the URI and what the exchange recorded of the `request_uri` fetch. With `resolved`
 * (a successful resolution), its verified claims and the matching; without, what can be read unverified.
 */
export function requestLog(
  uri: string,
  exchange: Exchange,
  payload: Record<string, unknown> | undefined,
  resolved?: { request: ResolvedPresentationRequest; state: ResolvedRequestState },
): VerificationRequestLog {
  const jwt = requestObjectJwt(uri, exchange)
  const header = jwt === undefined ? undefined : joseHeader(jwt)
  const chain = resolved ? undefined : certificates(header)
  const log: VerificationRequestLog = {
    parameters: requestUriParameters(uri),
    ...(jwt !== undefined && { requestObject: { jwt, header: header ?? {}, ...(chain && { chain }) } }),
    ...(payload && { payload: plainJson(payload) ?? {} }),
  }
  if (resolved) {
    const { raw: _raw, ...request } = resolved.request
    log.resolved = plainJson(request) ?? request
    log.matching = plainJson(resolved.state.report) ?? []
  }
  return log
}

// mdoc values arrive CBOR-decoded: maps as Map, full-dates as DateOnly, byte strings as Uint8Array.
function plainMdocValue(value: unknown): unknown {
  if (value instanceof DateOnly) return value.toString()
  if (value instanceof Date) return value.toISOString()
  if (value instanceof Uint8Array) return TypedArrayEncoder.toBase64Url(value)
  if (value instanceof Map) {
    return Object.fromEntries([...value].map(([key, entry]) => [String(key), plainMdocValue(entry)]))
  }
  if (Array.isArray(value)) return value.map(plainMdocValue)
  if (isObject(value))
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, plainMdocValue(entry)]))
  return value
}

const plainNamespaces = (claims: Record<string, unknown> | undefined) =>
  (plainMdocValue(claims ?? {}) as Record<string, Record<string, unknown>>) ?? {}

function decodeMdoc(encoded: string): DecodedPresentation {
  const { deviceResponse, issuerClaims, deviceClaims } = MdocDeviceResponse.fromBase64Url(encoded)
  return {
    format: 'mso_mdoc',
    encoded,
    version: deviceResponse.version,
    status: deviceResponse.status,
    documents: (deviceResponse.documents ?? []).map((document) => {
      const deviceAuth = document.deviceSigned.deviceAuth
      return {
        docType: document.docType,
        issuerSigned: plainNamespaces(issuerClaims[document.docType]),
        deviceSigned: plainNamespaces(deviceClaims[document.docType]),
        ...(deviceAuth.deviceSignature
          ? { deviceAuth: 'deviceSignature' as const }
          : deviceAuth.deviceMac && { deviceAuth: 'deviceMac' as const }),
      }
    }),
  }
}

const SD_HASHES: Record<string, HashName> = { 'sha-256': 'sha-256', 'sha-384': 'sha-384', 'sha-512': 'sha-512' }

function decodeSdJwt(encoded: string): DecodedPresentation {
  const parts = encoded.split('~')
  const [issuerJwt = '', ...rest] = parts
  const keyBindingJwt = rest.at(-1) ?? ''
  const [header, payload] = issuerJwt.split('.')
  const issuerSigned = { header: jsonObject(header), payload: jsonObject(payload) }
  const hash = SD_HASHES[String(issuerSigned.payload._sd_alg ?? 'sha-256')]
  const disclosures = rest.slice(0, -1).flatMap((disclosure): DecodedDisclosure[] => {
    const decoded = base64UrlJson(disclosure)
    if (!Array.isArray(decoded) || decoded.length < 2) return []
    const [salt, ...claim] = decoded as [unknown, ...unknown[]]
    return [
      {
        encoded: disclosure,
        ...(hash && { digest: TypedArrayEncoder.toBase64Url(Hasher.hash(disclosure, hash)) }),
        salt: String(salt),
        ...(claim.length === 2 ? { name: String(claim[0]), value: claim[1] } : { value: claim[0] }),
      },
    ]
  })
  const [kbHeader, kbPayload] = keyBindingJwt.split('.')
  return {
    format: 'dc+sd-jwt',
    encoded,
    issuerSigned,
    disclosures,
    ...(keyBindingJwt !== '' && { keyBinding: { header: jsonObject(kbHeader), payload: jsonObject(kbPayload) } }),
  }
}

/** One presentation of `vp_token`, decoded by the format of the credential that answered its query. */
function decodePresentation(presentation: unknown, format: string | undefined): DecodedPresentation {
  try {
    if (typeof presentation !== 'string') throw new Error('not a string')
    if (format === 'mso_mdoc') return decodeMdoc(presentation)
    if (format === 'dc+sd-jwt') return decodeSdJwt(presentation)
    throw new Error(`no decoder for format ${String(format)}`)
  } catch (error) {
    return { format: 'unknown', encoded: plainJson(presentation) ?? null, error: errorMessage(error) }
  }
}

/** `vp_token`, each presentation decoded by the format of its query. */
export function decodeVpToken(
  request: Pick<ResolvedPresentationRequest, 'queries'>,
  vpToken: unknown,
): Record<string, DecodedPresentation[]> {
  if (!isObject(vpToken)) return {}
  return Object.fromEntries(
    Object.entries(vpToken).map(([queryId, presentations]) => {
      const format = request.queries.find(({ id }) => id === queryId)?.format
      const list = Array.isArray(presentations) ? presentations : [presentations]
      return [queryId, list.map((presentation) => decodePresentation(presentation, format))]
    }),
  )
}

/**
 * Where each `transaction_data` entry's hash went: the KB-JWT of the query that carries it lists the hashes of its
 * entries in the order of `transaction_data`.
 */
export function transactionDataHashes(
  request: Pick<ResolvedPresentationRequest, 'transactionData'>,
  carriers: Array<{ credentialId: string }> | undefined,
  choice: PresentationChoice,
  vpToken: Record<string, DecodedPresentation[]>,
): TransactionDataHashLog[] | undefined {
  if (!request.transactionData || !carriers) return undefined
  const seen = new Map<string, number>()
  return request.transactionData.flatMap((entry, index) => {
    const queryId = carriers[index]?.credentialId
    if (queryId === undefined) return []
    const position = seen.get(queryId) ?? 0
    seen.set(queryId, position + 1)
    const [presentation] = vpToken[queryId] ?? []
    const keyBinding = presentation?.format === 'dc+sd-jwt' ? presentation.keyBinding?.payload : undefined
    const hashes = keyBinding?.transaction_data_hashes
    return [
      {
        index,
        type: entry.type,
        queryId,
        credentialId: choice.credentials[queryId]?.credentialId ?? '',
        hashAlgorithm: String(keyBinding?.transaction_data_hashes_alg ?? 'sha-256'),
        hash: Array.isArray(hashes) ? String(hashes[position] ?? '') : '',
      },
    ]
  })
}

/**
 * How a `direct_post.jwt` response was encrypted: the JWE header, and the key of `client_metadata.jwks` it names
 * (`kid`), or `picked`, the one medusa and Credo pick (`responseEncryptionJwk`), when it names none.
 */
export function encryptionLog(
  jwe: string,
  clientMetadata: unknown,
  picked: Record<string, unknown> | undefined,
): ResponseEncryptionLog {
  const header = joseHeader(jwe) ?? {}
  const jwks = isObject(clientMetadata) ? clientMetadata.jwks : undefined
  const keys = isObject(jwks) && Array.isArray(jwks.keys) ? jwks.keys.filter(isObject) : []
  const verifierJwk =
    (typeof header.kid === 'string' ? keys.find((jwk) => jwk.kid === header.kid) : undefined) ?? picked
  let verifierJwkThumbprint: string | undefined
  try {
    if (verifierJwk) {
      verifierJwkThumbprint = TypedArrayEncoder.toBase64Url(
        Kms.PublicJwk.fromUnknown(verifierJwk).getJwkThumbprint('sha-256'),
      )
    }
  } catch {
    // A key Credo cannot read has no thumbprint here.
  }
  return {
    ...(typeof header.alg === 'string' && { alg: header.alg }),
    ...(typeof header.enc === 'string' && { enc: header.enc }),
    ...(typeof header.kid === 'string' && { kid: header.kid }),
    header,
    ...(verifierJwk && { verifierJwk: plainJson(verifierJwk) ?? {} }),
    ...(verifierJwkThumbprint !== undefined && { verifierJwkThumbprint }),
  }
}
