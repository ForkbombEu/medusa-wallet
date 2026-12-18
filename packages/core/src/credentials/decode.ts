import { DateOnly, type MdocRecord, type SdJwtVcRecord, X509Certificate } from '@credo-ts/core'
import { readReport } from '../issuance/receipt.js'
import { statusOnReceiptOf, statusReferenceOf } from './status.js'
import { readStatusReference } from './status-list.js'
import type { Credential } from './types.js'

// Registered JWT and SD-JWT VC claims that Credential surfaces as fields (or that bind the holder).
const SD_JWT_METADATA_CLAIMS = new Set(['iss', 'iat', 'nbf', 'exp', 'vct', 'vct#integrity', 'cnf', '_sd_alg'])

const fromEpochSeconds = (value: unknown): Date | undefined =>
  typeof value === 'number' ? new Date(value * 1000) : undefined

function statusOnReceipt(record: SdJwtVcRecord | MdocRecord): Pick<Credential, 'statusOnReceipt'> {
  const found = statusOnReceiptOf(record)
  return found ? { statusOnReceipt: found } : {}
}

// A credential stored without a report was stored before medusa recorded verification: nothing says either way.
function verification(record: SdJwtVcRecord | MdocRecord): Pick<Credential, 'verification' | 'verificationReport'> {
  const report = readReport(record)
  if (!report) return { verification: 'unchecked' }
  return { verification: report.verified ? 'verified' : 'failed', verificationReport: report }
}

export function decodeSdJwtVcRecord(record: SdJwtVcRecord): Credential {
  const sdJwtVc = record.firstCredential
  const payload = sdJwtVc.prettyClaims as Record<string, unknown>
  const status = readStatusReference(payload.status)
  return {
    id: record.id,
    format: 'dc+sd-jwt',
    type: String(payload.vct),
    issuer: typeof payload.iss === 'string' ? payload.iss : undefined,
    claims: Object.fromEntries(Object.entries(payload).filter(([name]) => !SD_JWT_METADATA_CLAIMS.has(name))),
    issuedAt: fromEpochSeconds(payload.iat),
    validFrom: fromEpochSeconds(payload.nbf),
    expiresAt: fromEpochSeconds(payload.exp),
    storedAt: record.createdAt,
    raw: sdJwtVc.compact,
    ...(status && 'reference' in status && { statusList: status.reference }),
    ...statusOnReceipt(record),
    ...verification(record),
  }
}

// mdoc element values arrive CBOR-decoded: maps as Map and full-dates (tag 1004) as Credo's DateOnly.
// Frontends get plain values instead: objects and `YYYY-MM-DD` strings. Byte strings stay Uint8Array.
function plainValue(value: unknown): unknown {
  if (value instanceof DateOnly) return value.toString()
  if (value instanceof Map)
    return Object.fromEntries([...value].map(([key, entry]) => [String(key), plainValue(entry)]))
  if (Array.isArray(value)) return value.map(plainValue)
  if (value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, plainValue(entry)]))
  }
  return value
}

export function decodeMdocRecord(record: MdocRecord): Credential {
  const mdoc = record.firstCredential
  const { signed, validFrom, validUntil } = mdoc.validityInfo
  const status = statusReferenceOf(record)
  return {
    id: record.id,
    format: 'mso_mdoc',
    type: mdoc.docType,
    issuer: X509Certificate.fromRawCertificate(mdoc.signingCertificate).subject,
    claims: plainValue(mdoc.issuerSignedNamespaces) as Record<string, unknown>,
    issuedAt: signed,
    validFrom,
    expiresAt: validUntil,
    storedAt: record.createdAt,
    raw: mdoc.base64Url,
    ...(status && 'reference' in status && { statusList: status.reference }),
    ...statusOnReceipt(record),
    ...verification(record),
  }
}
