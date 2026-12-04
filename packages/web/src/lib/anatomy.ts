import type { Credential } from '@medusa-wallet/core'
import { type CertificateSummary, summarizeCertificate } from './x509.js'

export type SegmentKind = 'header' | 'payload' | 'signature' | 'disclosure' | 'kb' | 'separator'

/** A stretch of the encoded credential: text for SD-JWT, hex for mdoc. Separators and CBOR framing carry no group. */
export interface EncodedSegment {
  text: string
  kind: SegmentKind
  /** The section it belongs to: clicking the segment selects every segment and section with the same group. */
  group?: string
  label?: string
}

export interface Section {
  key: string
  group?: string
  kind: SegmentKind
  title: string
  facts?: Array<[string, string]>
  json?: unknown
  certificates?: CertificateSummary[]
  note?: string
  /** Disclosures: whether the digest of the disclosure appears in the signed part. */
  match?: 'matched' | 'unmatched' | 'unchecked'
}

export interface Anatomy {
  format: 'sd-jwt' | 'mdoc'
  /** Names the first column: the encoded form. */
  encodedTitle: string
  segments: EncodedSegment[]
  issuer: Section[]
  keyBinding: Section[]
  disclosures: Section[]
}

/** Shortens what would swamp a JSON block: long strings and byte strings keep their start and their size. */
export function shorten(value: unknown): unknown {
  if (value instanceof Uint8Array) {
    return value.length > 32
      ? `<${value.length} bytes>`
      : `0x${Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('')}`
  }
  if (typeof value === 'string')
    return value.length > 160 ? `${value.slice(0, 80)}… (${value.length} characters)` : value
  if (Array.isArray(value)) return value.map(shorten)
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, shorten(item)]))
  }
  return value
}

export function certificates(ders: Uint8Array[]): CertificateSummary[] {
  const summaries: CertificateSummary[] = []
  for (const der of ders) {
    try {
      summaries.push(summarizeCertificate(der))
    } catch {
      // A certificate this walker cannot read is left out; the encoded bytes still show it.
    }
  }
  return summaries
}

export async function describeEncoded(credential: Pick<Credential, 'format' | 'raw'>): Promise<Anatomy> {
  // Loaded on demand with the Encoded tab.
  if (credential.format === 'mso_mdoc') return (await import('./mdoc.js')).mdocAnatomy(credential.raw)
  return (await import('./sdjwt.js')).sdJwtAnatomy(credential.raw)
}
