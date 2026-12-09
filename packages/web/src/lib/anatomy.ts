import type { Credential } from '@medusa-wallet/core'
import type { ClaimRow } from './format.js'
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
  /** Disclosures: what the collapsed card names: the claim, or where an array element sits (`nationalities[0]`). */
  name?: string
  /** Disclosures: the claim they reveal (object property), its mdoc namespace, or the value of an array element. */
  claim?: string
  namespace?: string
  element?: string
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

/** One line for a collapsed card: strings as they are, anything else as compact JSON, cut at `limit` characters. */
export function condense(value: unknown, limit = 200): string {
  const text = value === undefined ? '—' : typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value))
  return text.length > limit ? `${text.slice(0, limit)}…` : text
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

/** The path of a claim as names and array indexes: `address.street[0]` gives `address`, `street`. */
function pathNames(path: string): string[] {
  return path.split(/[.[\]]/).filter(Boolean)
}

/**
 * The group a claim belongs to: its disclosure (the deepest named part of its path that has one), else the signed
 * payload, where always-visible claims live.
 */
export function claimGroup(anatomy: Anatomy, row: ClaimRow): string {
  const alwaysVisible = anatomy.format === 'mdoc' ? 'payload' : 'issuer-payload'
  const disclosures = anatomy.disclosures
  if (anatomy.format === 'mdoc') {
    const name = pathNames(row.path)[0]
    return disclosures.find((item) => item.claim === name && item.namespace === row.namespace)?.group ?? alwaysVisible
  }
  const names = pathNames(row.path)
  for (let index = names.length - 1; index >= 0; index -= 1) {
    const hit = disclosures.find((item) => item.claim === names[index])
    if (hit?.group) return hit.group
  }
  const element = disclosures.find((item) => item.element !== undefined && item.element === row.value)
  return element?.group ?? alwaysVisible
}
