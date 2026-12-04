const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const two = (value: number) => String(value).padStart(2, '0')

/** `DD/MM/YYYY` (DESIGN.md, numbers, dates, formatting); `—` when the date is unknown. */
export function formatDate(date: Date | undefined): string {
  if (!date) return '—'
  return `${two(date.getDate())}/${two(date.getMonth() + 1)}/${date.getFullYear()}`
}

/** `DD MMM YYYY, HH:mm`, 24 hours. */
export function formatDateTime(date: Date | undefined): string {
  if (!date) return '—'
  return `${two(date.getDate())} ${MONTHS[date.getMonth()]} ${date.getFullYear()}, ${two(date.getHours())}:${two(date.getMinutes())}`
}

const FORMAT_LABELS: Record<string, string> = { 'dc+sd-jwt': 'SD-JWT VC', mso_mdoc: 'mDoc' }

export function formatLabel(format: string): string {
  return FORMAT_LABELS[format] ?? format
}

export interface ClaimRow {
  path: string
  /** mdoc: the namespace the element belongs to. */
  namespace?: string
  /** Text to show; for an image it is a short description. */
  value: string
  /** A `data:` URI to render as an image, when the claim is a JPEG, PNG, GIF or WebP. */
  image?: string
}

const DATA_IMAGE = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/

/** The image MIME type of bytes, by magic number, or undefined when they are not a supported image. */
export function imageType(bytes: Uint8Array): string | undefined {
  const at = (...magic: number[]) => magic.every((byte, index) => bytes[index] === byte)
  if (at(0xff, 0xd8, 0xff)) return 'image/jpeg'
  if (at(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png'
  if (at(0x47, 0x49, 0x46, 0x38)) return 'image/gif'
  if (at(0x52, 0x49, 0x46, 0x46) && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50)
    return 'image/webp'
  return undefined
}

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function isByteArray(value: unknown[]): value is number[] {
  return (
    value.length > 0 &&
    value.every((item) => Number.isInteger(item) && (item as number) >= 0 && (item as number) <= 255)
  )
}

function leaf(path: string, value: unknown): ClaimRow {
  if (typeof value === 'string' && DATA_IMAGE.test(value)) return { path, value: 'Image', image: value }
  if (value instanceof Uint8Array) {
    const type = imageType(value)
    return type
      ? { path, value: 'Image', image: `data:${type};base64,${toBase64(value)}` }
      : { path, value: `${value.length} bytes` }
  }
  if (value instanceof Date) return { path, value: value.toISOString() }
  return { path, value: value === null ? 'null' : String(value) }
}

/** Flattens nested claims into one row per leaf, keyed by its dotted path. */
export function flattenClaims(claims: unknown, prefix = ''): ClaimRow[] {
  if (Array.isArray(claims)) {
    if (claims.length === 0) return prefix ? [{ path: prefix, value: '[]' }] : []
    // A plain array of byte values (an mdoc byte string decoded to numbers) is one value, not N rows.
    if (prefix && isByteArray(claims) && claims.length > 16) return [leaf(prefix, Uint8Array.from(claims))]
    return claims.flatMap((item, index) => flattenClaims(item, `${prefix}[${index}]`))
  }
  if (typeof claims === 'object' && claims !== null && !(claims instanceof Uint8Array) && !(claims instanceof Date)) {
    const entries = Object.entries(claims)
    if (entries.length === 0) return prefix ? [{ path: prefix, value: '{}' }] : []
    return entries.flatMap(([key, value]) => flattenClaims(value, prefix ? `${prefix}.${key}` : key))
  }
  return [leaf(prefix, claims)]
}

/** The rows of a credential's claims: mdoc claims are grouped by namespace, whose names contain dots. */
export function claimRows(credential: { format: string; claims: Record<string, unknown> }): ClaimRow[] {
  if (credential.format !== 'mso_mdoc') return flattenClaims(credential.claims)
  return Object.entries(credential.claims).flatMap(([namespace, elements]) =>
    flattenClaims(elements).map((row) => ({ ...row, namespace })),
  )
}
