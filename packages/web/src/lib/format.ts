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
  value: string
}

const MAX_VALUE = 200

function scalar(value: unknown): string {
  if (value instanceof Uint8Array) return `${value.length} bytes`
  if (value instanceof Date) return value.toISOString()
  if (value === null) return 'null'
  const text = String(value)
  // Embedded images arrive as data: URIs of tens of thousands of characters; the raw JSON keeps them whole.
  return text.length > MAX_VALUE ? `${text.slice(0, MAX_VALUE)}… (${text.length} characters, whole in Raw JSON)` : text
}

/** Flattens nested claims into one row per leaf, keyed by its dotted path. */
export function flattenClaims(claims: unknown, prefix = ''): ClaimRow[] {
  if (Array.isArray(claims)) {
    if (claims.length === 0) return prefix ? [{ path: prefix, value: '[]' }] : []
    return claims.flatMap((item, index) => flattenClaims(item, `${prefix}[${index}]`))
  }
  if (typeof claims === 'object' && claims !== null && !(claims instanceof Uint8Array) && !(claims instanceof Date)) {
    const entries = Object.entries(claims)
    if (entries.length === 0) return prefix ? [{ path: prefix, value: '{}' }] : []
    return entries.flatMap(([key, value]) => flattenClaims(value, prefix ? `${prefix}.${key}` : key))
  }
  return [{ path: prefix, value: scalar(claims) }]
}
