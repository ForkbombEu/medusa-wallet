import type { ExchangeMessage, ExchangeRequest, ExchangeResponse, ExchangeStepName } from '@medusa-wallet/core'
import { parseJson } from './exchanges.js'

export const STEP_TITLES: Record<ExchangeStepName, string> = {
  request: 'Presentation request',
  presentation: 'Presentation',
  offer: 'Offer and metadata',
  federation: 'Federation trust',
  authorization: 'Authorization',
  issuance: 'Issuance',
  storage: 'Storage',
  notification: 'Notification',
  status: 'Status list',
  other: 'Other',
}

/** `123 ms` under a second, `1.2 s` above; undefined when either end is unknown. */
export function formatDuration(from: string | undefined, to: string | undefined): string | undefined {
  if (from === undefined || to === undefined) return undefined
  const ms = Date.parse(to) - Date.parse(from)
  if (!Number.isFinite(ms) || ms < 0) return undefined
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}

/** The HTTP status class of a message, for its colour: `error` when the request got no answer. */
export type StatusClass = 'ok' | 'redirect' | 'client' | 'server' | 'error'

export function statusOf(message: ExchangeMessage): { label: string; tone: StatusClass } {
  const { response } = message
  if (!response) return { label: 'No answer', tone: 'error' }
  const label = response.statusText ? `${response.status} ${response.statusText}` : String(response.status)
  if (response.status >= 500) return { label, tone: 'server' }
  if (response.status >= 400) return { label, tone: 'client' }
  if (response.status >= 300) return { label, tone: 'redirect' }
  return { label, tone: 'ok' }
}

export type BodyView =
  | { kind: 'none' }
  | { kind: 'json'; text: string }
  | { kind: 'form'; entries: [string, string][]; raw: string }
  | { kind: 'jwt'; label: 'JWT' | 'SD-JWT' | 'JWE'; text: string }
  | { kind: 'base64'; contentType: string | undefined; text: string }
  | { kind: 'text'; text: string }

const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/
const SD_JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(~[A-Za-z0-9_.-]*)+$/
// Compact JWE: header, encrypted key (empty for ECDH-ES), IV, ciphertext, tag.
const JWE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/

/** How to show a recorded body: pretty JSON, a decoded form, a token as is, or base64 labelled as such. */
export function describeBody(
  part: Pick<ExchangeRequest | ExchangeResponse, 'body' | 'encoding' | 'headers'>,
): BodyView {
  const { body } = part
  if (body === undefined || body === '') return { kind: 'none' }
  const contentType = part.headers['content-type']
  if (part.encoding === 'base64') return { kind: 'base64', contentType, text: body }
  const type = contentType?.split(';')[0]?.trim().toLowerCase() ?? ''
  if (type === 'application/x-www-form-urlencoded')
    return { kind: 'form', entries: [...new URLSearchParams(body)], raw: body }
  const trimmed = body.trim()
  if ((type.endsWith('json') || /^[[{]/.test(trimmed)) && !type.endsWith('jwt')) {
    const parsed = parseJson(trimmed)
    if (parsed !== undefined) return { kind: 'json', text: JSON.stringify(parsed, null, 2) }
  }
  if (SD_JWT.test(trimmed)) return { kind: 'jwt', label: 'SD-JWT', text: trimmed }
  if (JWT.test(trimmed)) return { kind: 'jwt', label: 'JWT', text: trimmed }
  if (JWE.test(trimmed)) return { kind: 'jwt', label: 'JWE', text: trimmed }
  return { kind: 'text', text: body }
}

/**
 * The plaintext of an encrypted body as a JSON body of its own: what medusa encrypted, or what it decrypted.
 * Undefined when the body was not encrypted.
 */
export function plaintextOf(
  part: ExchangeRequest | ExchangeResponse,
): Pick<ExchangeRequest, 'body' | 'headers'> | undefined {
  if (part.plaintext === undefined) return undefined
  return { body: part.plaintext, headers: { 'content-type': 'application/json' } }
}

const two = (value: number) => String(value).padStart(2, '0')

/** `HH:mm:ss`, 24 hours, local time: when a step or message happened, to the second. */
export function formatClock(iso: string | undefined): string {
  if (iso === undefined) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  return `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`
}
