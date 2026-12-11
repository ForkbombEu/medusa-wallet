import type { ExchangeRequest, ExchangeResponse } from './types.js'

type FetchInput = Parameters<typeof globalThis.fetch>[0]
type FetchInit = Parameters<typeof globalThis.fetch>[1]

// JSON, JWTs (`+jwt`, `+sd-jwt`), XML, forms and `text/*` are kept as text; anything else (CBOR, octet streams...)
// as base64. Without a content type, a body that is valid UTF-8 is text.
const TEXT_CONTENT_TYPE =
  /^\s*(text\/|application\/(json|jwt|xml|javascript|x-www-form-urlencoded)\b|[\w.-]+\/[\w.+-]*\+(json|jwt|sd-jwt|xml)\b)/i

const now = () => new Date().toISOString()

/**
 * Why a fetch failed, with every `cause` it carries: Node.js's fetch throws "fetch failed" and keeps the reason
 * (ECONNRESET, ENOTFOUND, a TLS error) in `cause`.
 */
export function fetchErrorMessage(error: unknown): string {
  const parts: string[] = []
  let current: unknown = error
  for (let depth = 0; current !== undefined && current !== null && depth < 5; depth++) {
    const message = current instanceof Error ? current.message : String(current)
    const code = (current as { code?: unknown }).code
    parts.push(typeof code === 'string' && !message.includes(code) ? `${code} ${message}` : message)
    current = current instanceof Error ? current.cause : undefined
  }
  return parts.filter((part) => part !== '').join(': ')
}

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return btoa(binary)
}

/** The body as text, or as base64 when its content type is not text; nothing for an empty body. */
export function encodeBody(
  bytes: Uint8Array,
  contentType: string | null,
): { body: string; encoding?: 'base64' } | undefined {
  if (bytes.length === 0) return undefined
  if (contentType !== null && TEXT_CONTENT_TYPE.test(contentType)) return { body: new TextDecoder().decode(bytes) }
  if (contentType === null) {
    try {
      return { body: new TextDecoder('utf-8', { fatal: true }).decode(bytes) }
    } catch {
      // Not UTF-8: binary.
    }
  }
  return { body: toBase64(bytes), encoding: 'base64' }
}

const headerRecord = (headers: Headers): Record<string, string> => Object.fromEntries(headers.entries())

// Reads the body without consuming what is sent: a Request is cloned, anything else is copied through a Response.
// A stream can be read only once, so its content is not recorded.
async function requestBody(input: FetchInput, init: FetchInit): Promise<{ bytes: Uint8Array; type: string | null }> {
  if (init?.body !== undefined && init.body !== null) {
    if (init.body instanceof ReadableStream) return { bytes: new Uint8Array(), type: null }
    const copy = new Response(init.body)
    return { bytes: new Uint8Array(await copy.arrayBuffer()), type: copy.headers.get('content-type') }
  }
  if (input instanceof Request && input.body !== null && !input.bodyUsed) {
    return { bytes: new Uint8Array(await input.clone().arrayBuffer()), type: null }
  }
  return { bytes: new Uint8Array(), type: null }
}

/** The request `fetch(input, init)` sends, recorded without disturbing it. */
export async function describeRequest(input: FetchInput, init: FetchInit): Promise<ExchangeRequest> {
  const request = input instanceof Request ? input : undefined
  const headers = new Headers(init?.headers ?? request?.headers)
  const recorded: ExchangeRequest = {
    method: (init?.method ?? request?.method ?? 'GET').toUpperCase(),
    url: request ? request.url : input instanceof URL ? input.href : String(input),
    headers: headerRecord(headers),
    at: now(),
  }
  try {
    const { bytes, type } = await requestBody(input, init)
    Object.assign(recorded, encodeBody(bytes, headers.get('content-type') ?? type))
  } catch {
    // The request goes out regardless; only its body is missing from the log.
  }
  return recorded
}

/** The response, recorded from a clone so the caller still reads the original body. */
export async function describeResponse(response: Response): Promise<ExchangeResponse> {
  const recorded: ExchangeResponse = {
    status: response.status,
    ...(response.statusText !== '' && { statusText: response.statusText }),
    headers: headerRecord(response.headers),
    at: now(),
  }
  if (response.body === null || response.bodyUsed) return recorded
  try {
    const bytes = new Uint8Array(await response.clone().arrayBuffer())
    Object.assign(recorded, encodeBody(bytes, response.headers.get('content-type')))
  } catch {
    // The body could not be read, e.g. the connection dropped: the caller sees the same failure.
  }
  return recorded
}
