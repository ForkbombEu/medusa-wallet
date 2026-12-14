import type { ExchangeStepName } from '../exchanges/types.js'
import type { Finding } from '../findings.js'
import type { PresentationQuery } from './types.js'

/*
 * What the wallet tells a verifier about itself when it fetches the Request Object from `request_uri` and POSTs the
 * response to `response_uri` (OpenID4VP 1.0 §15.6, §15.10): as little as the request needs. And URLs a request names
 * in `trusted_authorities` are never fetched: they name who the verifier trusts, not where the wallet should go.
 */

/**
 * Whether the runtime lets the wallet set the `User-Agent` of what it sends: `settable` (Node.js, whose fetch would
 * send `node`: medusa sends an empty one), or `runtime` (a browser, which sends its own, with its `Accept-Language`,
 * client hints and `Origin`). Set by the platform (`WalletPlatform.userAgent`); `runtime` when it says nothing.
 */
export type UserAgentControl = 'settable' | 'runtime'

/** The headers a request to a verifier endpoint keeps: what to answer with, and what the body is. */
const KEPT_HEADERS = ['accept', 'content-type']

const BODILESS_METHODS = ['GET', 'HEAD']

/** A URL as fetch compares it: absolute and normalised; undefined for anything that does not parse. */
function normalise(url: string): string | undefined {
  try {
    return new URL(url).href
  } catch {
    return undefined
  }
}

/** The URL of a fetch input. */
function urlOf(input: Parameters<typeof globalThis.fetch>[0]): string {
  if (input instanceof Request) return input.url
  return input instanceof URL ? input.href : String(input)
}

/** The headers a request to a verifier endpoint is sent with, from those the caller gave. */
export function minimalHeaders(
  given: ConstructorParameters<typeof Headers>[0],
  method: string,
  userAgent: UserAgentControl,
): Headers {
  const source = new Headers(given)
  const headers = new Headers()
  for (const name of KEPT_HEADERS) {
    const value = source.get(name)
    if (value === null) continue
    // A GET carries no body, so nothing for a content type to describe.
    if (name === 'content-type' && BODILESS_METHODS.includes(method.toUpperCase())) continue
    headers.set(name, value)
  }
  // An empty User-Agent: fetch in Node.js adds `node` to a request that has none.
  if (userAgent === 'settable') headers.set('user-agent', '')
  return headers
}

export interface VerifierTransport {
  /** Wraps the fetch below it; requests to anything but a verifier endpoint pass through untouched. */
  readonly fetch: typeof globalThis.fetch
  /** Marks a `request_uri` or `response_uri`: what is sent to it is minimal. */
  endpoint(url: string): void
  /**
   * Marks the URLs of `trusted_authorities` (OpenID4VP 1.0 §6.1.1): fetching one fails before anything is sent,
   * unless it is also an endpoint of the request.
   */
  forbid(urls: Iterable<string>): void
  /** Forgets the endpoints and forbidden URLs marked so far: they belong to one request and its answer. */
  clear(): void
}

/** The http(s) URLs among the `trusted_authorities` values of `queries`, which the wallet never fetches. */
export function trustedAuthorityUrls(queries: readonly PresentationQuery[]): string[] {
  return queries
    .flatMap((query) => query.trustedAuthorities ?? [])
    .flatMap((authority) => authority.values)
    .filter((value) => /^https?:\/\//i.test(value))
}

/**
 * The fetch the agent sends through, above everything that records or rewrites issuance requests: requests to a
 * verifier endpoint keep only `Accept` and `Content-Type` (none on a GET), with an empty `User-Agent` where the
 * runtime allows it, no cookies (`credentials: 'omit'`) and no `Referer` (`referrerPolicy: 'no-referrer'`).
 */
export function createVerifierTransport(
  next: typeof globalThis.fetch,
  userAgent: UserAgentControl = 'runtime',
): VerifierTransport {
  const endpoints = new Set<string>()
  const forbidden = new Set<string>()

  const fetch = (async (input, init) => {
    const url = normalise(urlOf(input))
    if (url === undefined) return next(input, init)
    if (forbidden.has(url) && !endpoints.has(url)) {
      throw new TypeError(`medusa never fetches a URL taken from trusted_authorities: ${url}`)
    }
    if (!endpoints.has(url)) return next(input, init)
    const method = init?.method ?? (input instanceof Request ? input.method : 'GET')
    const headers = minimalHeaders(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
      method,
      userAgent,
    )
    const privacy = { headers, credentials: 'omit', referrer: '', referrerPolicy: 'no-referrer' } as const
    if (input instanceof Request) return next(new Request(input, { ...init, ...privacy }))
    return next(input, { ...init, ...privacy })
  }) as typeof globalThis.fetch

  return {
    fetch,
    endpoint(url) {
      const normalised = normalise(url)
      if (normalised !== undefined) endpoints.add(normalised)
    },
    forbid(urls) {
      for (const url of urls) {
        const normalised = normalise(url)
        if (normalised !== undefined) forbidden.add(normalised)
      }
    },
    clear() {
      endpoints.clear()
      forbidden.clear()
    },
  }
}

/**
 * In a browser, the `User-Agent`, `Accept-Language`, client hints and `Origin` of the requests to `request_uri` and
 * `response_uri` are the browser's, not medusa's: a fact, reported once per request.
 */
export function browserHeadersFinding(step: ExchangeStepName = 'request'): Finding {
  return {
    code: 'vp.transport.browser_headers',
    severity: 'info',
    message:
      "in a browser, requests to request_uri and response_uri carry the browser's own User-Agent, Accept-Language, client hints and Origin, which medusa cannot remove; it sends no cookies and no Referer",
    spec: 'OpenID4VP 1.0 §15.6, §15.10',
    step,
    area: 'presentation',
  }
}
