/**
 * Wraps `fetch` for a browser that cannot reach issuers directly (no CORS headers). With a proxy,
 * every cross-origin http(s) request goes to `${proxyUrl}?url=<target>` with its method, headers,
 * body, cache mode (so `no-store` still bypasses the browser's HTTP cache), credentials mode and referrer policy (so
 * a request sent without cookies or `Referer` reaches the proxy without them too); there is no fallback from a direct
 * attempt to the proxy. Without one, requests are untouched.
 * `fetch` and `location` are read per call so the page's own globals apply.
 */
export function proxiedFetch(proxyUrl: string | undefined): typeof fetch {
  if (proxyUrl === undefined) return (input, init) => globalThis.fetch(input, init)

  return async (input, init) => {
    const request = input instanceof Request ? input : undefined
    const target = new URL(request?.url ?? String(input), globalThis.location?.href)
    const sameOrigin = target.origin === globalThis.location?.origin
    if ((target.protocol !== 'http:' && target.protocol !== 'https:') || sameOrigin) {
      return globalThis.fetch(input, init)
    }
    const forwarded: RequestInit = {}
    const method = init?.method ?? request?.method
    const headers = init?.headers ?? request?.headers
    const signal = init?.signal ?? request?.signal
    const cache = init?.cache ?? request?.cache
    const credentials = init?.credentials ?? request?.credentials
    const referrerPolicy = init?.referrerPolicy ?? request?.referrerPolicy
    if (method !== undefined) forwarded.method = method
    if (headers !== undefined) forwarded.headers = headers
    if (signal) forwarded.signal = signal
    if (cache !== undefined) forwarded.cache = cache
    if (credentials !== undefined) forwarded.credentials = credentials
    if (referrerPolicy !== undefined && referrerPolicy !== '') forwarded.referrerPolicy = referrerPolicy
    if (init?.referrer !== undefined) forwarded.referrer = init.referrer
    if (init?.body != null) forwarded.body = init.body
    else if (request && request.method !== 'GET' && request.method !== 'HEAD') {
      forwarded.body = await request.clone().arrayBuffer()
    }
    return globalThis.fetch(`${proxyUrl}?url=${encodeURIComponent(target.href)}`, forwarded)
  }
}
