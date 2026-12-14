import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { proxiedFetch } from '../src/fetch.js'

const PROXY = 'https://ghisa.example/'

describe('proxied fetch', () => {
  const calls: { url: string; init: RequestInit | undefined }[] = []

  beforeEach(() => {
    calls.length = 0
    vi.stubGlobal('location', new URL('https://wallet.example/app'))
    vi.stubGlobal('fetch', async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: input instanceof Request ? input.url : String(input), init })
      return new Response('ok')
    })
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('passes requests through untouched when no proxy is set', async () => {
    await proxiedFetch(undefined)('https://issuer.example/token', { method: 'POST', body: 'x' })

    expect(calls).toEqual([{ url: 'https://issuer.example/token', init: { method: 'POST', body: 'x' } }])
  })

  it('sends a cross-origin request through the proxy with its method, headers and body', async () => {
    const headers = { 'content-type': 'application/x-www-form-urlencoded', dpop: 'proof' }

    await proxiedFetch(PROXY)('https://issuer.example/token?a=b&c=d', { method: 'POST', headers, body: 'code=1' })

    expect(calls).toEqual([
      {
        url: `${PROXY}?url=${encodeURIComponent('https://issuer.example/token?a=b&c=d')}`,
        init: { method: 'POST', headers, body: 'code=1' },
      },
    ])
  })

  it('accepts a URL object and defaults the method', async () => {
    await proxiedFetch(PROXY)(new URL('https://issuer.example/.well-known/openid-credential-issuer'))

    expect(calls).toEqual([
      {
        url: `${PROXY}?url=${encodeURIComponent('https://issuer.example/.well-known/openid-credential-issuer')}`,
        init: {},
      },
    ])
  })

  it('carries a Request over to the proxy with its method, headers and body', async () => {
    const request = new Request('https://issuer.example/credential', {
      method: 'POST',
      headers: { authorization: 'Bearer t' },
      body: 'payload',
    })

    await proxiedFetch(PROXY)(request)

    const [call] = calls
    expect(call?.url).toBe(`${PROXY}?url=${encodeURIComponent('https://issuer.example/credential')}`)
    expect(call?.init?.method).toBe('POST')
    expect(new Headers(call?.init?.headers).get('authorization')).toBe('Bearer t')
    expect(new TextDecoder().decode(call?.init?.body as ArrayBuffer)).toBe('payload')
  })

  it('keeps the cache mode, so a request that must be fresh is not answered from the browser cache', async () => {
    await proxiedFetch(PROXY)('https://status.example/lists/1', { cache: 'no-store' })

    expect(calls).toEqual([
      { url: `${PROXY}?url=${encodeURIComponent('https://status.example/lists/1')}`, init: { cache: 'no-store' } },
    ])
  })

  it('keeps the credentials mode and referrer policy, so the proxy gets no cookies or Referer the request omits', async () => {
    const init: RequestInit = { method: 'POST', credentials: 'omit', referrer: '', referrerPolicy: 'no-referrer' }

    await proxiedFetch(PROXY)('https://verifier.example/response', init)

    expect(calls).toEqual([{ url: `${PROXY}?url=${encodeURIComponent('https://verifier.example/response')}`, init }])
  })

  it('leaves same-origin, relative and non-http requests alone', async () => {
    const fetchThroughProxy = proxiedFetch(PROXY)

    await fetchThroughProxy('https://wallet.example/config.json')
    await fetchThroughProxy('/relative.json')
    await fetchThroughProxy('data:text/plain,hello')
    await fetchThroughProxy('blob:https://other.example/1234')

    expect(calls.map((call) => call.url)).toEqual([
      'https://wallet.example/config.json',
      '/relative.json',
      'data:text/plain,hello',
      'blob:https://other.example/1234',
    ])
  })

  it('never falls back to a direct request when the proxy fails', async () => {
    vi.stubGlobal('fetch', async (input: string) => {
      calls.push({ url: input, init: undefined })
      throw new TypeError('proxy down')
    })

    await expect(proxiedFetch(PROXY)('https://issuer.example/token')).rejects.toThrow('proxy down')
    expect(calls).toHaveLength(1)
  })
})
