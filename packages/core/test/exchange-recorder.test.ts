import { describe, expect, it } from 'vitest'
import { createExchangeRecorder, newExchange, settle, toExchangeError } from '../src/exchanges/recorder.js'
import { IssuanceError } from '../src/index.js'

const ISSUER = 'https://issuer.medusa.test'

// A fetch that answers each URL from `routes`, keeping what it was called with.
function fakeFetch(routes: Record<string, (request: Request) => Response | Promise<Response>>) {
  const calls: Request[] = []
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init)
    calls.push(request)
    const route = routes[request.url]
    if (!route) throw new TypeError(`fetch failed: ${request.url}`)
    return route(request)
  }) as typeof globalThis.fetch
  return { fetch, calls }
}

describe('exchange recorder', () => {
  it('records requests and responses verbatim without consuming either body', async () => {
    const { fetch, calls } = fakeFetch({
      [`${ISSUER}/token`]: () =>
        Response.json({ access_token: 'at', token_type: 'DPoP' }, { headers: { 'x-trace': '1' } }),
    })
    const recorder = createExchangeRecorder(fetch)
    const exchange = newExchange('issuance')

    const body = await recorder.record(exchange, () =>
      recorder.step('authorization', async () => {
        const response = await recorder.fetch(`${ISSUER}/token`, {
          method: 'post',
          headers: { Authorization: 'DPoP at', DPoP: 'proof.jwt', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ grant_type: 'authorization_code', code: 'c' }),
        })
        return response.json()
      }),
    )

    expect(body).toEqual({ access_token: 'at', token_type: 'DPoP' })
    expect(await calls[0]?.text()).toBe('grant_type=authorization_code&code=c')
    expect(exchange.steps).toHaveLength(1)
    const [message] = exchange.steps[0]?.messages ?? []
    expect(message?.request).toMatchObject({
      method: 'POST',
      url: `${ISSUER}/token`,
      headers: { authorization: 'DPoP at', dpop: 'proof.jwt', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=authorization_code&code=c',
    })
    expect(message?.request.encoding).toBeUndefined()
    expect(message?.response).toMatchObject({
      status: 200,
      headers: { 'content-type': 'application/json', 'x-trace': '1' },
      body: '{"access_token":"at","token_type":"DPoP"}',
    })
    expect(Date.parse(message?.request.at ?? '')).not.toBeNaN()
    expect(Date.parse(message?.response?.at ?? '')).not.toBeNaN()
  })

  it('adds the plaintext of an encrypted message to the message sent with that RequestInit', async () => {
    const { fetch } = fakeFetch({
      [`${ISSUER}/credential`]: () => new Response('a.b.c.d.e', { headers: { 'content-type': 'application/jwt' } }),
    })
    const recorder = createExchangeRecorder(fetch)
    const exchange = newExchange('issuance')
    const init: RequestInit = { method: 'POST', headers: { 'content-type': 'application/jwt' }, body: '1.2.3.4.5' }

    await recorder.record(exchange, async () => {
      await recorder.fetch(`${ISSUER}/credential`, init)
      recorder.reveal(init, { request: '{"proofs":{}}', response: '{"credentials":[]}' })
      recorder.reveal({}, { request: 'not recorded' })
    })

    const [message] = exchange.steps[0]?.messages ?? []
    expect(message?.request).toMatchObject({ body: '1.2.3.4.5', plaintext: '{"proofs":{}}' })
    expect(message?.response).toMatchObject({ body: 'a.b.c.d.e', plaintext: '{"credentials":[]}' })
  })

  it('keeps binary bodies as base64 and reads Request bodies from a clone', async () => {
    const cbor = new Uint8Array([0xa1, 0x61, 0x61, 0xff])
    const { fetch, calls } = fakeFetch({
      [`${ISSUER}/credential`]: () => new Response(cbor, { headers: { 'content-type': 'application/cbor' } }),
    })
    const recorder = createExchangeRecorder(fetch)
    const exchange = newExchange('issuance')

    const received = await recorder.record(exchange, async () => {
      const request = new Request(`${ISSUER}/credential`, { method: 'POST', body: new Uint8Array([0xff, 0xfe]) })
      return new Uint8Array(await (await recorder.fetch(request)).arrayBuffer())
    })

    expect(received).toEqual(cbor)
    expect(new Uint8Array(await (calls[0] as Request).arrayBuffer())).toEqual(new Uint8Array([0xff, 0xfe]))
    const [message] = exchange.steps[0]?.messages ?? []
    expect(message?.request).toMatchObject({ method: 'POST', body: '//4=', encoding: 'base64' })
    expect(message?.response).toMatchObject({ body: 'oWFh/w==', encoding: 'base64' })
  })

  it('keeps JWT and SD-JWT bodies as text', async () => {
    const { fetch } = fakeFetch({
      [`${ISSUER}/status`]: () => new Response('a.b.c', { headers: { 'content-type': 'application/statuslist+jwt' } }),
      [`${ISSUER}/vc`]: () => new Response('a.b.c~', { headers: { 'content-type': 'application/dc+sd-jwt' } }),
    })
    const recorder = createExchangeRecorder(fetch)
    const exchange = newExchange('issuance')

    await recorder.record(exchange, async () => {
      await recorder.fetch(`${ISSUER}/status`)
      await recorder.fetch(`${ISSUER}/vc`)
    })

    expect(exchange.steps[0]?.messages.map((message) => message.response?.body)).toEqual(['a.b.c', 'a.b.c~'])
  })

  it('records a request that never got a response and rethrows its error', async () => {
    const recorder = createExchangeRecorder(fakeFetch({}).fetch)
    const exchange = newExchange('issuance')

    await expect(
      recorder.record(exchange, () => recorder.step('offer', () => recorder.fetch(`${ISSUER}/.well-known/x`))),
    ).rejects.toThrow(/fetch failed/)

    const [step] = exchange.steps
    expect(step).toMatchObject({
      name: 'offer',
      error: { name: 'TypeError', message: expect.stringMatching(/fetch failed/) },
    })
    expect(step?.finishedAt).toBeDefined()
    expect(step?.messages[0]).toMatchObject({
      request: { method: 'GET', url: `${ISSUER}/.well-known/x` },
      error: { message: expect.stringMatching(/fetch failed/) },
    })
    expect(step?.messages[0]?.response).toBeUndefined()
  })

  it('groups requests by step, merges a repeated step and puts the rest in other', async () => {
    const { fetch } = fakeFetch({ [`${ISSUER}/a`]: () => new Response('ok') })
    const recorder = createExchangeRecorder(fetch)
    const exchange = newExchange('issuance')
    const get = () => recorder.fetch(`${ISSUER}/a`)

    await recorder.record(exchange, async () => {
      await recorder.step('offer', get)
      await recorder.step('authorization', get)
      await recorder.step('authorization', get)
      await get()
      await recorder.step('issuance', async () => undefined)
    })
    await get()

    expect(exchange.steps.map((step) => [step.name, step.messages.length])).toEqual([
      ['offer', 1],
      ['authorization', 2],
      ['other', 1],
      ['issuance', 0],
    ])
    expect(exchange.steps.every((step) => step.finishedAt !== undefined)).toBe(true)
  })

  it('reports findings into the running exchange, in the step that runs unless they name one', async () => {
    const recorder = createExchangeRecorder(fakeFetch({}).fetch)
    const exchange = newExchange('issuance')
    const finding = { code: 'issuance.x', severity: 'info', message: 'x', area: 'issuance' } as const

    expect(exchange.findings).toEqual([])
    await recorder.record(exchange, async () => {
      recorder.report(finding)
      await recorder.step('storage', async () => {
        expect(recorder.report(finding, { ...finding, step: 'notification' })).toEqual([
          { ...finding, step: 'storage' },
          { ...finding, step: 'notification' },
        ])
      })
    })
    // Outside an exchange nothing is kept.
    expect(recorder.report(finding)).toEqual([finding])

    expect(exchange.findings).toEqual([finding, { ...finding, step: 'storage' }, { ...finding, step: 'notification' }])
  })

  it('runs exchanges one at a time so their messages never mix', async () => {
    const order: string[] = []
    const { fetch } = fakeFetch({
      [`${ISSUER}/slow`]: () => new Promise((resolve) => setTimeout(() => resolve(new Response('slow')), 20)),
      [`${ISSUER}/fast`]: () => new Response('fast'),
    })
    const recorder = createExchangeRecorder(fetch)
    const first = newExchange('issuance')
    const second = newExchange('issuance')

    const failing = recorder.record(first, async () => {
      order.push('first starts')
      await recorder.step('issuance', () => recorder.fetch(`${ISSUER}/slow`))
      order.push('first ends')
      throw new Error('first fails')
    })
    const succeeding = recorder.record(second, async () => {
      order.push('second starts')
      await recorder.step('issuance', () => recorder.fetch(`${ISSUER}/fast`))
    })

    await expect(failing).rejects.toThrow('first fails')
    await succeeding
    expect(order).toEqual(['first starts', 'first ends', 'second starts'])
    expect(first.steps[0]?.messages.map((message) => message.request.url)).toEqual([`${ISSUER}/slow`])
    expect(second.steps[0]?.messages.map((message) => message.request.url)).toEqual([`${ISSUER}/fast`])
  })

  it('settles an exchange with the error core threw, as plain JSON', () => {
    const exchange = newExchange('issuance')

    settle(exchange, new IssuanceError('Token request failed', { error: 'invalid_grant' }))

    expect(exchange).toMatchObject({
      status: 'failed',
      error: { name: 'IssuanceError', message: 'Token request failed', detail: { error: 'invalid_grant' } },
    })
    expect(exchange.finishedAt).toBeDefined()
    expect(toExchangeError('boom')).toEqual({ name: 'Error', message: 'boom' })
  })
})
