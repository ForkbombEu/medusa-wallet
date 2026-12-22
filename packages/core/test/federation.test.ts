import { mkdtemp, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { trustAnchors } from '../src/federation/anchors.js'
import { type ChainResolution, type EntityStatement, resolveTrustChain } from '../src/federation/chain.js'
import { compareMetadata } from '../src/federation/issuer-trust.js'
import { decodeJws, verifyJws } from '../src/federation/jws.js'
import {
  describeIssuerTrust,
  type FederationJwk,
  type FederationTrustAnchor,
  type Finding,
  fetchTrustAnchor,
  type IssuerTrust,
  jwkThumbprint,
  openWallet,
  StrictModeError,
  TrustAnchorError,
  trustAnchorProblem,
  type Wallet,
} from '../src/index.js'
import {
  type FakeEntity,
  FakeFederation,
  FEDERATION_NOW,
  fakeEntity,
  signStatement,
} from './support/fake-federation.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { TestIssuer } from './support/test-issuer.js'

// The findings of the flow itself, without the issuer assessment's (step `offer`), which a well-formed fake issuer
// leaves too: the HAIP checks it does not meet.
const beyondAssessment = (findings: readonly Finding[] | undefined) =>
  findings?.filter((finding) => finding.step !== 'offer')

// The anchor the frontends default to (`@medusa-wallet/config`), the Credimi test federation: core knows none.
const defaults = createRequire(import.meta.url)('@medusa-wallet/config/defaults.json') as {
  federation: { trustAnchors: FederationTrustAnchor[] }
}
const CREDIMI_TRUST_ANCHOR = defaults.federation.trustAnchors[0] as FederationTrustAnchor

// The Entity Configuration https://federation.credimi.io served on 2026-12-09, the source of the pinned keys.
const CREDIMI_ANCHOR_CONFIGURATION =
  'eyJhbGciOiJFUzI1NiIsInR5cCI6ImVudGl0eS1zdGF0ZW1lbnQrand0Iiwia2lkIjoiOTVKN0F5WXMzWjhpRzc2ZmI1U1dvQkFLeGxNY2tyNlFWX2ZKX1FueDlibyJ9.eyJpc3MiOiJodHRwczovL2ZlZGVyYXRpb24uY3JlZGltaS5pbyIsInN1YiI6Imh0dHBzOi8vZmVkZXJhdGlvbi5jcmVkaW1pLmlvIiwiaWF0IjoxNzk2ODIyMzA2LCJleHAiOjE3OTY5MDg3MDYsImp3a3MiOnsia2V5cyI6W3sia3R5IjoiRUMiLCJraWQiOiI5NUo3QXlZczNaOGlHNzZmYjVTV29CQUt4bE1ja3I2UVZfZkpfUW54OWJvIiwidXNlIjoic2lnIiwiYWxnIjoiRVMyNTYiLCJjcnYiOiJQLTI1NiIsIngiOiIyc2FzQUlfblVSaXVSWGVEbjZLV2lkZGJ3NTFGUDlQNGp2bzY0SzhlaGFrIiwieSI6IkQwUU4zQVE5Uk5DMWt2Mm42WlBFT0RLY2hmVWR4Ung3bFFUNjc5OUVVRGsifV19LCJtZXRhZGF0YSI6eyJmZWRlcmF0aW9uX2VudGl0eSI6eyJmZWRlcmF0aW9uX2ZldGNoX2VuZHBvaW50IjoiaHR0cHM6Ly9mZWRlcmF0aW9uLmNyZWRpbWkuaW8vZmVkZXJhdGlvbl9mZXRjaCIsImZlZGVyYXRpb25fbGlzdF9lbmRwb2ludCI6Imh0dHBzOi8vZmVkZXJhdGlvbi5jcmVkaW1pLmlvL2ZlZGVyYXRpb25fbGlzdCJ9fX0.mjTPYT7KhmsPPMxmM26NrF9s_b63L997dq3S_CxjDEuv88ewQGXTWnJH-nsqj6Gwg8IOl9H2EPbPlRBmx6ozAA'

const now = () => FEDERATION_NOW * 1000

interface Federation {
  federation: FakeFederation
  anchor: FakeEntity
  issuer: FakeEntity
  anchors: Map<string, FederationJwk[]>
  resolve(entityId?: string): Promise<ChainResolution>
}

// An issuer directly below a pinned anchor.
async function setUp(): Promise<Federation> {
  const federation = new FakeFederation()
  const anchor = await fakeEntity('https://anchor.medusa.test')
  const issuer = await fakeEntity('https://issuer.medusa.test/issuers/one')
  federation.configuration(anchor)
  federation.configuration(issuer, [anchor])
  federation.subordinate(anchor, issuer)
  const anchors = new Map([[anchor.id, [anchor.jwk]]])
  return {
    federation,
    anchor,
    issuer,
    anchors,
    resolve: (entityId = issuer.id) => resolveTrustChain(entityId, { fetch: federation.fetch, anchors, now }),
  }
}

const reasonOf = (result: ChainResolution) => ('reason' in result ? result.reason : undefined)

// What Node.js's fetch throws when the connection fails: the reason is in `cause`.
const networkError = (code: string, message: string) =>
  new TypeError('fetch failed', { cause: Object.assign(new Error(message), { code }) })

describe('trust chain resolution', () => {
  it('trusts an issuer whose chain reaches a pinned anchor, and fetches the statement about it', async () => {
    const { federation, anchor, issuer, resolve } = await setUp()

    const result = await resolve()

    expect(result).toMatchObject({ status: 'trusted', anchor: anchor.id })
    const statements = result.status === 'trusted' ? result.statements : []
    expect(statements.map(({ iss, sub }) => [iss, sub])).toEqual([
      [issuer.id, issuer.id],
      [anchor.id, issuer.id],
      [anchor.id, anchor.id],
    ])
    expect(federation.requested).toEqual([
      `${issuer.id}/.well-known/openid-federation`,
      `${anchor.id}/.well-known/openid-federation`,
      `${anchor.id}/fetch?sub=${encodeURIComponent(issuer.id)}`,
    ])
  })

  it('climbs through an intermediate', async () => {
    const { federation, anchor, issuer, anchors } = await setUp()
    const intermediate = await fakeEntity('https://intermediate.medusa.test')
    federation.configuration(issuer, [intermediate])
    federation.configuration(intermediate, [anchor])
    federation.subordinate(intermediate, issuer)
    federation.subordinate(anchor, intermediate)

    const result = await resolveTrustChain(issuer.id, { fetch: federation.fetch, anchors, now })

    expect(result).toMatchObject({ status: 'trusted', anchor: anchor.id })
    expect(result.status === 'trusted' && result.statements.map(({ iss, sub }) => `${iss} > ${sub}`)).toEqual([
      `${issuer.id} > ${issuer.id}`,
      `${intermediate.id} > ${issuer.id}`,
      `${anchor.id} > ${intermediate.id}`,
      `${anchor.id} > ${anchor.id}`,
    ])
  })

  it('trusts an anchor itself, by its pinned keys', async () => {
    const { anchor, resolve } = await setUp()
    expect(await resolve(anchor.id)).toMatchObject({ status: 'trusted', anchor: anchor.id, statements: [{}] })
  })

  it('takes the first authority hint that leads to an anchor', async () => {
    const { federation, anchor, issuer, resolve } = await setUp()
    const stranger = await fakeEntity('https://stranger.medusa.test')
    federation.configuration(stranger)
    federation.subordinate(stranger, issuer)
    federation.configuration(issuer, [stranger, anchor])

    expect(await resolve()).toMatchObject({ status: 'trusted', anchor: anchor.id })
  })

  describe('not in a known federation', () => {
    it('when the issuer publishes no Entity Configuration', async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.routes.delete(`${issuer.id}/.well-known/openid-federation`)

      const result = await resolve()

      expect(result.status).toBe('unknown')
      expect(reasonOf(result)).toBe(`${issuer.id} publishes no Entity Configuration (HTTP 404)`)
    })

    it('when its Entity Configuration names no authority_hints', async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.configuration(issuer)

      const result = await resolve()

      expect(result.status).toBe('unknown')
      expect(reasonOf(result)).toMatch(/names no authority_hints$/)
    })

    it('when the chain ends at an anchor medusa does not know', async () => {
      const { federation, issuer, resolve } = await setUp()
      const unknownAnchor = await fakeEntity('https://unknown-anchor.medusa.test')
      federation.configuration(unknownAnchor)
      federation.subordinate(unknownAnchor, issuer)
      federation.configuration(issuer, [unknownAnchor])

      const result = await resolve()

      expect(result.status).toBe('unknown')
      expect(reasonOf(result)).toBe(`the chain ends at ${unknownAnchor.id}, which is not a trusted anchor`)
    })

    it('when the anchor has no statement about the issuer', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.routes.delete(`${anchor.id}/fetch?sub=${encodeURIComponent(issuer.id)}`)

      const result = await resolve()

      expect(result.status).toBe('unknown')
      expect(reasonOf(result)).toBe(`${anchor.id} has no Subordinate Statement about ${issuer.id} (HTTP 404)`)
    })
  })

  describe('unknown, federation unreachable', () => {
    const configurationUrl = (entity: FakeEntity) => `${entity.id}/.well-known/openid-federation`
    const fetchUrl = (superior: FakeEntity, subject: FakeEntity) =>
      `${superior.id}/fetch?sub=${encodeURIComponent(subject.id)}`

    it("when the issuer's Entity Configuration fails with a network error", async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.routes.set(configurationUrl(issuer), () =>
        Promise.reject(networkError('ECONNRESET', 'read ECONNRESET')),
      )

      expect(await resolve()).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not fetch ${configurationUrl(issuer)}: fetch failed: read ECONNRESET`,
      })
    })

    it("when a superior's host does not resolve, naming the error code", async () => {
      const { federation, anchor, resolve } = await setUp()
      federation.routes.set(configurationUrl(anchor), () =>
        Promise.reject(networkError('ENOTFOUND', 'getaddrinfo failed')),
      )

      expect(await resolve()).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not fetch ${configurationUrl(anchor)}: fetch failed: ENOTFOUND getaddrinfo failed`,
      })
    })

    it('when the fetch endpoint answers HTTP 502', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.routes.set(fetchUrl(anchor, issuer), async () =>
        Response.json({ error: 'server_error' }, { status: 502, statusText: 'Bad Gateway' }),
      )

      expect(await resolve()).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not fetch ${fetchUrl(anchor, issuer)}: HTTP 502 Bad Gateway`,
      })
    })

    it.each([500, 503, 408, 429])("when a superior's Entity Configuration answers HTTP %i", async (status) => {
      const { federation, anchor, resolve } = await setUp()
      federation.routes.set(configurationUrl(anchor), async () => new Response('busy', { status }))

      expect(await resolve()).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not fetch ${configurationUrl(anchor)}: HTTP ${status}`,
      })
    })

    it('when a request times out', async () => {
      const { federation, anchor, issuer, anchors } = await setUp()
      const hanging = fetchUrl(anchor, issuer)
      const fetch = ((input: string | URL | Request, init?: RequestInit) =>
        String(input) === hanging
          ? new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason)))
          : federation.fetch(input, init)) as typeof globalThis.fetch

      const result = await resolveTrustChain(issuer.id, { fetch, anchors, now, timeoutMs: 20 })

      expect(result).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not fetch ${hanging}: no answer within 20 ms`,
      })
    })

    it('when the connection drops while the statement is read', async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.routes.set(
        configurationUrl(issuer),
        async () =>
          new Response(
            new ReadableStream({
              start: (controller) => controller.error(new TypeError('terminated')),
            }),
          ),
      )

      expect(await resolve()).toEqual({
        status: 'unknown',
        unreachable: true,
        reason: `could not read the answer of ${configurationUrl(issuer)}: terminated`,
      })
    })

    it('but a broken path through another hint is still invalid', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      const down = await fakeEntity('https://down.medusa.test')
      federation.routes.set(configurationUrl(down), async () => new Response('', { status: 503 }))
      federation.subordinate(anchor, issuer, { claims: { exp: FEDERATION_NOW - 1 } })
      federation.configuration(issuer, [down, anchor])

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/expired at/)
    })

    it('and an unexpected error is unknown, not invalid', async () => {
      const { issuer, anchors } = await setUp()
      const fetch = (async () => undefined) as unknown as typeof globalThis.fetch

      const result = await resolveTrustChain(issuer.id, { fetch, anchors, now })

      expect(result).toMatchObject({ status: 'unknown', reason: expect.stringMatching(/^trust resolution failed: /) })
      expect(result).not.toHaveProperty('unreachable')
    })
  })

  describe('HTTP 4xx', () => {
    it("on the issuer's Entity Configuration is unknown: the issuer publishes none", async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.routes.set(`${issuer.id}/.well-known/openid-federation`, async () => new Response('', { status: 403 }))

      expect(await resolve()).toEqual({
        status: 'unknown',
        reason: `${issuer.id} publishes no Entity Configuration (HTTP 403)`,
      })
    })

    it("on a superior's Entity Configuration is invalid: a superior must publish one", async () => {
      const { federation, anchor, resolve } = await setUp()
      federation.routes.delete(`${anchor.id}/.well-known/openid-federation`)

      expect(await resolve()).toEqual({
        status: 'invalid',
        reason: `authority hint ${anchor.id} publishes no Entity Configuration (HTTP 404)`,
      })
    })

    it('other than 404 from the fetch endpoint is invalid', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.routes.set(`${anchor.id}/fetch?sub=${encodeURIComponent(issuer.id)}`, async () =>
        Response.json({ error: 'invalid_request' }, { status: 400 }),
      )

      expect(await resolve()).toEqual({
        status: 'invalid',
        reason: `${anchor.id} answered HTTP 400 for its statement about ${issuer.id}`,
      })
    })
  })

  describe('chain invalid', () => {
    it('when the issuer signs with a key the anchor does not vouch for', async () => {
      const { federation, issuer, anchor, resolve } = await setUp()
      const impostor = await fakeEntity(issuer.id)
      // Self-signed by the impostor's key, which it lists: only the anchor's statement can tell.
      federation.configuration(impostor, [anchor])

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/is not signed by a key https:\/\/anchor\.medusa\.test vouches for/)
    })

    it('when a signature does not verify', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      const forger = await fakeEntity(anchor.id)
      // Claims the anchor's kid, signed by another key.
      federation.subordinate(anchor, issuer, { signer: { ...forger, kid: anchor.kid } })

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/does not verify$/)
    })

    it("when the anchor's Entity Configuration is not signed by its pinned keys", async () => {
      const { federation, issuer, anchor } = await setUp()
      const rotated = await fakeEntity(anchor.id)
      const anchors = new Map([[anchor.id, [rotated.jwk]]])

      const result = await resolveTrustChain(issuer.id, { fetch: federation.fetch, anchors, now })

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/is not signed by its pinned keys: no key with kid/)
    })

    it('when a statement has expired', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.subordinate(anchor, issuer, { claims: { exp: FEDERATION_NOW - 1 } })

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/^the statement of https:\/\/anchor\.medusa\.test about .* expired at /)
    })

    it('when a statement is about another entity', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.subordinate(anchor, issuer, { claims: { sub: 'https://other.medusa.test' } })

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/is about https:\/\/other\.medusa\.test, not /)
    })

    it('when a statement is not an entity statement', async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.configuration(issuer, [], { header: { typ: 'JWT' } })

      const result = await resolve()

      expect(result.status).toBe('invalid')
      expect(reasonOf(result)).toMatch(/a statement of typ JWT, not entity-statement\+jwt$/)
    })

    it('when a statement uses an algorithm medusa does not verify', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.subordinate(anchor, issuer, { header: { alg: 'HS256' } })

      expect(reasonOf(await resolve())).toMatch(/unsupported signature algorithm HS256$/)
    })

    it('when a statement has critical claims', async () => {
      const { federation, anchor, issuer, resolve } = await setUp()
      federation.subordinate(anchor, issuer, { claims: { crit: ['extension'] } })

      expect(reasonOf(await resolve())).toMatch(/critical claims/)
    })

    it('when the authority hints loop', async () => {
      const { federation, issuer, resolve } = await setUp()
      const looping = await fakeEntity('https://looping.medusa.test')
      federation.configuration(looping, [looping])
      federation.subordinate(looping, issuer)
      federation.subordinate(looping, looping)
      federation.configuration(issuer, [looping])

      expect(reasonOf(await resolve())).toBe('the authority_hints loop through https://looping.medusa.test')
    })

    it('when a superior is not https', async () => {
      const { federation, issuer, resolve } = await setUp()
      federation.configuration(issuer, [{ ...issuer, id: 'http://plain.medusa.test' }])

      expect(reasonOf(await resolve())).toMatch(/is not https$/)
    })
  })
})

describe('JWS verification', () => {
  it('verifies RSA signatures too', async () => {
    const { privateKey, publicKey } = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair
    const { kty = 'RSA', n, e } = await crypto.subtle.exportKey('jwk', publicKey)
    const input = `${Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'rsa' })).toString('base64url')}.${Buffer.from('{}').toString('base64url')}`
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, new TextEncoder().encode(input))
    const jws = decodeJws(`${input}.${Buffer.from(signature).toString('base64url')}`)

    await expect(verifyJws(jws, [{ kty, n, e, kid: 'rsa' }])).resolves.toBeUndefined()
    await expect(verifyJws(jws, [{ kty, n: `${n?.slice(0, -2)}AA`, e, kid: 'rsa' }])).rejects.toThrow(/does not verify/)
  })

  it('refuses a key of the wrong type or curve for the algorithm', async () => {
    const entity = await fakeEntity('https://entity.medusa.test')
    const jws = decodeJws(await signStatement(entity, {}))

    await expect(verifyJws(jws, [{ ...entity.jwk, crv: 'P-384' }])).rejects.toThrow(/is on P-384, not P-256/)
    await expect(verifyJws(jws, [{ ...entity.jwk, kty: 'RSA' }])).rejects.toThrow(/is RSA, not EC/)
  })
})

describe('trust anchors', () => {
  it('pins in the default anchor the keys that signed its Entity Configuration', async () => {
    const jws = decodeJws(CREDIMI_ANCHOR_CONFIGURATION)
    expect(jws.payload).toMatchObject({ iss: CREDIMI_TRUST_ANCHOR.entityId, sub: CREDIMI_TRUST_ANCHOR.entityId })
    expect(jws.payload.jwks).toEqual(CREDIMI_TRUST_ANCHOR.jwks)
    await expect(verifyJws(jws, CREDIMI_TRUST_ANCHOR.jwks.keys)).resolves.toBeUndefined()
    expect(trustAnchorProblem(CREDIMI_TRUST_ANCHOR)).toBeUndefined()

    const fetch = (async () => new Response(CREDIMI_ANCHOR_CONFIGURATION)) as unknown as typeof globalThis.fetch
    const anchors = new Map([[CREDIMI_TRUST_ANCHOR.entityId, CREDIMI_TRUST_ANCHOR.jwks.keys]])
    const issuedAt = (jws.payload.iat as number) * 1000
    expect(
      await resolveTrustChain(CREDIMI_TRUST_ANCHOR.entityId, { fetch, anchors, now: () => issuedAt }),
    ).toMatchObject({ status: 'trusted', anchor: CREDIMI_TRUST_ANCHOR.entityId })
  })

  it.each([
    [
      { entityId: 'https://anchor.medusa.test', jwks: { keys: [] } },
      'the JWKS of https://anchor.medusa.test has no keys',
    ],
    [{ entityId: 'anchor', jwks: CREDIMI_TRUST_ANCHOR.jwks }, 'anchor is not a URL'],
    [
      { entityId: 'http://anchor.medusa.test', jwks: CREDIMI_TRUST_ANCHOR.jwks },
      'http://anchor.medusa.test is not an https URL',
    ],
    [
      { entityId: 'https://anchor.medusa.test', jwks: { keys: [{ kty: 'EC' }] } },
      'the JWKS of https://anchor.medusa.test: key 0 has no kid',
    ],
    [
      { entityId: 'https://anchor.medusa.test', jwks: { keys: [{ kty: 'EC', kid: 'k', d: 'secret' }] } },
      'the JWKS of https://anchor.medusa.test: key k holds private key material',
    ],
    [
      { entityId: 'https://anchor.medusa.test', jwks: { keys: [{ kty: 'oct', kid: 'k' }] } },
      'the JWKS of https://anchor.medusa.test: key 0 has kty oct; use EC or RSA',
    ],
  ])('refuses %j', (anchor, problem) => {
    expect(trustAnchorProblem(anchor)).toBe(problem)
  })

  it('accepts a plain-http anchor only with allowInsecureHttp', () => {
    const anchor = { entityId: 'http://localhost:8080', jwks: CREDIMI_TRUST_ANCHOR.jwks }
    expect(trustAnchorProblem(anchor, { allowInsecureHttp: true })).toBeUndefined()
  })

  it('trusts exactly the anchors given, none built in, a later entity identifier replacing an earlier one', () => {
    const other = { entityId: CREDIMI_TRUST_ANCHOR.entityId, jwks: { keys: [{ kty: 'EC', kid: 'other' }] } }
    expect(trustAnchors([])).toEqual(new Map())
    expect(trustAnchors([CREDIMI_TRUST_ANCHOR, other])).toEqual(new Map([[other.entityId, other.jwks.keys]]))
  })
})

describe('jwkThumbprint', () => {
  it('computes RFC 7638 thumbprints: the RSA example of §3.1 and the default anchor’s kid', async () => {
    const n =
      '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
    expect(await jwkThumbprint({ kty: 'RSA', n, e: 'AQAB', alg: 'RS256', kid: '2011-04-29' })).toBe(
      'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
    )
    const [key] = CREDIMI_TRUST_ANCHOR.jwks.keys
    expect(await jwkThumbprint(key as FederationJwk)).toBe(key?.kid)
  })

  it('refuses a key type it has no thumbprint members for', async () => {
    await expect(jwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: 'x' })).rejects.toThrow(TrustAnchorError)
  })
})

describe('fetchTrustAnchor', () => {
  it('returns the keys a self-signed Entity Configuration lists, with its times', async () => {
    const federation = new FakeFederation()
    const anchor = await fakeEntity('https://anchor.medusa.test')
    federation.configuration(anchor)

    const fetched = await fetchTrustAnchor(anchor.id, { fetch: federation.fetch, now })

    expect(fetched).toEqual({
      anchor: { entityId: anchor.id, jwks: { keys: [anchor.jwk] } },
      issuedAt: new Date((FEDERATION_NOW - 60) * 1000).toISOString(),
      expiresAt: new Date((FEDERATION_NOW + 3600) * 1000).toISOString(),
    })
    expect(federation.requested).toEqual([`${anchor.id}/.well-known/openid-federation`])
  })

  it('reads the default anchor’s keys from the Entity Configuration it served', async () => {
    const fetch = (async () => new Response(CREDIMI_ANCHOR_CONFIGURATION)) as unknown as typeof globalThis.fetch
    const issuedAt = (decodeJws(CREDIMI_ANCHOR_CONFIGURATION).payload.iat as number) * 1000
    const fetched = await fetchTrustAnchor(CREDIMI_TRUST_ANCHOR.entityId, { fetch, now: () => issuedAt })
    expect(fetched.anchor).toEqual(CREDIMI_TRUST_ANCHOR)
  })

  it.each([
    ['https://nowhere.medusa.test', /publishes no Entity Configuration \(HTTP 404\)/],
    ['ftp://anchor.medusa.test', /is not an https URL/],
    ['https://anchor.medusa.test/?a=b', /has a query or fragment/],
  ])('refuses %s', async (entityId, message) => {
    const federation = new FakeFederation()
    const result = fetchTrustAnchor(entityId, { fetch: federation.fetch, now })
    await expect(result).rejects.toThrow(TrustAnchorError)
    await expect(fetchTrustAnchor(entityId, { fetch: federation.fetch, now })).rejects.toThrow(message)
  })

  it('refuses an Entity Configuration not signed by a key it lists', async () => {
    const federation = new FakeFederation()
    const anchor = await fakeEntity('https://anchor.medusa.test')
    federation.configuration(anchor, undefined, { signer: await fakeEntity(anchor.id) })
    await expect(fetchTrustAnchor(anchor.id, { fetch: federation.fetch, now })).rejects.toThrow(/no key with kid/)
  })

  it('refuses keys that cannot pin an anchor', async () => {
    const federation = new FakeFederation()
    const anchor = await fakeEntity('https://anchor.medusa.test')
    federation.configuration(anchor, undefined, {
      claims: { jwks: { keys: [anchor.jwk, { kty: 'OKP', crv: 'Ed25519', x: 'x', kid: 'ed' }] } },
    })
    await expect(fetchTrustAnchor(anchor.id, { fetch: federation.fetch, now })).rejects.toThrow(
      'the JWKS of https://anchor.medusa.test: key 1 has kty OKP; use EC or RSA',
    )
  })
})

describe('federation metadata', () => {
  const ISSUER = 'https://issuer.medusa.test'
  const ANCHOR = 'https://anchor.medusa.test'
  const statement = (payload: Record<string, unknown>, iss = ISSUER) =>
    ({ iss, sub: ISSUER, payload }) as unknown as EntityStatement
  const used = { credential_issuer: ISSUER, credential_endpoint: 'https://issuer.medusa.test/c' }

  it('matches when the chain gives every parameter used the same value, whatever it adds', () => {
    const leaf = statement({ metadata: { openid_credential_issuer: { ...used, jwks: { keys: [] } } } })
    expect(compareMetadata(used, [leaf, statement({}, ANCHOR)])).toEqual({
      metadata: { matches: true, differences: [], policy: 'none' },
    })
  })

  it('leaves out the claims of signed metadata, which no Entity Configuration repeats', () => {
    const leaf = statement({ metadata: { openid_credential_issuer: used } })
    const signed = { ...used, iss: ISSUER, sub: ISSUER, iat: 1_700_000_000, exp: 1_800_000_000 }
    expect(compareMetadata(signed, [leaf, statement({}, ANCHOR)])).toEqual({
      metadata: { matches: true, differences: [], policy: 'none' },
    })
  })

  it('lists the parameters that differ, with the superior’s metadata overriding the leaf’s', () => {
    const leaf = statement({ metadata: { openid_credential_issuer: used } })
    const superior = statement(
      { metadata: { openid_credential_issuer: { credential_endpoint: 'https://elsewhere.medusa.test/c' } } },
      ANCHOR,
    )
    expect(compareMetadata(used, [leaf, superior])).toEqual({
      metadata: { matches: false, differences: ['credential_endpoint'], policy: 'none' },
    })
  })

  it('compares with the metadata policy applied', () => {
    const leaf = statement({
      metadata: { openid_credential_issuer: { ...used, credential_endpoint: 'https://elsewhere.medusa.test/c' } },
    })
    const superior = statement(
      { metadata_policy: { openid_credential_issuer: { credential_endpoint: { value: used.credential_endpoint } } } },
      ANCHOR,
    )
    expect(compareMetadata(used, [leaf, superior])).toEqual({
      metadata: { matches: true, differences: [], policy: 'applied' },
    })
  })

  it('reports a metadata policy the metadata breaks, comparing without it', () => {
    const leaf = statement({
      metadata: { openid_credential_issuer: { ...used, credential_endpoint: 'https://elsewhere.medusa.test/c' } },
    })
    const superior = statement(
      { metadata_policy: { openid_credential_issuer: { display: { essential: true } } } },
      ANCHOR,
    )
    const { metadata, policyError } = compareMetadata(used, [leaf, superior])
    expect(metadata).toEqual({ matches: false, differences: ['credential_endpoint'], policy: 'failed' })
    expect(policyError?.message).toBe('metadata_policy on display: the parameter is essential and absent')
  })

  it('differs in everything when the chain has no credential issuer metadata', () => {
    expect(compareMetadata(used, [statement({ metadata: {} })]).metadata.differences).toEqual([
      'credential_endpoint',
      'credential_issuer',
    ])
  })
})

describe('describeIssuerTrust', () => {
  it.each([
    [{ status: 'trusted', anchor: 'https://a.test' }, 'trusted via https://a.test'],
    [{ status: 'unknown', reason: 'no hints' }, 'not in a known federation: no hints'],
    [
      { status: 'unknown', reason: 'could not fetch x: HTTP 502', unreachable: true },
      'unknown, federation unreachable: could not fetch x: HTTP 502',
    ],
    [{ status: 'invalid', reason: 'bad signature' }, 'chain invalid: bad signature'],
  ])('%j', (trust, text) => {
    expect(describeIssuerTrust(trust as IssuerTrust)).toBe(text)
  })
})

describe('issuer trust on an issuance', () => {
  let testIssuer: TestIssuer
  let dir: string
  let issuer: FakeIssuer
  let anchor: FakeEntity
  let issuerEntity: FakeEntity
  let federation: FakeFederation
  let wallet: Wallet

  beforeAll(async () => {
    testIssuer = await TestIssuer.create()
  })
  afterAll(async () => {
    await testIssuer.close()
  })

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-federation-test-'))
    issuer = new FakeIssuer()
    federation = new FakeFederation()
    anchor = await fakeEntity('https://anchor.medusa.test')
    issuerEntity = await fakeEntity(FAKE_ISSUER)
    const metadata = (await (
      issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] as () => Response
    )().json()) as Record<string, unknown>
    federation.configuration(issuerEntity, [anchor], {
      metadata: { openid_credential_issuer: { ...metadata, jwks: { keys: [issuerEntity.jwk] } } },
      // Statements issued around the real clock: the wallet checks them against it.
      claims: { iat: Math.floor(Date.now() / 1000) - 60, exp: Math.floor(Date.now() / 1000) + 3600 },
    })
    federation.subordinate(anchor, issuerEntity, {
      claims: { iat: Math.floor(Date.now() / 1000) - 60, exp: Math.floor(Date.now() / 1000) + 3600 },
    })
    federation.configuration(anchor, undefined, {
      claims: { iat: Math.floor(Date.now() / 1000) - 60, exp: Math.floor(Date.now() / 1000) + 3600 },
    })
    for (const url of federation.routes.keys()) {
      issuer.routes[url.split('?')[0] ?? ''] = (request) => federation.fetch(request.url)
    }
    issuer.routes[`${FAKE_ISSUER}/token`] = () =>
      Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
      const body = (await request.json()) as { proofs?: { jwt?: string[] } }
      const [header] = (body.proofs?.jwt?.[0] ?? '').split('.')
      const { jwk } = JSON.parse(Buffer.from(header ?? '', 'base64url').toString()) as { jwk: unknown }
      return Response.json({
        credentials: [{ credential: await testIssuer.sdJwtVc(undefined, Kms.PublicJwk.fromUnknown(jwk)) }],
      })
    }
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      federationTrustAnchors: [{ entityId: anchor.id, jwks: { keys: [anchor.jwk] } }],
    })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  const receive = async () =>
    wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code')))

  it('records the federation step and reports the issuer trusted, with matching metadata', async () => {
    const [credential] = await receive()

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.credentialIds).toEqual([credential?.id])
    expect(exchange?.steps.map((step) => step.name)).toEqual([
      'offer',
      'federation',
      'authorization',
      'issuance',
      'storage',
    ])
    expect(exchange?.steps[1]?.messages.map((message) => message.request.url)).toEqual([
      `${FAKE_ISSUER}/.well-known/openid-federation`,
      `${anchor.id}/.well-known/openid-federation`,
      `${anchor.id}/fetch?sub=${encodeURIComponent(FAKE_ISSUER)}`,
    ])
    expect(exchange?.issuerTrust).toMatchObject({
      status: 'trusted',
      anchor: anchor.id,
      chain: [
        { iss: FAKE_ISSUER, sub: FAKE_ISSUER },
        { iss: anchor.id, sub: FAKE_ISSUER },
        { iss: anchor.id, sub: anchor.id },
      ],
      metadata: { matches: true, differences: [], policy: 'none' },
    })
  })

  it('still receives from an issuer whose chain is invalid, and says why', async () => {
    const seconds = Math.floor(Date.now() / 1000)
    federation.subordinate(anchor, issuerEntity, { claims: { iat: seconds - 120, exp: seconds - 1 } })

    const credentials = await receive()

    expect(credentials).toHaveLength(1)
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(exchange?.issuerTrust).toMatchObject({ status: 'invalid', reason: expect.stringMatching(/expired at/) })
    expect(beyondAssessment(exchange?.findings)).toEqual([
      {
        code: 'trust.chain_invalid',
        severity: 'error',
        message: expect.stringMatching(/^chain invalid: .*expired at/),
        spec: 'OpenID Federation 1.0 §10.2',
        step: 'federation',
        area: 'trust',
      },
    ])
  })

  it('reports a trusted issuer as an info finding', async () => {
    await receive()

    const [exchange] = await wallet.exchanges.list()
    expect(beyondAssessment(exchange?.findings)).toEqual([
      expect.objectContaining({ code: 'trust.trusted', severity: 'info', message: `trusted via ${anchor.id}` }),
    ])
  })

  const withPolicy = (policy: Record<string, unknown>) => {
    const seconds = Math.floor(Date.now() / 1000)
    federation.subordinate(anchor, issuerEntity, {
      claims: { iat: seconds - 60, exp: seconds + 3600, metadata_policy: { openid_credential_issuer: policy } },
    })
  }
  const breakingPolicy = { display: { essential: true } }

  it('applies the federation metadata policy to the issuer metadata before comparing', async () => {
    withPolicy({ credential_endpoint: { one_of: [`${FAKE_ISSUER}/credential`] }, jwks: { essential: true } })

    await receive()

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.issuerTrust).toMatchObject({
      status: 'trusted',
      metadata: { matches: true, differences: [], policy: 'applied' },
    })
    expect(beyondAssessment(exchange?.findings)?.map(({ code, severity, spec }) => [code, severity, spec])).toEqual([
      ['trust.trusted', 'info', 'OpenID Federation 1.0 §10'],
      ['trust.metadata_policy_applied', 'info', 'OpenID Federation 1.0 §6.1.4.2'],
    ])
  })

  it('still receives from an issuer whose metadata breaks the federation metadata policy, reported as an invalid chain', async () => {
    withPolicy(breakingPolicy)

    const credentials = await receive()

    expect(credentials).toHaveLength(1)
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(exchange?.issuerTrust).toMatchObject({
      status: 'invalid',
      reason:
        "the federation's metadata policy fails: metadata_policy on display: the parameter is essential and absent",
      metadata: { matches: true, differences: [], policy: 'failed' },
    })
    expect(beyondAssessment(exchange?.findings)).toEqual([
      {
        code: 'trust.chain_invalid',
        severity: 'error',
        message: expect.stringMatching(/^chain invalid: the federation's metadata policy fails: /),
        spec: 'OpenID Federation 1.0 §6.1.4',
        step: 'federation',
        area: 'trust',
      },
    ])
  })

  it('refuses an issuer whose metadata breaks the federation metadata policy in strict mode for trust', async () => {
    await wallet.close()
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      federationTrustAnchors: [{ entityId: anchor.id, jwks: { keys: [anchor.jwk] } }],
      strict: { enabled: true, areas: ['trust'] },
    })
    withPolicy(breakingPolicy)

    const error = await receive().catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).findings).toEqual([
      expect.objectContaining({ code: 'trust.chain_invalid', spec: 'OpenID Federation 1.0 §6.1.4' }),
    ])
    expect(await wallet.credentials.list()).toEqual([])
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.steps.map((step) => step.name)).toEqual(['offer', 'federation'])
  })

  it('refuses an issuer whose chain is invalid in strict mode for trust, before any request to the issuer', async () => {
    await wallet.close()
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      federationTrustAnchors: [{ entityId: anchor.id, jwks: { keys: [anchor.jwk] } }],
      strict: { enabled: true, areas: ['trust'] },
    })
    const seconds = Math.floor(Date.now() / 1000)
    federation.subordinate(anchor, issuerEntity, { claims: { iat: seconds - 120, exp: seconds - 1 } })

    const error = await receive().catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(StrictModeError)
    expect((error as StrictModeError).findings).toEqual([expect.objectContaining({ code: 'trust.chain_invalid' })])
    expect(await wallet.credentials.list()).toEqual([])
    const [exchange] = await wallet.exchanges.list()
    expect(exchange).toMatchObject({ id: (error as StrictModeError).exchangeId, status: 'failed' })
    expect(exchange?.error?.name).toBe('StrictModeError')
    expect(exchange?.steps.map((step) => step.name)).toEqual(['offer', 'federation'])
  })

  it('still receives from an issuer whose chain is invalid when strict mode is on for other areas', async () => {
    await wallet.close()
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      federationTrustAnchors: [{ entityId: anchor.id, jwks: { keys: [anchor.jwk] } }],
      strict: { enabled: true, areas: ['status', 'issuance', 'presentation'] },
    })
    const seconds = Math.floor(Date.now() / 1000)
    federation.subordinate(anchor, issuerEntity, { claims: { iat: seconds - 120, exp: seconds - 1 } })

    expect(await receive()).toHaveLength(1)
  })

  it('still receives when the federation is unreachable, says so and keeps the failing requests in the log', async () => {
    const fetchEndpoint = `${anchor.id}/fetch`
    issuer.routes[`${anchor.id}/.well-known/openid-federation`] = () => {
      throw networkError('ECONNRESET', 'read ECONNRESET')
    }
    issuer.routes[fetchEndpoint] = () => Response.json({ error: 'server_error' }, { status: 502 })

    const credentials = await receive()

    expect(credentials).toHaveLength(1)
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(exchange?.issuerTrust).toMatchObject({
      status: 'unknown',
      unreachable: true,
      reason: `could not fetch ${anchor.id}/.well-known/openid-federation: fetch failed: read ECONNRESET`,
    })
    const federationStep = exchange?.steps.find((step) => step.name === 'federation')
    expect(federationStep?.messages.at(-1)).toMatchObject({
      request: { url: `${anchor.id}/.well-known/openid-federation` },
      error: { message: 'fetch failed: read ECONNRESET' },
    })
  })

  it('keeps the HTTP 5xx answer of the federation in the log', async () => {
    issuer.routes[`${anchor.id}/fetch`] = () => Response.json({ error: 'server_error' }, { status: 502 })

    await receive()

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.issuerTrust).toMatchObject({
      status: 'unknown',
      unreachable: true,
      reason: `could not fetch ${anchor.id}/fetch?sub=${encodeURIComponent(FAKE_ISSUER)}: HTTP 502`,
    })
    const federationStep = exchange?.steps.find((step) => step.name === 'federation')
    expect(federationStep?.messages.at(-1)?.response).toMatchObject({
      status: 502,
      body: JSON.stringify({ error: 'server_error' }),
    })
  })

  it.each([
    ['no anchors', undefined],
    ['an empty list', []],
  ])('skips the check with %s: no federation step, no request, no result', async (_, federationTrustAnchors) => {
    await wallet.close()
    wallet = await openWallet({
      platform: issuer.platform(join(dir, 'wallet.db')),
      ...(federationTrustAnchors && { federationTrustAnchors }),
    })

    await receive()

    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.steps.map((step) => step.name)).toEqual(['offer', 'authorization', 'issuance', 'storage'])
    expect(exchange?.issuerTrust).toBeUndefined()
    const urls = exchange?.steps.flatMap((step) => step.messages.map((message) => message.request.url)) ?? []
    expect(urls.filter((url) => url.includes('openid-federation') || url.includes('/fetch'))).toEqual([])
  })

  it('refuses an invalid anchor when the wallet opens', async () => {
    await expect(
      openWallet({
        platform: issuer.platform(join(dir, 'other.db')),
        federationTrustAnchors: [{ entityId: 'https://anchor.medusa.test', jwks: { keys: [] } }],
      }),
    ).rejects.toThrow('Invalid federation trust anchor: the JWKS of https://anchor.medusa.test has no keys')
  })
})
