import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import {
  buildPresentationChoice,
  type Finding,
  NoMatchingCredentialError,
  PresentationError,
  PresentationRequestError,
  type ResolvedPresentationRequest,
  type WalletOptions,
} from '../src/index.js'
import { FakeFederation, FEDERATION_NOW, fakeEntity } from './support/fake-federation.js'
import { FAKE_ISSUER } from './support/fake-issuer.js'
import { FAKE_MDOC_PID_QUERY, FAKE_SD_JWT_PID_QUERY, type FakeRequestOptions } from './support/fake-verifier.js'
import { PresentationWallet, sdJwtPresentation } from './support/presentation-wallet.js'
import { PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * DCQL beyond one credential per query (OpenID4VP 1.0 §6): `multiple`, the options of `credential_sets`, `claim_sets`,
 * `values` that must not leak, `trusted_authorities` Credo does not match, requests by `scope`, and a query Credo
 * refuses outright. Against the FakeVerifier, with credentials from a FakeIssuer.
 */

// Each test opens a wallet and a verifier of its own and receives its credentials, which takes seconds under load.
vi.setConfig({ testTimeout: 30_000 })

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

let current: PresentationWallet | undefined
afterEach(async () => {
  vi.useRealTimers()
  await current?.close()
  current = undefined
})

async function open(
  options: Omit<WalletOptions, 'platform'> = {},
  fetch?: Parameters<typeof PresentationWallet.create>[2],
) {
  current = await PresentationWallet.create(testIssuer, options, fetch)
  return current
}

async function resolve(holder: PresentationWallet, options: FakeRequestOptions & { scopes?: Record<string, unknown> }) {
  const { uri, payload } = await holder.request(options)
  const request = await holder.wallet.presentation.resolveRequest(uri, {
    ...(options.scopes && { scopes: options.scopes }),
  })
  return { uri, payload, request }
}

// What the verifier received for a query: the presentations of its vp_token.
const sent = (holder: PresentationWallet, queryId: string): unknown[] =>
  (holder.verifier.responses[0]?.payload.vp_token as Record<string, unknown[]> | undefined)?.[queryId] ?? []

const codes = (findings: readonly Finding[]) => findings.map(({ code }) => code)

const sdJwtQuery = (extra: Record<string, unknown> = {}) => ({
  id: 'pid',
  format: 'dc+sd-jwt',
  meta: { vct_values: [PID_VCT] },
  claims: [{ path: ['given_name'] }],
  ...extra,
})

describe('multiple (OpenID4VP 1.0 §6.1)', () => {
  it('presents every credential chosen for a query with multiple: true, each with its key binding', async () => {
    const holder = await open()
    const first = await holder.receive('pid-sd-jwt')
    holder.sdJwtClaims = { given_name: 'Grace', family_name: 'Hopper' }
    const second = await holder.receive('pid-sd-jwt')
    const { request, payload } = await resolve(holder, {
      dcqlQuery: { credentials: [sdJwtQuery({ multiple: true })] },
    })
    expect(request.queries[0]?.multiple).toBe(true)
    expect(request.matches.pid?.map(({ credentialId }) => credentialId)).toEqual([second.id, first.id])

    const choice = buildPresentationChoice(request, { credentials: { pid: [first.id, second.id] } })
    expect(choice.credentials.pid?.credentialId).toBe(first.id)
    expect(choice.additional?.pid?.map(({ credentialId }) => credentialId)).toEqual([second.id])
    const result = await holder.wallet.presentation.present(request, { choice })

    expect(result.presentedCredentialIds).toEqual([first.id, second.id])
    expect(result.choice.additional?.pid).toHaveLength(1)
    const presentations = sent(holder, 'pid')
    expect(presentations).toHaveLength(2)
    expect(presentations.map((presentation) => sdJwtPresentation(presentation).disclosed)).toEqual([
      ['given_name'],
      ['given_name'],
    ])
    // Each its own credential: the issuer-signed JWTs differ.
    expect(new Set(presentations.map((presentation) => String(presentation).split('~')[0])).size).toBe(2)
    for (const presentation of presentations) {
      expect(sdJwtPresentation(presentation).kbJwt.nonce).toBe(payload.nonce)
    }
    const [exchange] = await holder.wallet.exchanges.list({ kind: 'verification' })
    expect(exchange?.credentialIds).toEqual([first.id, second.id])
    expect(exchange?.verification?.presentation?.vpToken?.pid).toHaveLength(2)
  })

  it('refuses several credentials for a query without multiple, and one given twice', async () => {
    const holder = await open()
    const first = await holder.receive('pid-sd-jwt')
    const second = await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery: { credentials: [sdJwtQuery()] } })

    expect(() => buildPresentationChoice(request, { credentials: { pid: [first.id, second.id] } })).toThrow(
      /does not allow multiple credentials/,
    )
    const twice = {
      credentials: { pid: { credentialId: first.id } },
      additional: { pid: [{ credentialId: second.id }] },
    }
    await expect(holder.wallet.presentation.present(request, { choice: twice })).rejects.toThrow(
      /does not allow multiple credentials/,
    )
    expect(holder.verifier.responses).toEqual([])

    const { request: multiple } = await resolve(holder, {
      dcqlQuery: { credentials: [sdJwtQuery({ multiple: true })] },
    })
    expect(() => buildPresentationChoice(multiple, { credentials: { pid: [first.id, first.id] } })).toThrow(
      /given twice/,
    )
    await expect(
      holder.wallet.presentation.present(multiple, {
        choice: { credentials: { pid: { credentialId: first.id } }, additional: { pid: [{ credentialId: first.id }] } },
      }),
    ).rejects.toBeInstanceOf(PresentationError)
  })
})

describe('credential_sets (OpenID4VP 1.0 §6.2, §6.4.2)', () => {
  const dcqlQuery = {
    credentials: [
      ...FAKE_SD_JWT_PID_QUERY.credentials,
      ...FAKE_MDOC_PID_QUERY.credentials,
      { id: 'diploma', format: 'dc+sd-jwt', meta: { vct_values: ['urn:example:diploma'] } },
    ],
    credential_sets: [
      { options: [['diploma'], ['pid-sd-jwt'], ['pid-mdoc']] },
      { options: [['pid-mdoc']], required: false },
    ],
  }

  it('says which options can be answered, and answers the first satisfiable one of each required set by default', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    await holder.receive('pid-mdoc')
    const { request } = await resolve(holder, { dcqlQuery })

    expect(request.credentialSets).toEqual([
      { options: [['diploma'], ['pid-sd-jwt'], ['pid-mdoc']], required: true, satisfiable: [false, true, true] },
      { options: [['pid-mdoc']], required: false, satisfiable: [true] },
    ])
    expect(Object.keys(buildPresentationChoice(request).credentials)).toEqual(['pid-sd-jwt'])
  })

  it('answers the option the user picks, and the optional set when asked', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    await holder.receive('pid-mdoc')
    const { request } = await resolve(holder, { dcqlQuery })

    const choice = buildPresentationChoice(request, { credentialSets: { 0: 2, 1: 0 } })
    expect(Object.keys(choice.credentials)).toEqual(['pid-mdoc'])
    const result = await holder.wallet.presentation.present(request, { choice })
    expect(Object.keys(result.choice.credentials)).toEqual(['pid-mdoc'])
    expect(Object.keys(holder.verifier.responses[0]?.payload.vp_token as object)).toEqual(['pid-mdoc'])

    // Naming a query of an optional set includes it; leaving it out is the default.
    const both = buildPresentationChoice(request, {
      credentialSets: { 0: 1 },
      disclose: { 'pid-mdoc': [[PID_DOCTYPE, 'given_name']] },
    })
    expect(Object.keys(both.credentials).sort()).toEqual(['pid-mdoc', 'pid-sd-jwt'])
    expect(Object.keys(buildPresentationChoice(request, { credentialSets: { 0: 1, 1: null } }).credentials)).toEqual([
      'pid-sd-jwt',
    ])
  })

  it('refuses an option it cannot answer, leaving a required set out, and a set or option that does not exist', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery })

    expect(() => buildPresentationChoice(request, { credentialSets: { 0: 0 } })).toThrow(/no credential for diploma/)
    expect(() => buildPresentationChoice(request, { credentialSets: { 0: null } })).toThrow(/is required/)
    expect(() => buildPresentationChoice(request, { credentialSets: { 0: 7 } })).toThrow(/has no option 7/)
    expect(() => buildPresentationChoice(request, { credentialSets: { 5: 0 } })).toThrow(/no credential set 5/)
    expect(() => buildPresentationChoice(request, { credentialSets: { 1: 0 } })).toThrow(/pid-mdoc/)
  })

  it('fails with NoMatchingCredentialError when no option of a required set can be answered', async () => {
    const holder = await open()
    const { request } = await resolve(holder, { dcqlQuery })
    expect(() => buildPresentationChoice(request)).toThrow(NoMatchingCredentialError)
  })
})

describe('claim_sets (OpenID4VP 1.0 §6.4.1)', () => {
  const dcqlQuery = {
    credentials: [
      {
        id: 'pid',
        format: 'dc+sd-jwt',
        meta: { vct_values: [PID_VCT] },
        claims: [
          { id: 'given', path: ['given_name'] },
          { id: 'nickname', path: ['nickname'] },
          { id: 'family', path: ['family_name'] },
          { id: 'birth', path: ['birthdate'] },
        ],
        claim_sets: [['nickname'], ['given', 'family'], ['given', 'birth']],
      },
    ],
  }

  it('lists the claim sets each candidate satisfies in the verifier order, and discloses the one picked', async () => {
    const holder = await open()
    const credential = await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery })

    const [candidate] = request.matches.pid ?? []
    expect(candidate?.claimSets?.map(({ index, claimIds }) => [index, claimIds])).toEqual([
      [1, ['given', 'family']],
      [2, ['given', 'birth']],
    ])
    expect(candidate?.disclosedPaths).toEqual(candidate?.claimSets?.[0]?.disclosedPaths)

    expect(() => buildPresentationChoice(request, { claimSets: { pid: 0 } })).toThrow(/does not satisfy claim set 0/)
    expect(() => buildPresentationChoice(request, { claimSets: { pid: 9 } })).toThrow(/has no claim set 9/)
    const choice = buildPresentationChoice(request, { claimSets: { pid: 2 } })
    await holder.wallet.presentation.present(request, { choice })
    const presentation = sent(holder, 'pid')[0]
    expect(sdJwtPresentation(presentation).disclosed.sort()).toEqual(['birthdate', 'given_name'])
    expect(credential.id).toBe(choice.credentials.pid?.credentialId)
  })

  it('discloses the first satisfiable claim set by default', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery })
    await holder.wallet.presentation.present(request)
    const presentation = sent(holder, 'pid')[0]
    expect(sdJwtPresentation(presentation).disclosed.sort()).toEqual(['family_name', 'given_name'])
  })
})

describe('values (OpenID4VP 1.0 §6.3, §15.4.1)', () => {
  const withValue = (value: string) => ({
    credentials: [sdJwtQuery({ claims: [{ path: ['given_name'], values: [value] }] })],
  })

  it('reports a query that asks for values, as a fact', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery: withValue('Ada') })
    expect(request.findings).toContainEqual(
      expect.objectContaining({
        code: 'vp.dcql.values_requested',
        severity: 'info',
        spec: 'OpenID4VP 1.0 §6.3, §15.4.1',
        step: 'request',
        area: 'presentation',
      }),
    )
    expect(request.matches.pid).toHaveLength(1)
  })

  it.each(['direct_post', 'direct_post.jwt'] as const)(
    'answers a value that does not match as it answers a decline, by %s',
    async (responseMode) => {
      const holder = await open()
      await holder.receive('pid-sd-jwt')
      const declined = await resolve(holder, { dcqlQuery: withValue('Ada'), responseMode })
      await holder.wallet.presentation.decline(declined.request)
      const mismatched = await resolve(holder, { dcqlQuery: withValue('Grace'), responseMode })
      expect(mismatched.request.matches.pid).toEqual([])

      const error = await holder.wallet.presentation
        .present(mismatched.request, { notifyVerifier: true })
        .catch((caught: unknown) => caught)
      expect(error).toBeInstanceOf(NoMatchingCredentialError)
      expect((error as NoMatchingCredentialError).sentErrorResponse).toEqual({
        error: 'access_denied',
        verifierResponse: { status: 200, body: {} },
      })
      const [decline, noMatch] = holder.verifier.responses
      const shape = (sent: typeof decline, state: unknown) => ({
        keys: Object.keys(sent?.form ?? {}).sort(),
        payload: { ...sent?.payload, state: sent?.payload.state === state ? 'state' : 'other' },
        encrypted: sent?.encrypted,
      })
      expect(shape(noMatch, mismatched.payload.state)).toEqual(shape(decline, declined.payload.state))
      expect(noMatch?.payload).toEqual({ error: 'access_denied', state: mismatched.payload.state })
    },
  )
})

describe('trusted_authorities (OpenID4VP 1.0 §6.1.1, §15.10)', () => {
  const authority = (type: string, values: string[]) => ({
    credentials: [sdJwtQuery({ trusted_authorities: [{ type, values }] })],
  })

  it('keeps a candidate an etsi_tl authority might accept, reported as not checked', async () => {
    const holder = await open()
    const credential = await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery: authority('etsi_tl', ['https://tl.example/list.xml']) })
    expect(request.matches.pid?.map(({ credentialId }) => credentialId)).toEqual([credential.id])
    expect(request.findings).toContainEqual(
      expect.objectContaining({
        code: 'vp.dcql.trusted_authority_not_checked',
        severity: 'warning',
        spec: 'OpenID4VP 1.0 §6.1.1',
        message: expect.stringContaining('ETSI trusted list'),
      }),
    )
    // Never fetched: a URL of trusted_authorities is the verifier's, not one to follow.
    expect(holder.verifier.requests.map(({ url }) => url)).not.toContain('https://tl.example/list.xml')
  })

  it('reports an openid_federation authority as not checked when the wallet has no trust anchor', async () => {
    const holder = await open()
    await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { dcqlQuery: authority('openid_federation', ['https://ta.example']) })
    expect(request.matches.pid).toHaveLength(1)
    expect(request.findings).toContainEqual(
      expect.objectContaining({
        code: 'vp.dcql.trusted_authority_not_checked',
        message: expect.stringContaining('no federation trust anchor'),
      }),
    )
  })

  describe('through the federation resolver', () => {
    async function federated() {
      const federation = new FakeFederation()
      const anchor = await fakeEntity('https://anchor.medusa.test')
      const intermediate = await fakeEntity('https://intermediate.medusa.test')
      const issuer = await fakeEntity(FAKE_ISSUER)
      federation.configuration(anchor)
      federation.configuration(intermediate, [anchor])
      federation.subordinate(anchor, intermediate)
      federation.configuration(issuer, [intermediate])
      federation.subordinate(intermediate, issuer)
      const holder = await open(
        { federationTrustAnchors: [{ entityId: anchor.id, jwks: { keys: [anchor.jwk] } }] },
        (next) => async (input, init) => {
          const url = input instanceof Request ? input.url : String(input)
          return federation.routes.has(url) ? federation.fetch(input, init) : next(input, init)
        },
      )
      const credential = await holder.receive('pid-sd-jwt')
      // The federation's statements are issued around FEDERATION_NOW.
      vi.useFakeTimers({ toFake: ['Date'], now: FEDERATION_NOW * 1000 })
      return { holder, credential, federation, anchor, intermediate }
    }

    it('matches a credential whose issuer chains to an anchor through an entity of the authority', async () => {
      const { holder, credential, intermediate } = await federated()
      const { request } = await resolve(holder, {
        dcqlQuery: authority('openid_federation', ['https://elsewhere.example', intermediate.id]),
      })
      expect(request.matches.pid?.map(({ credentialId }) => credentialId)).toEqual([credential.id])
      expect(request.findings).toContainEqual(
        expect.objectContaining({
          code: 'vp.dcql.trusted_authority',
          severity: 'info',
          message: expect.stringContaining(`passes through ${intermediate.id}`),
        }),
      )
      await holder.wallet.presentation.present(request)
      expect(holder.verifier.responses).toHaveLength(1)
    })

    it('does not match one whose chain passes through none of them, and fetches no URL of the authority', async () => {
      const { holder, federation } = await federated()
      const { request } = await resolve(holder, {
        dcqlQuery: authority('openid_federation', ['https://other-federation.example']),
      })
      expect(request.matches.pid).toEqual([])
      expect(request.unmatched[0]?.reasons.join()).toMatch(/not issued under a trusted authority/)
      expect(codes(request.findings)).toContain('vp.dcql.trusted_authority')
      expect(federation.requested.some((url) => url.startsWith('https://other-federation.example'))).toBe(false)
    })
  })
})

describe('scope (OpenID4VP 1.0 §5.5)', () => {
  const scopeRequest = { dcqlQuery: FAKE_SD_JWT_PID_QUERY, parameters: { dcql_query: undefined, scope: 'pid' } }

  it('answers the DCQL query the settings map the scope to', async () => {
    const holder = await open()
    const credential = await holder.receive('pid-sd-jwt')
    const { request } = await resolve(holder, { ...scopeRequest, scopes: { pid: FAKE_SD_JWT_PID_QUERY } })

    expect(request.scope).toBe('pid')
    expect(request.queries.map(({ id }) => id)).toEqual(['pid-sd-jwt'])
    expect(request.raw.scope).toBe('pid')
    expect(request.raw.dcql_query).toBeUndefined()
    expect(codes(request.findings)).toContain('vp.request.scope_mapped')
    const result = await holder.wallet.presentation.present(request)
    expect(result.presentedCredentialIds).toEqual([credential.id])
    expect(Object.keys(holder.verifier.responses[0]?.payload.vp_token as object)).toEqual(['pid-sd-jwt'])
  })

  it('refuses a scope the settings do not map, or map to no valid query, as invalid_scope', async () => {
    const holder = await open()
    for (const scopes of [undefined, { other: FAKE_SD_JWT_PID_QUERY }, { pid: { credentials: 'nope' } }]) {
      const error = await resolve(holder, { ...scopeRequest, ...(scopes && { scopes }) }).catch(
        (caught: unknown) => caught,
      )
      expect(error).toBeInstanceOf(PresentationRequestError)
      expect((error as PresentationRequestError).errorCode).toBe('invalid_scope')
    }
  })
})

describe('a query Credo refuses outright', () => {
  it('reports doctype_value given as an array as an error finding citing Appendix B.2.3', async () => {
    const holder = await open()
    await holder.receive('pid-mdoc')
    const { uri } = await holder.request({
      dcqlQuery: {
        credentials: [
          {
            id: 'mdoc',
            format: 'mso_mdoc',
            meta: { doctype_value: [PID_DOCTYPE] },
            claims: [{ path: [PID_DOCTYPE, 'given_name'] }],
          },
        ],
      },
    })
    const error = (await holder.wallet.presentation
      .resolveRequest(uri)
      .catch((caught: unknown) => caught)) as PresentationRequestError

    expect(error).toBeInstanceOf(PresentationRequestError)
    expect(error.errorCode).toBe('invalid_request')
    expect(error.message).toMatch(/OpenID4VP 1.0 Appendix B.2.3.*doctype_value as an array/)
    const exchange = await holder.wallet.exchanges.get(error.exchangeId ?? '')
    expect(exchange?.findings).toContainEqual({
      code: 'vp.dcql.doctype_value_not_string',
      severity: 'error',
      message: expect.stringContaining('["eu.europa.ec.eudi.pid.1"]'),
      spec: 'OpenID4VP 1.0 Appendix B.2.3',
      step: 'request',
      area: 'presentation',
    })
  })
})

// The choice builder over a request built by hand, as a frontend's tests build one.
describe('buildPresentationChoice', () => {
  const request = {
    queries: [
      { id: 'a', format: 'dc+sd-jwt', multiple: false, requireCryptographicHolderBinding: true, required: true },
    ],
    matches: { a: [{ credentialId: 'one', disclosedPaths: [['x']] }] },
    unmatched: [],
  } as unknown as ResolvedPresentationRequest

  it('fills in the defaults, and refuses a query or credential the request does not have', () => {
    expect(buildPresentationChoice(request)).toEqual({
      credentials: { a: { credentialId: 'one', disclosedPaths: [['x']] } },
    })
    expect(buildPresentationChoice(request, { disclose: { a: [['y']] } }).credentials.a?.disclosedPaths).toEqual([
      ['y'],
    ])
    expect(() => buildPresentationChoice(request, { credentials: { b: ['one'] } })).toThrow(/no query b/)
    expect(() => buildPresentationChoice(request, { credentials: { a: ['two'] } })).toThrow(/does not satisfy/)
    expect(() => buildPresentationChoice(request, { credentialSets: { 0: 0 } })).toThrow(/no credential_sets/)
  })
})
