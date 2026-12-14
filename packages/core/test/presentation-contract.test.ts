import { describe, expect, it } from 'vitest'
import { toExchangeError } from '../src/exchanges/recorder.js'
import {
  defaultPresentationChoice,
  describeVerifierTrust,
  MedusaError,
  NoMatchingCredentialError,
  PRESENTATION_ERROR_CODES,
  PresentationError,
  type PresentationQuery,
  PresentationRequestError,
  type ResolvedPresentationRequest,
} from '../src/index.js'

/** A query for `format`, required unless said otherwise. */
function query(id: string, overrides: Partial<PresentationQuery> = {}): PresentationQuery {
  return {
    id,
    format: 'dc+sd-jwt',
    claims: [{ path: ['given_name'] }],
    multiple: false,
    requireCryptographicHolderBinding: true,
    required: true,
    ...overrides,
  }
}

/** A resolved request with `queries`, where `held` gives each query's candidates, newest first. */
function request(
  queries: PresentationQuery[],
  held: Record<string, string[]>,
  overrides: Partial<ResolvedPresentationRequest> = {},
): ResolvedPresentationRequest {
  return {
    verifier: {
      clientIdPrefix: 'redirect_uri',
      clientId: 'redirect_uri:https://verifier.example/response',
      trust: { status: 'unknown', reason: 'the request is not signed', checkedAt: '2026-12-11T00:00:00.000Z' },
    },
    responseMode: 'direct_post',
    responseUri: 'https://verifier.example/response',
    requestDelivery: { type: 'plain' },
    nonce: 'nonce',
    queries,
    matches: Object.fromEntries(
      queries.map(({ id }) => [
        id,
        (held[id] ?? []).map((credentialId) => ({ credentialId, disclosedPaths: [['given_name'], [credentialId]] })),
      ]),
    ),
    unmatched: queries
      .filter(({ id }) => (held[id] ?? []).length === 0)
      .map(({ id }) => ({ queryId: id, reasons: [] })),
    findings: [],
    raw: {},
    ...overrides,
  }
}

describe('presentation contract', () => {
  describe('errors', () => {
    it('PresentationRequestError carries its §8.5 code, its exchange and what the verifier was told', () => {
      const cause = new Error('signature')
      const sentErrorResponse = {
        error: 'invalid_request_object' as const,
        verifierResponse: { status: 200, body: {} },
      }
      const error = new PresentationRequestError('The Request Object does not verify', 'invalid_request_object', {
        exchangeId: 'ex-1',
        response: { error: 'not_found' },
        sentErrorResponse,
        cause,
      })

      expect(error).toBeInstanceOf(MedusaError)
      expect(error).toMatchObject({
        name: 'PresentationRequestError',
        message: 'The Request Object does not verify',
        errorCode: 'invalid_request_object',
        exchangeId: 'ex-1',
        response: { error: 'not_found' },
        sentErrorResponse,
        cause,
      })
      expect(new PresentationRequestError('bad', 'invalid_request')).toMatchObject({
        exchangeId: undefined,
        response: undefined,
        sentErrorResponse: undefined,
      })
    })

    it('PresentationError carries the verifier answer, and the code of a failure before anything was sent', () => {
      const refused = new PresentationError(
        'The verifier refused the presentation',
        { status: 400, body: { error: 'invalid_presentation' } },
        { exchangeId: 'ex-2' },
      )
      const unsigned = new PresentationError('transaction_data on an mdoc', undefined, {
        errorCode: 'invalid_transaction_data',
      })

      expect(refused).toBeInstanceOf(MedusaError)
      expect(refused).toMatchObject({
        name: 'PresentationError',
        response: { status: 400, body: { error: 'invalid_presentation' } },
        exchangeId: 'ex-2',
        errorCode: undefined,
      })
      expect(unsigned).toMatchObject({ response: undefined, errorCode: 'invalid_transaction_data' })
    })

    it('NoMatchingCredentialError names the unmatched queries, access_denied by default', () => {
      const one = new NoMatchingCredentialError(['pid'], { exchangeId: 'ex-3' })
      const two = new NoMatchingCredentialError(['pid', 'mdl'], { errorCode: 'vp_formats_not_supported' })

      expect(one).toBeInstanceOf(MedusaError)
      expect(one).toMatchObject({
        name: 'NoMatchingCredentialError',
        message: 'No credential in the wallet satisfies the query pid',
        queryIds: ['pid'],
        errorCode: 'access_denied',
        exchangeId: 'ex-3',
      })
      expect(two.message).toBe('No credential in the wallet satisfies the queries pid, mdl')
      expect(two.errorCode).toBe('vp_formats_not_supported')
    })

    it('an exchange settled by a presentation error keeps the response as its detail and the error code as its code', () => {
      const response = { status: 400, body: { error: 'invalid_presentation', errors: ['nonce'] } }

      expect(toExchangeError(new PresentationError('refused', response))).toEqual({
        name: 'PresentationError',
        message: 'refused',
        detail: response,
        code: 'invalid_presentation',
      })
      expect(
        toExchangeError(new PresentationError('no', undefined, { errorCode: 'invalid_transaction_data' })),
      ).toEqual({ name: 'PresentationError', message: 'no', code: 'invalid_transaction_data' })
      expect(toExchangeError(new PresentationError('bad choice', undefined))).toEqual({
        name: 'PresentationError',
        message: 'bad choice',
      })
      expect(toExchangeError(new PresentationRequestError('gone', 'invalid_request', { response: 'gone' }))).toEqual({
        name: 'PresentationRequestError',
        message: 'gone',
        detail: 'gone',
        code: 'invalid_request',
      })
      expect(toExchangeError(new NoMatchingCredentialError(['pid']))).toEqual({
        name: 'NoMatchingCredentialError',
        message: 'No credential in the wallet satisfies the query pid',
        code: 'access_denied',
      })
    })

    it('lists the nine OpenID4VP 1.0 §8.5 error codes', () => {
      expect(PRESENTATION_ERROR_CODES).toEqual([
        'invalid_request',
        'invalid_request_object',
        'invalid_client',
        'access_denied',
        'vp_formats_not_supported',
        'invalid_request_uri_method',
        'invalid_transaction_data',
        'invalid_scope',
        'unsupported_response_type',
      ])
    })
  })

  describe('verifier trust', () => {
    it('describes each outcome in one line', () => {
      const checkedAt = '2026-12-11T00:00:00.000Z'

      expect(describeVerifierTrust({ status: 'trusted', anchor: 'CN=Root', checkedAt })).toBe('trusted via CN=Root')
      expect(describeVerifierTrust({ status: 'unknown', reason: 'the request is not signed', checkedAt })).toBe(
        'not trusted: the request is not signed',
      )
      expect(describeVerifierTrust({ status: 'unknown', reason: 'HTTP 503', unreachable: true, checkedAt })).toBe(
        'unknown, unreachable: HTTP 503',
      )
      expect(describeVerifierTrust({ status: 'invalid', reason: 'CN=Leaf expired', checkedAt })).toBe(
        'invalid: CN=Leaf expired',
      )
    })
  })

  describe('default choice', () => {
    it('presents the first candidate of every query with its minimum disclosure', () => {
      const resolved = request([query('pid'), query('mdl', { format: 'mso_mdoc' })], {
        pid: ['new-pid', 'old-pid'],
        mdl: ['mdl-1'],
      })

      expect(defaultPresentationChoice(resolved)).toEqual({
        credentials: {
          pid: { credentialId: 'new-pid', disclosedPaths: [['given_name'], ['new-pid']] },
          mdl: { credentialId: 'mdl-1', disclosedPaths: [['given_name'], ['mdl-1']] },
        },
      })
    })

    it('fails with every unmatched query when the request has no credential sets', () => {
      const resolved = request([query('pid'), query('mdl'), query('age')], { mdl: ['mdl-1'] })

      expect(() => defaultPresentationChoice(resolved)).toThrow(
        expect.objectContaining({
          name: 'NoMatchingCredentialError',
          queryIds: ['pid', 'age'],
          errorCode: 'access_denied',
        }),
      )
    })

    it('answers the first answerable option of each required credential set, and no optional set', () => {
      const resolved = request(
        [query('pid-sd-jwt'), query('pid-mdoc', { format: 'mso_mdoc' }), query('loyalty', { required: false })],
        { 'pid-mdoc': ['mdoc-1'], loyalty: ['card-1'] },
        {
          credentialSets: [
            { options: [['pid-sd-jwt'], ['pid-mdoc']], required: true },
            { options: [['loyalty']], required: false },
          ],
        },
      )

      expect(defaultPresentationChoice(resolved)).toEqual({
        credentials: { 'pid-mdoc': { credentialId: 'mdoc-1', disclosedPaths: [['given_name'], ['mdoc-1']] } },
      })
    })

    it('fails with the unmatched queries of a required set none of whose options can be answered', () => {
      const resolved = request(
        [query('a'), query('b'), query('c')],
        { b: ['b-1'] },
        { credentialSets: [{ options: [['a', 'b'], ['c']], required: true }] },
      )

      expect(() => defaultPresentationChoice(resolved)).toThrow(expect.objectContaining({ queryIds: ['a', 'c'] }))
    })

    it('answers vp_formats_not_supported when the request asks for no format medusa presents', () => {
      const resolved = request([query('diploma', { format: 'jwt_vc_json' })], {})

      expect(() => defaultPresentationChoice(resolved)).toThrow(
        expect.objectContaining({ queryIds: ['diploma'], errorCode: 'vp_formats_not_supported' }),
      )
    })

    it('is empty for a request that needs nothing', () => {
      const resolved = request(
        [query('loyalty', { required: false })],
        {},
        {
          credentialSets: [{ options: [['loyalty']], required: false }],
        },
      )

      expect(defaultPresentationChoice(resolved)).toEqual({ credentials: {} })
    })
  })
})
