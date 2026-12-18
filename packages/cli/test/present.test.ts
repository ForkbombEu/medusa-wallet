import {
  type DeclineOptions,
  type DeclineResult,
  type Finding,
  IssuanceError,
  NoMatchingCredentialError,
  type Presentation,
  PresentationError,
  type PresentationQuery,
  PresentationRequestError,
  type PresentationResult,
  type PresentOptions,
  type ResolvedPresentationRequest,
  type ResolveRequestOptions,
  StrictModeError,
} from '@medusa-wallet/core'
import { describe, expect, it } from 'vitest'
import {
  answerRequest,
  buildChoice,
  choiceNote,
  inspectRequest,
  type PresentFlags,
  parseAssignment,
  parseClaimPath,
  presentAction,
  requestUriPostNote,
  verifierNote,
} from '../src/commands/present.js'
import type { Io } from '../src/io.js'
import { errorLine, failureFindings, loggedExchange, presentationFailureDetail } from '../src/output.js'
import { UsageError } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

const CLIENT_ID = 'x509_hash:verifier-hash'
const MDOC_NAMESPACE = 'eu.europa.ec.eudi.pid.1'

/** A request for an SD-JWT PID (`pid`, two candidates) and an mdoc PID (`mdl`, one), each enough on its own. */
function request(overrides: Partial<ResolvedPresentationRequest> = {}): ResolvedPresentationRequest {
  return {
    verifier: {
      clientIdPrefix: 'x509_hash',
      clientId: CLIENT_ID,
      trust: { status: 'unknown', reason: 'the trust policy is presented-chain', checkedAt: '2026-12-11T12:00:00Z' },
    },
    responseMode: 'direct_post.jwt',
    responseUri: 'https://verifier.medusa.test/response',
    requestDelivery: {
      type: 'by_reference',
      requestUri: 'https://verifier.medusa.test/request',
      requestUriMethod: 'get',
    },
    nonce: 'nonce-1',
    queries: [
      {
        id: 'pid',
        format: 'dc+sd-jwt',
        claims: [{ path: ['given_name'] }],
        multiple: false,
        requireCryptographicHolderBinding: true,
        required: false,
      },
      {
        id: 'mdoc',
        format: 'mso_mdoc',
        claims: [{ path: [MDOC_NAMESPACE, 'family_name'] }],
        multiple: false,
        requireCryptographicHolderBinding: true,
        required: false,
      },
    ],
    credentialSets: [{ options: [['pid'], ['mdoc']], required: true }],
    matches: {
      pid: [
        { credentialId: 'sd-new', disclosedPaths: [['given_name']] },
        { credentialId: 'sd-old', disclosedPaths: [['given_name'], ['vct']] },
      ],
      mdoc: [{ credentialId: 'mdoc-1', disclosedPaths: [[MDOC_NAMESPACE, 'family_name']] }],
    },
    unmatched: [],
    findings: [],
    raw: {},
    ...overrides,
  }
}

/** The request without credential_sets: every query is needed. */
function withoutSets(overrides: Partial<ResolvedPresentationRequest> = {}): ResolvedPresentationRequest {
  const { credentialSets: _, ...rest } = request(overrides)
  return rest
}

const overrides = (credentials: Array<[string, string]> = [], disclose: Array<[string, string[][]]> = []) => ({
  credentials: new Map(credentials.map(([queryId, credentialId]) => [queryId, [credentialId]])),
  disclose: new Map(disclose),
})

describe('present arguments', () => {
  it('splits <query>=<value> at the first =', () => {
    expect(parseAssignment('--credential', 'pid=cred-1')).toEqual(['pid', 'cred-1'])
    expect(parseAssignment('--disclose', 'pid=["a=b"]')).toEqual(['pid', '["a=b"]'])
  })

  it.each(['pid', '=cred-1', 'pid='])('refuses %s as a usage error', (value) => {
    expect(() => parseAssignment('--credential', value)).toThrow(UsageError)
    expect(() => parseAssignment('--credential', value)).toThrow('<query>=<credential-id>')
  })

  it('reads a claim path with / between segments, digits being array positions', () => {
    expect(parseClaimPath('given_name')).toEqual(['given_name'])
    expect(parseClaimPath('address/street_address')).toEqual(['address', 'street_address'])
    expect(parseClaimPath('nationalities/0')).toEqual(['nationalities', 0])
    // An mdoc's namespace holds dots, so dots never separate.
    expect(parseClaimPath(`${MDOC_NAMESPACE}/family_name`)).toEqual([MDOC_NAMESPACE, 'family_name'])
  })

  it('reads a claim path given as a JSON array, for keys the slash form cannot spell', () => {
    expect(parseClaimPath('["a/b", "0", 1]')).toEqual(['a/b', '0', 1])
  })

  it.each([
    ['/given_name', /empty path segment/],
    ['address//street', /empty path segment/],
    ['address/', /empty path segment/],
    ['[not json', /not a JSON array/],
    ['[]', /non-empty array/],
    ['[-1]', /non-empty array/],
    ['[null]', /non-empty array/],
    ['[""]', /non-empty array/],
  ])('refuses the claim path %s as a usage error', (text, message) => {
    expect(() => parseClaimPath(text)).toThrow(UsageError)
    expect(() => parseClaimPath(text)).toThrow(message)
  })

  it('presents with the overrides the flags give, several paths per query', () => {
    expect(
      presentAction({ credential: ['pid=sd-old'], disclose: ['pid=given_name', 'pid=address/street_address'] }),
    ).toEqual({
      action: 'present',
      credentials: new Map([['pid', ['sd-old']]]),
      disclose: new Map([['pid', [['given_name'], ['address', 'street_address']]]]),
    })
    expect(presentAction({ notifyVerifier: true })).toEqual({
      action: 'present',
      credentials: new Map(),
      disclose: new Map(),
    })
  })

  it('collects several credentials for one query, and the credential and claim sets picked', () => {
    expect(
      presentAction({
        credential: ['pid=sd-new', 'pid=sd-old'],
        credentialSet: ['0=1', '1=none'],
        claimSet: ['pid=2'],
      }),
    ).toEqual({
      action: 'present',
      credentials: new Map([['pid', ['sd-new', 'sd-old']]]),
      disclose: new Map(),
      credentialSets: new Map([
        [0, 1],
        [1, null],
      ]),
      claimSets: new Map([['pid', 2]]),
    })
  })

  it('declines, with the error code and description given', () => {
    expect(presentAction({ decline: true })).toEqual({ action: 'decline' })
    expect(presentAction({ decline: true, error: 'invalid_client', errorDescription: 'unknown verifier' })).toEqual({
      action: 'decline',
      error: 'invalid_client',
      errorDescription: 'unknown verifier',
    })
  })

  it.each<[string, PresentFlags, RegExp]>([
    ['--decline with --credential', { decline: true, credential: ['pid=sd-new'] }, /--decline sends no credential/],
    ['--decline with --disclose', { decline: true, disclose: ['pid=given_name'] }, /--decline sends no credential/],
    ['--error without --decline', { error: 'access_denied' }, /go with --decline/],
    ['--error-description without --decline', { errorDescription: 'no' }, /go with --decline/],
    ['--decline with --credential-set', { decline: true, credentialSet: ['0=1'] }, /--decline sends no credential/],
    ['--decline with --claim-set', { decline: true, claimSet: ['pid=0'] }, /--decline sends no credential/],
    ['a set that is no position', { credentialSet: ['first=1'] }, /positions from 0/],
    ['an option that is no position', { credentialSet: ['0=last'] }, /positions from 0/],
    ['one set given twice', { credentialSet: ['0=1', '0=none'] }, /names the set 0 twice/],
    ['a claim set that is no position', { claimSet: ['pid=x'] }, /a position from 0/],
    ['one query given two claim sets', { claimSet: ['pid=0', 'pid=1'] }, /names the query pid twice/],
  ])('refuses %s as a usage error', (_name, flags, message) => {
    expect(() => presentAction(flags)).toThrow(UsageError)
    expect(() => presentAction(flags)).toThrow(message)
  })
})

describe('present choice', () => {
  it("leaves the choice to core's default when no flag overrides it", () => {
    expect(buildChoice(request(), overrides())).toBeUndefined()
  })

  it("takes the chosen candidate's minimum disclosure, keeping the default for the other queries", () => {
    expect(buildChoice(request(), overrides([['pid', 'sd-old']]))).toEqual({
      credentials: { pid: { credentialId: 'sd-old', disclosedPaths: [['given_name'], ['vct']] } },
    })
  })

  it('answers the option of a credential set that holds the query named, and only that option', () => {
    const mdocOnly = {
      credentials: { mdoc: { credentialId: 'mdoc-1', disclosedPaths: [[MDOC_NAMESPACE, 'family_name']] } },
    }
    expect(buildChoice(request(), overrides([['mdoc', 'mdoc-1']]))).toEqual(mdocOnly)
    expect(buildChoice(request(), { ...overrides(), credentialSets: new Map([[0, 1]]) })).toEqual(mdocOnly)
  })

  it('presents several credentials for a query with multiple: true, and refuses them for another', () => {
    const multiple = request({
      queries: request().queries.map((query) => (query.id === 'pid' ? { ...query, multiple: true } : query)),
    })
    const both = { ...overrides(), credentials: new Map([['pid', ['sd-old', 'sd-new']]]) }
    expect(buildChoice(multiple, both)).toEqual({
      credentials: { pid: { credentialId: 'sd-old', disclosedPaths: [['given_name'], ['vct']] } },
      additional: { pid: [{ credentialId: 'sd-new', disclosedPaths: [['given_name']] }] },
    })
    expect(() => buildChoice(request(), both)).toThrow(UsageError)
    expect(() => buildChoice(request(), both)).toThrow(/does not allow multiple credentials/)
  })

  it('discloses the claim set picked', () => {
    const claimSets = withoutSets({
      queries: [{ ...(request().queries[0] as PresentationQuery), claimSets: [['a'], ['b']] }],
      matches: {
        pid: [
          {
            credentialId: 'sd-new',
            disclosedPaths: [['given_name']],
            claimSets: [
              { index: 0, claimIds: ['a'], disclosedPaths: [['given_name']] },
              { index: 1, claimIds: ['b'], disclosedPaths: [['family_name']] },
            ],
          },
        ],
      },
    })
    expect(buildChoice(claimSets, { ...overrides(), claimSets: new Map([['pid', 1]]) })).toEqual({
      credentials: { pid: { credentialId: 'sd-new', disclosedPaths: [['family_name']] } },
    })
    expect(() => buildChoice(claimSets, { ...overrides(), claimSets: new Map([['pid', 5]]) })).toThrow(UsageError)
  })

  it('replaces the disclosure of the default credential with the paths given', () => {
    const paths = [['given_name'], ['address', 'street_address']]
    expect(buildChoice(request(), overrides([], [['pid', paths]]))).toEqual({
      credentials: { pid: { credentialId: 'sd-new', disclosedPaths: paths } },
    })
    // A query of another option takes its first candidate, in that option.
    expect(buildChoice(request(), overrides([], [['mdoc', [[MDOC_NAMESPACE, 'birth_date']]]]))).toEqual({
      credentials: { mdoc: { credentialId: 'mdoc-1', disclosedPaths: [[MDOC_NAMESPACE, 'birth_date']] } },
    })
  })

  it('refuses a credential that is no candidate before anything is sent', () => {
    expect(() => buildChoice(request(), overrides([['pid', 'elsewhere']]))).toThrow(UsageError)
    expect(() => buildChoice(request(), overrides([['pid', 'elsewhere']]))).toThrow(/does not satisfy query pid/)
  })

  it('leaves a request nothing satisfies to core, which reports it and tells the verifier when asked', () => {
    const unmatched = withoutSets({ matches: { pid: [], mdoc: [] }, unmatched: [] })
    expect(buildChoice(unmatched, overrides([], [['pid', [['given_name']]]]))).toBeUndefined()
  })

  it('refuses a query the request does not have, or one with no credential to disclose from', () => {
    expect(() => buildChoice(request(), overrides([['nope', 'sd-new']]))).toThrow(
      'the request has no query nope (it has pid, mdoc)',
    )
    const noMdoc = request({ matches: { pid: [], mdoc: [] } })
    expect(() => buildChoice(noMdoc, overrides([], [['mdoc', [['x']]]]))).toThrow(UsageError)
    expect(() => buildChoice(noMdoc, overrides([], [['mdoc', [['x']]]]))).toThrow(/answers mdoc/)
  })
})

describe('present output', () => {
  it('names the verifier, its trust and every finding from the level up', () => {
    expect(verifierNote(request())).toBe(
      `verifier: ${CLIENT_ID} (x509_hash): not trusted: the trust policy is presented-chain\n`,
    )
    const trusted = request({
      verifier: {
        clientIdPrefix: 'x509_san_dns',
        clientId: 'x509_san_dns:verifier.medusa.test',
        trust: { status: 'trusted', anchor: 'CN=Root', checkedAt: '2026-12-11T12:00:00Z' },
      },
      findings: [
        {
          code: 'vp.request.request_uri_post',
          severity: 'warning',
          message: 'request_uri_method=post: no wallet_metadata sent',
          spec: 'OpenID4VP 1.0 §5.10',
          step: 'request',
          area: 'presentation',
        },
      ],
    })
    expect(verifierNote(trusted)).toBe(
      'verifier: x509_san_dns:verifier.medusa.test (x509_san_dns): trusted via CN=Root\n' +
        'warning: presentation: request_uri_method=post: no wallet_metadata sent [vp.request.request_uri_post] (OpenID4VP 1.0 §5.10)\n',
    )
    expect(verifierNote(trusted, 'error')).toBe(
      'verifier: x509_san_dns:verifier.medusa.test (x509_san_dns): trusted via CN=Root\n',
    )
    const byClientId = request({
      verifier: {
        clientIdPrefix: 'x509_san_dns',
        clientId: 'x509_san_dns:verifier.medusa.test',
        trust: {
          status: 'trusted',
          anchor: 'x509_san_dns:verifier.medusa.test',
          clientId: true,
          checkedAt: '2026-12-11T12:00:00Z',
        },
      },
    })
    expect(verifierNote(byClientId)).toBe(
      'verifier: x509_san_dns:verifier.medusa.test (x509_san_dns): trusted via its client id\n',
    )
  })

  it('says what request_uri_method=post sent and what came of the wallet_nonce', () => {
    expect(requestUriPostNote(request())).toBe('')
    const posted = request({
      requestDelivery: {
        type: 'by_reference',
        requestUri: 'https://verifier.medusa.test/request',
        requestUriMethod: 'post',
        post: {
          sent: { walletMetadata: { jwks: { keys: [{ kid: 'medusa-request-1' }] } }, walletNonce: 'n-1' },
          answer: { encrypted: true, jweHeader: { alg: 'ECDH-ES', enc: 'A256GCM' } },
          walletNonce: { check: 'match', received: 'n-1' },
        },
      },
    })
    const line =
      'request_uri POST: wallet_metadata (encryption key medusa-request-1), wallet_nonce n-1; Request Object encrypted (ECDH-ES A256GCM); wallet_nonce came back\n'
    expect(requestUriPostNote(posted)).toBe(line)
    expect(verifierNote(posted)).toBe(
      `verifier: ${CLIENT_ID} (x509_hash): not trusted: the trust policy is presented-chain\n${line}`,
    )
    const bare = request({
      requestDelivery: {
        type: 'by_reference',
        requestUri: 'https://verifier.medusa.test/request',
        requestUriMethod: 'post',
        post: { sent: {}, answer: { encrypted: false }, walletNonce: { check: 'not_sent' } },
      },
    })
    expect(requestUriPostNote(bare)).toBe(
      'request_uri POST: no wallet_metadata, no wallet_nonce; Request Object signed, not encrypted; wallet_nonce not sent\n',
    )
  })

  it('names the attester or the federation entity behind the verifier, and its trust findings', () => {
    const attested = request({
      verifier: {
        clientIdPrefix: 'verifier_attestation',
        clientId: 'verifier_attestation:verifier.medusa.test',
        signer: {
          method: 'verifier_attestation',
          alg: 'ES256',
          attestation: { iss: 'https://attester.medusa.test', jwt: 'a.b.c' },
          thumbprint: 't',
        },
        trust: { status: 'unknown', reason: 'no verifier trust anchors configured', checkedAt: '2026-12-14T12:00:00Z' },
      },
      findings: [
        {
          code: 'trust.verifier_attestation.issuer_not_checked',
          severity: 'error',
          message: 'the Verifier Attestation issuer https://attester.medusa.test was not checked',
          spec: 'OpenID4VP 1.0 §5.9.3',
          step: 'request',
          area: 'trust',
        },
      ],
    })
    expect(verifierNote(attested)).toBe(
      'verifier: verifier_attestation:verifier.medusa.test (verifier_attestation, attested by https://attester.medusa.test): not trusted: no verifier trust anchors configured\n' +
        'error: trust: the Verifier Attestation issuer https://attester.medusa.test was not checked [trust.verifier_attestation.issuer_not_checked] (OpenID4VP 1.0 §5.9.3)\n',
    )
    const fetched = request({
      verifier: {
        clientIdPrefix: 'verifier_attestation',
        clientId: 'verifier_attestation:verifier.medusa.test',
        signer: {
          method: 'verifier_attestation',
          alg: 'ES256',
          attestation: {
            iss: 'https://attester.medusa.test',
            jwt: 'a.b.c',
            attesterKey: {
              source: 'fetched',
              kid: 'k-1',
              thumbprint: 'tp',
              url: 'https://attester.medusa.test/jwks.json',
            },
          },
        },
        trust: { status: 'unknown', reason: 'signed by a key its issuer publishes', checkedAt: '2026-12-14T12:00:00Z' },
      },
      findings: [
        {
          code: 'trust.verifier_attestation.key_from_attester',
          severity: 'warning',
          message: "the attester's own key, not one configured as trusted",
          spec: 'medusa policy',
          step: 'request',
          area: 'trust',
        },
      ],
    })
    expect(verifierNote(fetched)).toBe(
      'verifier: verifier_attestation:verifier.medusa.test (verifier_attestation, attested by https://attester.medusa.test, key k-1 fetched from https://attester.medusa.test/jwks.json): not trusted: signed by a key its issuer publishes\n' +
        "warning: trust: the attester's own key, not one configured as trusted [trust.verifier_attestation.key_from_attester] (medusa policy)\n",
    )
    const configured = request({
      verifier: {
        clientIdPrefix: 'verifier_attestation',
        clientId: 'verifier_attestation:verifier.medusa.test',
        signer: {
          method: 'verifier_attestation',
          alg: 'ES256',
          attestation: {
            iss: 'https://attester.medusa.test',
            jwt: 'a.b.c',
            attesterKey: { source: 'configured', thumbprint: 'tp' },
          },
        },
        trust: { status: 'trusted', anchor: 'https://attester.medusa.test', checkedAt: '2026-12-14T12:00:00Z' },
      },
    })
    expect(verifierNote(configured)).toBe(
      'verifier: verifier_attestation:verifier.medusa.test (verifier_attestation, attested by https://attester.medusa.test, key with thumbprint tp configured): trusted via https://attester.medusa.test\n',
    )
    const federated = request({
      verifier: {
        clientIdPrefix: 'openid_federation',
        clientId: 'openid_federation:https://verifier.medusa.test',
        signer: {
          method: 'federation',
          alg: 'ES256',
          entityId: 'https://verifier.medusa.test',
          kid: 'k1',
          thumbprint: 't',
        },
        trust: { status: 'unknown', reason: 'HTTP 503', unreachable: true, checkedAt: '2026-12-14T12:00:00Z' },
      },
    })
    expect(verifierNote(federated)).toBe(
      'verifier: openid_federation:https://verifier.medusa.test (openid_federation, federation entity https://verifier.medusa.test, key k1): unknown, unreachable: HTTP 503\n',
    )
  })

  it('names the exchange of a presentation or status failure, and of no other', () => {
    expect(loggedExchange(new PresentationRequestError('bad', 'invalid_request', { exchangeId: 'vp-1' }))).toBe('vp-1')
    expect(loggedExchange(new PresentationError('refused', undefined, { exchangeId: 'vp-2' }))).toBe('vp-2')
    expect(loggedExchange(new NoMatchingCredentialError(['pid'], { exchangeId: 'vp-3' }))).toBe('vp-3')
    expect(loggedExchange(new PresentationError('refused', undefined))).toBeUndefined()
    expect(loggedExchange(new IssuanceError('rejected', {}))).toBeUndefined()
  })

  it("puts the OpenID4VP error code of a failure on its error line, the verifier's when it refused", () => {
    expect(errorLine(new PresentationRequestError('bad', 'invalid_request_object', { exchangeId: 'vp-1' }))).toBe(
      'error: PresentationRequestError [invalid_request_object]: bad (exchanges show vp-1)\n',
    )
    expect(errorLine(new NoMatchingCredentialError(['pid']))).toBe(
      'error: NoMatchingCredentialError [access_denied]: No credential in the wallet satisfies the query pid\n',
    )
    const refused = { status: 400, body: { error: 'invalid_presentation' } }
    expect(errorLine(new PresentationError('refused', refused, { exchangeId: 'vp-2' }))).toBe(
      'error: PresentationError [invalid_presentation]: refused (exchanges show vp-2)\n',
    )
    expect(errorLine(new PresentationError('not a candidate', undefined))).toBe(
      'error: PresentationError: not a candidate\n',
    )
    expect(errorLine(new IssuanceError('rejected', { error: 'invalid_proof' }))).toBe(
      'error: IssuanceError: rejected\n',
    )
  })

  it("prints a failure's error code, the answer it got and the error response sent", () => {
    const sentErrorResponse = { error: 'access_denied' as const, verifierResponse: { status: 200, body: {} } }
    expect(
      JSON.parse(presentationFailureDetail(new NoMatchingCredentialError(['pid'], { sentErrorResponse }))),
    ).toEqual({ errorCode: 'access_denied', sentErrorResponse })
    const refused = { status: 400, body: { error: 'invalid_request' } }
    expect(JSON.parse(presentationFailureDetail(new PresentationError('refused', refused)))).toEqual({
      response: refused,
    })
    expect(
      JSON.parse(
        presentationFailureDetail(new PresentationRequestError('gone', 'invalid_request', { response: 'no' })),
      ),
    ).toEqual({ errorCode: 'invalid_request', response: 'no' })
  })

  it('prints the code and the error response sent of a request strict mode refused, and nothing for status', () => {
    const finding = {
      code: 'vp.request_object.aud_mismatch',
      severity: 'error' as const,
      message: 'bad aud',
      area: 'presentation' as const,
    }
    const sentErrorResponse = { error: 'invalid_request_object' as const, verifierResponse: { status: 200, body: {} } }
    const refused = new StrictModeError([finding], {
      exchangeId: 'vp-4',
      errorCode: 'invalid_request_object',
      sentErrorResponse,
    })
    expect(errorLine(refused)).toBe(
      'error: StrictModeError [invalid_request_object]: Strict mode (presentation) refuses it: bad aud [vp.request_object.aud_mismatch] (exchanges show vp-4)\n',
    )
    expect(JSON.parse(presentationFailureDetail(refused))).toEqual({
      errorCode: 'invalid_request_object',
      sentErrorResponse,
    })
    const status = new StrictModeError([{ ...finding, code: 'status.not_valid', area: 'status' }])
    expect(errorLine(status)).toMatch(/^error: StrictModeError: /)
    expect(presentationFailureDetail(status)).toBe('')
  })

  it('prints nothing more for a failure with nothing more, or another error', () => {
    expect(presentationFailureDetail(new PresentationError('not a candidate', undefined))).toBe('')
    expect(presentationFailureDetail(new IssuanceError('rejected', { error: 'x' }))).toBe('')
  })
})

/** A Presentation that records what it is asked and answers with fixed results. */
function fakePresentation(resolved = request()) {
  const calls: Array<[string, unknown]> = []
  const presented: PresentationResult = {
    exchangeId: 'vp-1',
    ok: true,
    verifierResponse: { status: 200, body: {} },
    presentedCredentialIds: ['sd-new'],
    findings: [],
    choice: { credentials: { pid: { credentialId: 'sd-new' } } },
  }
  const declined: DeclineResult = {
    exchangeId: 'vp-2',
    error: 'access_denied',
    verifierResponse: { status: 200, body: {} },
  }
  const presentation: Presentation = {
    async resolveRequest(uri: string, options?: ResolveRequestOptions) {
      calls.push(['resolveRequest', { uri, options }])
      return resolved
    },
    async present(_request, options?: PresentOptions) {
      calls.push(['present', options])
      return presented
    },
    async decline(_request, options?: DeclineOptions) {
      calls.push(['decline', options])
      return declined
    },
  }
  return { presentation, calls, presented, declined }
}

function capturingIo() {
  const io = { stderr: (text: string) => (io.err += text), err: '' }
  return io as unknown as Io & { err: string }
}

describe('present against core', () => {
  const uri =
    'openid4vp://?client_id=x509_hash%3Averifier-hash&request_uri=https%3A%2F%2Fverifier.medusa.test%2Frequest'

  it("presents core's default, reporting the verifier first", async () => {
    const { presentation, calls, presented } = fakePresentation()
    const io = capturingIo()
    expect(await answerRequest(io, presentation, uri, presentAction({}), false)).toBe(presented)
    expect(calls).toEqual([
      ['resolveRequest', { uri, options: { notifyVerifier: false } }],
      ['present', { notifyVerifier: false }],
    ])
    expect(io.err).toBe(verifierNote(request()))
  })

  it('prints what presenting found after what the request was found with, from the level up', async () => {
    const found = (code: string, severity: Finding['severity'], message: string): Finding => ({
      code,
      severity,
      message,
      step: 'presentation',
      area: 'presentation',
    })
    const requestFinding = found('vp.request.x', 'warning', 'in the request')
    const resolved = request({ findings: [requestFinding] })
    const { presentation, presented } = fakePresentation(resolved)
    presented.findings = [
      requestFinding,
      found('vp.response.y', 'info', 'a fact'),
      found('vp.response.z', 'warning', 'odd'),
    ]
    const io = capturingIo()
    await answerRequest(io, presentation, uri, presentAction({}), false)
    expect(io.err).toBe(`${verifierNote(resolved)}warning: presentation: odd [vp.response.z]\n`)
    const all = capturingIo()
    await answerRequest(all, presentation, uri, presentAction({}), false, 'info')
    expect(all.err).toBe(
      `${verifierNote(resolved, 'info')}info: presentation: a fact [vp.response.y]\nwarning: presentation: odd [vp.response.z]\n`,
    )
  })

  it('presents the choice the flags make, telling the verifier of a failure when asked', async () => {
    const { presentation, calls } = fakePresentation()
    await answerRequest(capturingIo(), presentation, uri, presentAction({ credential: ['pid=sd-old'] }), true)
    expect(calls).toEqual([
      ['resolveRequest', { uri, options: { notifyVerifier: true } }],
      [
        'present',
        {
          choice: { credentials: { pid: { credentialId: 'sd-old', disclosedPaths: [['given_name'], ['vct']] } } },
          notifyVerifier: true,
        },
      ],
    ])
  })

  it('declines with the code given', async () => {
    const { presentation, calls, declined } = fakePresentation()
    const action = presentAction({ decline: true, error: 'invalid_client', errorDescription: 'who?' })
    expect(await answerRequest(capturingIo(), presentation, uri, action, false)).toBe(declined)
    expect(calls[1]).toEqual(['decline', { error: 'invalid_client', errorDescription: 'who?' }])
  })

  it("passes the config's request_uri_method=post settings to core", async () => {
    const { presentation, calls } = fakePresentation()
    const requestUriPost = { walletMetadata: true, walletNonce: false, encryption: true }
    await inspectRequest(capturingIo(), presentation, uri, false, 'warning', requestUriPost)
    await answerRequest(capturingIo(), presentation, uri, presentAction({}), false, 'warning', requestUriPost)
    expect(calls.filter(([name]) => name === 'resolveRequest')).toEqual([
      ['resolveRequest', { uri, options: { notifyVerifier: false, requestUriPost } }],
      ['resolveRequest', { uri, options: { notifyVerifier: false, requestUriPost } }],
    ])
  })

  it('inspects without answering', async () => {
    const { presentation, calls } = fakePresentation()
    const io = capturingIo()
    expect(await inspectRequest(io, presentation, uri, true)).toEqual(request())
    expect(calls).toEqual([['resolveRequest', { uri, options: { notifyVerifier: true } }]])
    expect(io.err).toMatch(/^verifier: /)
    expect(io.err).toContain(choiceNote(request()))
  })

  it('prints the findings a failed resolution carries, from the level up, for present and present inspect', async () => {
    const trust: Finding = {
      code: 'trust.verifier.anchors_not_configured',
      severity: 'error',
      message: 'no verifier trust anchors',
      spec: 'OpenID4VP 1.0 §5.9.3',
      step: 'request',
      area: 'trust',
    }
    const fact: Finding = { ...trust, code: 'vp.request.scope_mapped', severity: 'info', area: 'presentation' }
    const failure = new PresentationRequestError('transaction_data names no query', 'invalid_transaction_data', {
      exchangeId: 'vp-1',
    })
    failure.findings = [trust, fact]
    const { presentation } = fakePresentation()
    presentation.resolveRequest = async () => {
      throw failure
    }
    const line =
      'error: trust: no verifier trust anchors [trust.verifier.anchors_not_configured] (OpenID4VP 1.0 §5.9.3)\n'

    const answering = capturingIo()
    await expect(answerRequest(answering, presentation, uri, presentAction({}), false)).rejects.toBe(failure)
    expect(answering.err).toBe(line)
    const inspecting = capturingIo()
    await expect(inspectRequest(inspecting, presentation, uri, false, 'info')).rejects.toBe(failure)
    expect(inspecting.err).toBe(
      `${line}info: presentation: no verifier trust anchors [vp.request.scope_mapped] (OpenID4VP 1.0 §5.9.3)\n`,
    )
    expect(failureFindings(new PresentationError('refused', undefined), 'info')).toBe('')
  })

  it('passes the scopes of the config on, only when it maps any', async () => {
    const scopes = { pid: { credentials: [] } }
    const { presentation, calls } = fakePresentation()
    await inspectRequest(capturingIo(), presentation, uri, false, 'warning', undefined, scopes)
    await answerRequest(capturingIo(), presentation, uri, presentAction({}), false, 'warning', undefined, scopes)
    await inspectRequest(capturingIo(), presentation, uri, false, 'warning', undefined, {})
    expect(calls.filter(([name]) => name === 'resolveRequest')).toEqual([
      ['resolveRequest', { uri, options: { notifyVerifier: false, scopes } }],
      ['resolveRequest', { uri, options: { notifyVerifier: false, scopes } }],
      ['resolveRequest', { uri, options: { notifyVerifier: false } }],
    ])
  })
})

describe('present inspect, what to pick', () => {
  it('lists the options of each credential set, the default, and the flag that picks each', () => {
    expect(
      choiceNote(
        request({ credentialSets: [{ options: [['pid'], ['mdoc']], required: true, satisfiable: [true, true] }] }),
      ),
    ).toBe(
      'credential set 0 (required):\n' +
        '  option 0: pid (default)  --credential-set 0=0\n' +
        '  option 1: mdoc  --credential-set 0=1\n',
    )
    const optional = request({
      credentialSets: [{ options: [['pid', 'mdoc']], required: false, satisfiable: [false] }],
    })
    expect(choiceNote(optional)).toBe(
      'credential set 0 (optional, left out by default):\n  option 0: pid + mdoc, no credential  --credential-set 0=0\n',
    )
  })

  it('names each query that takes several credentials, and each claim set with the candidates that satisfy it', () => {
    const [pid] = request().queries
    const picked = withoutSets({
      queries: [{ ...(pid as PresentationQuery), multiple: true, claimSets: [['a'], ['b']] }],
      matches: {
        pid: [
          {
            credentialId: 'sd-new',
            disclosedPaths: [],
            claimSets: [{ index: 1, claimIds: ['b'], disclosedPaths: [] }],
          },
        ],
      },
    })
    expect(choiceNote(picked)).toBe(
      'query pid: multiple allowed, 1 candidates  --credential pid=<id> (repeat)\n' +
        'query pid claim set 0: ["a"], no credential  --claim-set pid=0\n' +
        'query pid claim set 1: ["b"], satisfied by sd-new  --claim-set pid=1\n',
    )
    expect(choiceNote(withoutSets())).toBe('')
  })
})

describe('present command line', () => {
  // Usage errors stop before the wallet opens: no wallet directory needed.
  const env = {}

  it.each<[string, string[], RegExp]>([
    ['an unknown error code', ['present', 'openid4vp://x', '--decline', '--error', 'nope'], /Allowed choices are/],
    ['--error without --decline', ['present', 'openid4vp://x', '--error', 'access_denied'], /go with --decline/],
    ['--decline with --credential', ['present', 'openid4vp://x', '--decline', '--credential', 'a=b'], /--decline/],
    ['a malformed --credential', ['present', 'openid4vp://x', '--credential', 'pid'], /<query>=<credential-id>/],
    ['a malformed --disclose', ['present', 'openid4vp://x', '--disclose', 'pid=a//b'], /empty path segment/],
    ['an answer flag on inspect', ['present', 'inspect', 'openid4vp://x', '--decline'], /not --decline/],
    ['no request', ['present'], /missing required argument/],
  ])('refuses %s with exit 2', async (_name, args, message) => {
    const result = await runCli(args, env)
    expect(result.code).toBe(2)
    expect(result.stdout).toBe('')
    expect(result.stderr).toMatch(message)
  })

  it('lists present and present inspect in the help', async () => {
    const help = (await runCli(['present', '--help'], env)).stdout
    expect(help).toContain('--notify-verifier')
    expect(help).toContain('inspect <request>')
    // Commander wraps the help to the terminal width.
    expect(help.replace(/\s+/g, ' ')).toContain(
      "the paths given replace the query's default claims, they do not add to them",
    )
  })
})
