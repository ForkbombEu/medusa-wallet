import type {
  AuthorizationSession,
  Credential,
  DeclineResult,
  Exchange,
  ExchangeMessage,
  Finding,
  PresentationResult,
  ResolvedOffer,
  ResolvedPresentationRequest,
  VerificationLog,
} from '@medusa-wallet/core'
import { vi } from 'vitest'
import type { WalletLike } from '../src/lib/wallet.js'

export function credential(overrides: Partial<Credential> = {}): Credential {
  return {
    id: 'cred-1',
    format: 'dc+sd-jwt',
    type: 'urn:eudi:pid:1',
    issuer: 'https://issuer.example',
    claims: { given_name: 'Ada', address: { country: 'NL' }, nationalities: ['NL', 'IT'], portrait: new Uint8Array(4) },
    issuedAt: new Date(2026, 4, 20, 14, 32),
    validFrom: undefined,
    expiresAt: new Date(2027, 4, 20, 14, 32),
    storedAt: new Date(2026, 4, 21, 9, 5),
    verification: 'verified',
    raw: 'eyJ.sd.jwt~',
    ...overrides,
  }
}

export function offer(overrides: Partial<ResolvedOffer> = {}): ResolvedOffer {
  return {
    credentialIssuer: 'https://issuer.example',
    credentialConfigurations: [{ id: 'pid-sd-jwt', format: 'dc+sd-jwt', type: 'urn:eudi:pid:1' }],
    grants: { preAuthorizedCode: { txCode: undefined } },
    findings: [],
    documents: [],
    ...overrides,
  }
}

/** A session as `startAuthorization` returns it, redirecting to the jsdom page's `/callback`. */
export function session(overrides: Partial<AuthorizationSession> = {}): AuthorizationSession {
  return {
    credentialIssuer: 'https://issuer.example',
    clientId: 'medusa-wallet',
    redirectUri: `${location.origin}/callback`,
    credentialConfigurationIds: undefined,
    codeVerifier: 'verifier',
    state: 'the-state',
    dpop: undefined,
    resolvedOffer: { credentialOfferPayload: {}, metadata: {}, offeredCredentialConfigurations: {} },
    exchangeId: 'pending-1',
    ...overrides,
  }
}

const VERIFIER_CLIENT_ID = 'x509_hash:verifier-hash'

/**
 * A request by reference for the given name of `cred-1`, an SD-JWT PID, which the wallet satisfies by disclosing it;
 * signed by an X.509 chain the default trust policy cannot vouch for.
 */
export function presentationRequest(overrides: Partial<ResolvedPresentationRequest> = {}): ResolvedPresentationRequest {
  return {
    verifier: {
      clientIdPrefix: 'x509_hash',
      clientId: VERIFIER_CLIENT_ID,
      signer: {
        method: 'x5c',
        alg: 'ES256',
        chain: [
          {
            subject: 'CN=verifier.example',
            issuer: 'CN=verifier.example',
            notBefore: '2026-01-01T00:00:00.000Z',
            notAfter: '2028-01-01T00:00:00.000Z',
            sanDnsNames: ['verifier.example'],
            sanUris: [],
            der: 'MIIB',
          },
        ],
        thumbprint: 'verifier-thumbprint',
      },
      trust: {
        status: 'unknown',
        reason: 'the trust policy is presented-chain',
        checkedAt: '2026-05-20T12:40:00.000Z',
      },
    },
    responseMode: 'direct_post.jwt',
    responseUri: 'https://verifier.example/response',
    requestDelivery: {
      type: 'by_reference',
      requestUri: 'https://verifier.example/request/1',
      requestUriMethod: 'get',
    },
    nonce: 'nonce-1',
    state: 'state-1',
    queries: [
      {
        id: 'pid',
        format: 'dc+sd-jwt',
        meta: { vct_values: ['urn:eudi:pid:1'] },
        claims: [{ path: ['given_name'] }],
        multiple: false,
        requireCryptographicHolderBinding: true,
        required: true,
      },
    ],
    matches: { pid: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }] },
    unmatched: [],
    findings: [],
    raw: {
      client_id: VERIFIER_CLIENT_ID,
      response_type: 'vp_token',
      response_mode: 'direct_post.jwt',
      response_uri: 'https://verifier.example/response',
      nonce: 'nonce-1',
      state: 'state-1',
      dcql_query: {
        credentials: [
          {
            id: 'pid',
            format: 'dc+sd-jwt',
            meta: { vct_values: ['urn:eudi:pid:1'] },
            claims: [{ path: ['given_name'] }],
          },
        ],
      },
    },
    ...overrides,
  }
}

/** The verifier's 200 to presenting `cred-1` for `presentationRequest()`, logged as `vp-1`. */
export function presentationResult(overrides: Partial<PresentationResult> = {}): PresentationResult {
  return {
    exchangeId: 'vp-1',
    ok: true,
    verifierResponse: { status: 200, body: {} },
    presentedCredentialIds: ['cred-1'],
    findings: [],
    choice: { credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name']] } } },
    ...overrides,
  }
}

/** The verifier's 200 to declining `presentationRequest()`, logged as `vp-2`. */
export function declineResult(overrides: Partial<DeclineResult> = {}): DeclineResult {
  return {
    exchangeId: 'vp-2',
    error: 'access_denied',
    verifierResponse: { status: 200, body: {} },
    ...overrides,
  }
}

const OFFER_URI = 'https://issuer.example/offers/1'

/** Overrides where `undefined` removes a field the fixture sets. */
type Overrides<T> = { [K in keyof T]?: T[K] | undefined }

function defined<T extends object>(value: Overrides<T>): T {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as T
}

/** A message of the log: a GET answered 200 with JSON, unless overridden. */
export function message(overrides: Overrides<ExchangeMessage> = {}): ExchangeMessage {
  return defined<ExchangeMessage>({
    request: { method: 'GET', url: OFFER_URI, headers: { accept: 'application/json' }, at: '2026-05-20T12:32:00.000Z' },
    response: {
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        credential_issuer: 'https://issuer.example',
        credential_configuration_ids: ['pid-sd-jwt'],
      }),
      at: '2026-05-20T12:32:00.120Z',
    },
    ...overrides,
  })
}

/** A succeeded issuance that stored `cred-1`, its offer by reference. */
/** A finding; by default the warning a request by reference with `request_uri_method=post` gets. */
export function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    code: 'vp.request.request_uri_post',
    severity: 'warning',
    message: 'request_uri_method=post: no wallet_metadata sent',
    spec: 'OpenID4VP 1.0 §5.10',
    step: 'request',
    area: 'presentation',
    ...overrides,
  }
}

export function exchange(overrides: Overrides<Exchange> = {}): Exchange {
  return defined<Exchange>({
    id: 'ex-1',
    kind: 'issuance',
    status: 'succeeded',
    startedAt: '2026-05-20T12:32:00.000Z',
    finishedAt: '2026-05-20T12:32:01.500Z',
    counterparty: 'https://issuer.example',
    offer: `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(OFFER_URI)}`,
    credentialIds: ['cred-1'],
    findings: [],
    steps: [
      {
        name: 'offer',
        startedAt: '2026-05-20T12:32:00.000Z',
        finishedAt: '2026-05-20T12:32:00.400Z',
        messages: [
          message(),
          message({
            request: {
              method: 'GET',
              url: 'https://issuer.example/.well-known/openid-credential-issuer',
              headers: {},
              at: '2026-05-20T12:32:00.200Z',
            },
            response: {
              status: 200,
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                credential_configurations_supported: { 'pid-sd-jwt': { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1' } },
              }),
              at: '2026-05-20T12:32:00.300Z',
            },
          }),
        ],
      },
    ],
    ...overrides,
  })
}

/**
 * A succeeded `verification` that presented `cred-1` to `presentationRequest()`'s verifier: the Request Object fetched
 * by reference, then the encrypted Authorization Response, answered 200.
 */
export function verification(overrides: Overrides<Exchange> = {}): Exchange {
  return defined<Exchange>({
    id: 'vp-1',
    kind: 'verification',
    status: 'succeeded',
    startedAt: '2026-05-20T12:40:00.000Z',
    finishedAt: '2026-05-20T12:40:01.000Z',
    counterparty: VERIFIER_CLIENT_ID,
    request:
      'openid4vp://?client_id=x509_hash%3Averifier-hash&request_uri=https%3A%2F%2Fverifier.example%2Frequest%2F1',
    credentialIds: ['cred-1'],
    findings: [],
    verifierTrust: {
      status: 'unknown',
      reason: 'the trust policy is presented-chain',
      checkedAt: '2026-05-20T12:40:00.300Z',
    },
    steps: [
      {
        name: 'request',
        startedAt: '2026-05-20T12:40:00.000Z',
        finishedAt: '2026-05-20T12:40:00.400Z',
        messages: [
          message({
            request: {
              method: 'GET',
              url: 'https://verifier.example/request/1',
              headers: { accept: 'application/oauth-authz-req+jwt' },
              at: '2026-05-20T12:40:00.000Z',
            },
            response: {
              status: 200,
              headers: { 'content-type': 'application/oauth-authz-req+jwt' },
              body: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
              at: '2026-05-20T12:40:00.100Z',
            },
          }),
        ],
      },
      {
        name: 'presentation',
        startedAt: '2026-05-20T12:40:00.500Z',
        finishedAt: '2026-05-20T12:40:01.000Z',
        messages: [
          message({
            request: {
              method: 'POST',
              url: 'https://verifier.example/response',
              headers: { 'content-type': 'application/x-www-form-urlencoded' },
              body: 'response=eyJhbGciOiJFQ0RILUVTIn0..aXY.Y2lwaGVy.dGFn',
              at: '2026-05-20T12:40:00.600Z',
            },
            response: {
              status: 200,
              headers: { 'content-type': 'application/json' },
              body: '{}',
              at: '2026-05-20T12:40:00.900Z',
            },
          }),
        ],
      },
    ],
    ...overrides,
  })
}

/** The decoded log of `verification()`: a by-reference x509_hash request, an SD-JWT VC presented by direct_post.jwt. */
export function verificationLog(overrides: Overrides<VerificationLog> = {}): VerificationLog {
  return defined<VerificationLog>({
    request: {
      parameters: { client_id: VERIFIER_CLIENT_ID, request_uri: 'https://verifier.example/request/1' },
      requestObject: {
        jwt: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
        header: { alg: 'ES256', typ: 'oauth-authz-req+jwt', x5c: ['MIIB'] },
      },
      payload: {
        client_id: VERIFIER_CLIENT_ID,
        response_mode: 'direct_post.jwt',
        nonce: 'n-0S6',
        client_metadata: { jwks: { keys: [{ kty: 'EC', crv: 'P-256', kid: 'enc-1' }] } },
        dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] },
      },
      resolved: {
        verifier: {
          clientIdPrefix: 'x509_hash',
          clientId: VERIFIER_CLIENT_ID,
          signer: {
            method: 'x5c',
            alg: 'ES256',
            thumbprint: 'signer-thumbprint',
            chain: [
              {
                subject: 'CN=verifier.example',
                issuer: 'CN=Verifier CA',
                notBefore: '2026-01-01T00:00:00.000Z',
                notAfter: '2027-01-01T00:00:00.000Z',
                sanDnsNames: ['verifier.example'],
                sanUris: [],
                der: 'MIIB',
              },
            ],
          },
          trust: {
            status: 'unknown',
            reason: 'the trust policy is presented-chain',
            checkedAt: '2026-05-20T12:40:00.300Z',
          },
        },
        responseMode: 'direct_post.jwt',
        responseUri: 'https://verifier.example/response',
        requestDelivery: {
          type: 'by_reference',
          requestUri: 'https://verifier.example/request/1',
          requestUriMethod: 'get',
        },
        nonce: 'n-0S6',
        queries: [
          { id: 'pid', format: 'dc+sd-jwt', multiple: false, requireCryptographicHolderBinding: true, required: true },
        ],
        matches: { pid: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }] },
        unmatched: [],
        findings: [],
      },
      matching: [
        {
          queryId: 'pid',
          candidates: ['cred-1'],
          rejected: [
            { credentialId: 'cred-2', reasons: ['claim ["given_name"]: Expected claim \'given_name\' to be defined'] },
          ],
        },
      ],
    },
    presentation: {
      choice: {
        credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name'], ['address', 'locality']] } },
      },
      vpToken: {
        pid: [
          {
            format: 'dc+sd-jwt',
            encoded:
              'eyJ0eXAiOiJkYytzZC1qd3QifQ.e30.c2ln~WyJzYWx0IiwiZ2l2ZW5fbmFtZSIsIkFkYSJd~eyJ0eXAiOiJrYitqd3QifQ.e30.c2ln',
            issuerSigned: { header: { typ: 'dc+sd-jwt' }, payload: { vct: 'urn:eudi:pid:1', _sd: ['digest-1'] } },
            disclosures: [
              {
                encoded: 'WyJzYWx0IiwiZ2l2ZW5fbmFtZSIsIkFkYSJd',
                digest: 'digest-1',
                salt: 'salt',
                name: 'given_name',
                value: 'Ada',
              },
            ],
            keyBinding: { header: { typ: 'kb+jwt' }, payload: { aud: VERIFIER_CLIENT_ID, nonce: 'n-0S6' } },
          },
        ],
      },
      payload: { vp_token: { pid: ['…'] }, state: 'st-1' },
      encryption: {
        alg: 'ECDH-ES',
        enc: 'A128GCM',
        kid: 'enc-1',
        header: { alg: 'ECDH-ES', enc: 'A128GCM', kid: 'enc-1', epk: { kty: 'EC', crv: 'P-256' } },
        verifierJwk: { kty: 'EC', crv: 'P-256', kid: 'enc-1' },
        verifierJwkThumbprint: 'verifier-thumbprint',
      },
    },
    verifierResponse: { status: 200, body: { redirect_uri: 'https://verifier.example/done' } },
    redirectUri: 'https://verifier.example/done',
    ...overrides,
  })
}

type Stub = {
  resolveOffer: ReturnType<typeof vi.fn>
  receivePreAuthorized: ReturnType<typeof vi.fn>
  startAuthorization: ReturnType<typeof vi.fn>
  completeAuthorization: ReturnType<typeof vi.fn>
  resolveRequest: ReturnType<typeof vi.fn>
  present: ReturnType<typeof vi.fn>
  decline: ReturnType<typeof vi.fn>
  inspectDcApi: ReturnType<typeof vi.fn>
  list: ReturnType<typeof vi.fn>
  get: ReturnType<typeof vi.fn>
  delete: ReturnType<typeof vi.fn>
  deleteAll: ReturnType<typeof vi.fn>
  checkStatus: ReturnType<typeof vi.fn>
  exchanges: {
    list: ReturnType<typeof vi.fn>
    get: ReturnType<typeof vi.fn>
    delete: ReturnType<typeof vi.fn>
    deleteAll: ReturnType<typeof vi.fn>
  }
}

/** A wallet stub: every method is a vi.fn() the test programs, so no Credo runs. */
export function stubWallet(): { stub: Stub; getWallet: () => Promise<WalletLike> } {
  const stub: Stub = {
    resolveOffer: vi.fn(),
    receivePreAuthorized: vi.fn(),
    startAuthorization: vi.fn(),
    completeAuthorization: vi.fn(),
    resolveRequest: vi.fn(),
    present: vi.fn(),
    decline: vi.fn(),
    inspectDcApi: vi.fn(),
    list: vi.fn().mockResolvedValue([]),
    get: vi.fn(),
    delete: vi.fn().mockResolvedValue(undefined),
    deleteAll: vi.fn().mockResolvedValue(undefined),
    checkStatus: vi.fn(),
    exchanges: {
      list: vi.fn().mockResolvedValue([]),
      get: vi.fn().mockResolvedValue(undefined),
      delete: vi.fn().mockResolvedValue(undefined),
      deleteAll: vi.fn().mockResolvedValue(undefined),
    },
  }
  const wallet = {
    issuance: {
      resolveOffer: stub.resolveOffer,
      receivePreAuthorized: stub.receivePreAuthorized,
      startAuthorization: stub.startAuthorization,
      completeAuthorization: stub.completeAuthorization,
    },
    presentation: {
      resolveRequest: stub.resolveRequest,
      present: stub.present,
      decline: stub.decline,
    },
    dcApi: { inspect: stub.inspectDcApi },
    credentials: {
      list: stub.list,
      get: stub.get,
      delete: stub.delete,
      deleteAll: stub.deleteAll,
      checkStatus: stub.checkStatus,
      import: vi.fn(),
    },
    exchanges: stub.exchanges,
  } as unknown as WalletLike
  return { stub, getWallet: () => Promise.resolve(wallet) }
}
