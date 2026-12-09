import type { AuthorizationSession, Credential, Exchange, ExchangeMessage, ResolvedOffer } from '@medusa-wallet/core'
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
    raw: 'eyJ.sd.jwt~',
    ...overrides,
  }
}

export function offer(overrides: Partial<ResolvedOffer> = {}): ResolvedOffer {
  return {
    credentialIssuer: 'https://issuer.example',
    credentialConfigurations: [{ id: 'pid-sd-jwt', format: 'dc+sd-jwt', type: 'urn:eudi:pid:1' }],
    grants: { preAuthorizedCode: { txCode: undefined } },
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
    dpop: undefined,
    resolvedOffer: { credentialOfferPayload: {}, metadata: {}, offeredCredentialConfigurations: {} },
    exchangeId: 'pending-1',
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

type Stub = {
  resolveOffer: ReturnType<typeof vi.fn>
  receivePreAuthorized: ReturnType<typeof vi.fn>
  startAuthorization: ReturnType<typeof vi.fn>
  completeAuthorization: ReturnType<typeof vi.fn>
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
