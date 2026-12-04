import type { Credential, ResolvedOffer } from '@medusa-wallet/core'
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

type Stub = {
  resolveOffer: ReturnType<typeof vi.fn>
  receivePreAuthorized: ReturnType<typeof vi.fn>
  list: ReturnType<typeof vi.fn>
  get: ReturnType<typeof vi.fn>
  delete: ReturnType<typeof vi.fn>
}

/** A wallet stub: every method is a vi.fn() the test programs, so no Credo runs. */
export function stubWallet(): { stub: Stub; getWallet: () => Promise<WalletLike> } {
  const stub: Stub = {
    resolveOffer: vi.fn(),
    receivePreAuthorized: vi.fn(),
    list: vi.fn().mockResolvedValue([]),
    get: vi.fn(),
    delete: vi.fn().mockResolvedValue(undefined),
  }
  const wallet = {
    issuance: { resolveOffer: stub.resolveOffer, receivePreAuthorized: stub.receivePreAuthorized },
    credentials: { list: stub.list, get: stub.get, delete: stub.delete, import: vi.fn() },
  } as unknown as WalletLike
  return { stub, getWallet: () => Promise.resolve(wallet) }
}
