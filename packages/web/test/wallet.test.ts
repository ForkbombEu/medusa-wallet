import { beforeEach, describe, expect, it, vi } from 'vitest'
import { DEPLOYMENT, type Settings } from '../src/lib/settings.js'

const { openWallet, fetchTrustAnchor, browserPlatform, platformFetch } = vi.hoisted(() => {
  const platformFetch = vi.fn()
  return {
    openWallet: vi.fn(),
    fetchTrustAnchor: vi.fn(),
    platformFetch,
    browserPlatform: vi.fn((options: unknown) => ({ platform: options, dependencies: { fetch: platformFetch } })),
  }
})
vi.mock('@medusa-wallet/core', () => ({ openWallet, fetchTrustAnchor }))
vi.mock('@medusa-wallet/browser', () => ({ browserPlatform }))

const { createWalletSource, fetchAnchor } = await import('../src/lib/wallet.js')

function fakeWallet() {
  return { credentials: {}, issuance: {}, close: vi.fn().mockResolvedValue(undefined) }
}

const anchor = { entityId: 'https://anchor.example', jwks: { keys: [{ kty: 'EC', kid: 'k' }] } }
const settings = (proxyUrl: string, more: Partial<Settings> = {}): Settings => ({
  proxyUrl,
  allowInsecureHttp: false,
  federation: true,
  trustAnchors: [anchor],
  issuerTrustAnchors: [],
  verifierTrustAnchors: [],
  verifierTrustedClientIds: [],
  verifierAttesters: [],
  walletProviders: [],
  walletProvider: null,
  findingsLevel: 'warning',
  strict: false,
  strictAreas: ['status'],
  requestUriPost: { walletMetadata: true, walletNonce: true, encryption: true },
  scopes: {},
  ...more,
})

beforeEach(() => {
  openWallet.mockReset()
  fetchTrustAnchor.mockReset()
  browserPlatform.mockClear()
})

describe('createWalletSource', () => {
  it('opens the browser wallet lazily, once, with the proxy and insecure-http settings', async () => {
    const wallet = fakeWallet()
    openWallet.mockResolvedValue(wallet)
    const source = createWalletSource(() => settings(' https://it.proxy.credimi.io/ ', { allowInsecureHttp: true }))
    expect(openWallet).not.toHaveBeenCalled()

    expect(await source.get()).toBe(wallet)
    expect(await source.get()).toBe(wallet)
    expect(openWallet).toHaveBeenCalledTimes(1)
    expect(browserPlatform).toHaveBeenCalledWith({ proxyUrl: 'https://it.proxy.credimi.io/' })
    expect(openWallet).toHaveBeenCalledWith({
      platform: { platform: { proxyUrl: 'https://it.proxy.credimi.io/' }, dependencies: { fetch: platformFetch } },
      allowInsecureHttp: true,
      federationTrustAnchors: [anchor],
      verifierTrustAnchors: [],
      verifierTrustedClientIds: [],
      verifierAttesters: [],
      strict: { enabled: false, areas: ['status'] },
    })
  })

  it('opens the wallet with the wallet provider in use, and with none for the own attester', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    const provider = 'https://provider.example/keys'
    await createWalletSource(() => settings('', { walletProviders: [provider], walletProvider: provider })).get()
    expect(openWallet).toHaveBeenLastCalledWith(expect.objectContaining({ walletProviderUrl: provider }))
    await createWalletSource(() => settings('', { walletProviders: [provider] })).get()
    expect(openWallet.mock.lastCall?.[0]).not.toHaveProperty('walletProviderUrl')
  })

  it("opens the wallet with this deployment's attester when it is chosen, without reading it yet", async () => {
    openWallet.mockResolvedValue(fakeWallet())
    const file = vi.fn<typeof fetch>().mockResolvedValue(new Response('', { status: 404 }))
    vi.stubGlobal('fetch', file)
    await createWalletSource(() => settings('', { walletProvider: DEPLOYMENT })).get()
    const options = openWallet.mock.lastCall?.[0] as { keyAttester?: () => Promise<unknown> }
    expect(options).not.toHaveProperty('walletProviderUrl')
    expect(file).not.toHaveBeenCalled()
    await expect(options.keyAttester?.()).rejects.toThrow('this deployment serves none')
    vi.unstubAllGlobals()
  })

  it('opens the wallet with the verifier attesters of the settings', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    const attester = { issuer: 'https://attester.example', jwks: { keys: [{ kty: 'EC', kid: 'a1' }] } }
    await createWalletSource(() => settings('', { verifierAttesters: [attester] })).get()
    expect(openWallet).toHaveBeenCalledWith(expect.objectContaining({ verifierAttesters: [attester] }))
  })

  it('opens the wallet with the issuer trust anchors of the settings as its trust, none without them', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => settings('', { issuerTrustAnchors: ['MIIB'] })).get()
    expect(openWallet).toHaveBeenCalledWith(expect.objectContaining({ trust: { certificates: ['MIIB'] } }))
  })

  it('opens the wallet with the verifier trust anchors of the settings', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => settings('', { verifierTrustAnchors: ['MIIB'] })).get()
    expect(openWallet).toHaveBeenCalledWith(expect.objectContaining({ verifierTrustAnchors: ['MIIB'] }))
  })

  it('opens the wallet with the verifier trusted client ids of the settings', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    const verifierTrustedClientIds = ['x509_san_dns:verifier.example']
    await createWalletSource(() => settings('', { verifierTrustedClientIds })).get()
    expect(openWallet).toHaveBeenCalledWith(expect.objectContaining({ verifierTrustedClientIds }))
  })

  it('opens the wallet in strict mode for the chosen areas when the setting is on', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => settings('', { strict: true, strictAreas: ['trust', 'presentation'] })).get()
    expect(openWallet).toHaveBeenCalledWith(
      expect.objectContaining({ strict: { enabled: true, areas: ['trust', 'presentation'] } }),
    )
  })

  it('gives the wallet no trust anchor when the federation check is off', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => settings('', { federation: false })).get()
    expect(openWallet).toHaveBeenCalledWith(expect.objectContaining({ federationTrustAnchors: [] }))
  })

  it('leaves the proxy out when the setting is empty', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => settings('  ')).get()
    expect(browserPlatform).toHaveBeenCalledWith({})
  })

  it('closes the wallet and reopens it with the new settings', async () => {
    const first = fakeWallet()
    const second = fakeWallet()
    openWallet.mockResolvedValueOnce(first).mockResolvedValueOnce(second)
    let current = settings('https://a.example/')
    const source = createWalletSource(() => current)

    await source.get()
    current = settings('https://b.example/')
    await source.close()
    expect(first.close).toHaveBeenCalledTimes(1)
    expect(await source.get()).toBe(second)
    expect(browserPlatform).toHaveBeenLastCalledWith({ proxyUrl: 'https://b.example/' })
  })

  it('does nothing when closing a wallet that was never opened', async () => {
    await expect(createWalletSource(() => settings('')).close()).resolves.toBeUndefined()
  })

  it('does not cache a failed open', async () => {
    const wallet = fakeWallet()
    openWallet.mockRejectedValueOnce(new Error('store locked')).mockResolvedValueOnce(wallet)
    const source = createWalletSource(() => settings(''))
    await expect(source.get()).rejects.toThrow('store locked')
    expect(await source.get()).toBe(wallet)
  })
})

describe('fetchAnchor', () => {
  it("fetches through the browser platform's fetch, so the proxy setting applies", async () => {
    const fetched = { anchor, issuedAt: '', expiresAt: '' }
    fetchTrustAnchor.mockResolvedValue(fetched)

    expect(
      await fetchAnchor(' https://anchor.example ', { proxyUrl: 'https://proxy.example/', allowInsecureHttp: true }),
    ).toBe(fetched)
    expect(browserPlatform).toHaveBeenCalledWith({ proxyUrl: 'https://proxy.example/' })
    expect(fetchTrustAnchor).toHaveBeenCalledWith('https://anchor.example', {
      fetch: platformFetch,
      allowInsecureHttp: true,
    })
    expect(openWallet).not.toHaveBeenCalled()
  })
})
