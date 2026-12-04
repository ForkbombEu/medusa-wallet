import { beforeEach, describe, expect, it, vi } from 'vitest'

const { openWallet, browserPlatform } = vi.hoisted(() => ({
  openWallet: vi.fn(),
  browserPlatform: vi.fn((options: unknown) => ({ platform: options })),
}))
vi.mock('@medusa-wallet/core', () => ({ openWallet }))
vi.mock('@medusa-wallet/browser', () => ({ browserPlatform }))

const { createWalletSource } = await import('../src/lib/wallet.js')

function fakeWallet() {
  return { credentials: {}, issuance: {}, close: vi.fn().mockResolvedValue(undefined) }
}

beforeEach(() => {
  openWallet.mockReset()
  browserPlatform.mockClear()
})

describe('createWalletSource', () => {
  it('opens the browser wallet lazily, once, with the proxy and insecure-http settings', async () => {
    const wallet = fakeWallet()
    openWallet.mockResolvedValue(wallet)
    const source = createWalletSource(() => ({ proxyUrl: ' https://it.proxy.credimi.io/ ', allowInsecureHttp: true }))
    expect(openWallet).not.toHaveBeenCalled()

    expect(await source.get()).toBe(wallet)
    expect(await source.get()).toBe(wallet)
    expect(openWallet).toHaveBeenCalledTimes(1)
    expect(browserPlatform).toHaveBeenCalledWith({ proxyUrl: 'https://it.proxy.credimi.io/' })
    expect(openWallet).toHaveBeenCalledWith({
      platform: { platform: { proxyUrl: 'https://it.proxy.credimi.io/' } },
      allowInsecureHttp: true,
    })
  })

  it('leaves the proxy out when the setting is empty', async () => {
    openWallet.mockResolvedValue(fakeWallet())
    await createWalletSource(() => ({ proxyUrl: '  ', allowInsecureHttp: false })).get()
    expect(browserPlatform).toHaveBeenCalledWith({})
  })

  it('closes the wallet and reopens it with the new settings', async () => {
    const first = fakeWallet()
    const second = fakeWallet()
    openWallet.mockResolvedValueOnce(first).mockResolvedValueOnce(second)
    let settings = { proxyUrl: 'https://a.example/', allowInsecureHttp: false }
    const source = createWalletSource(() => settings)

    await source.get()
    settings = { proxyUrl: 'https://b.example/', allowInsecureHttp: false }
    await source.close()
    expect(first.close).toHaveBeenCalledTimes(1)
    expect(await source.get()).toBe(second)
    expect(browserPlatform).toHaveBeenLastCalledWith({ proxyUrl: 'https://b.example/' })
  })

  it('does nothing when closing a wallet that was never opened', async () => {
    await expect(
      createWalletSource(() => ({ proxyUrl: '', allowInsecureHttp: false })).close(),
    ).resolves.toBeUndefined()
  })

  it('does not cache a failed open', async () => {
    const wallet = fakeWallet()
    openWallet.mockRejectedValueOnce(new Error('store locked')).mockResolvedValueOnce(wallet)
    const source = createWalletSource(() => ({ proxyUrl: '', allowInsecureHttp: false }))
    await expect(source.get()).rejects.toThrow('store locked')
    expect(await source.get()).toBe(wallet)
  })
})
