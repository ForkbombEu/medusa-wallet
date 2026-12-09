import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../src/App.svelte'
import { loadPendingAuthorization, savePendingAuthorization } from '../src/lib/authorization.js'
import { DEFAULT_PROXY_URL, loadSettings, SETTINGS_KEY, type Settings } from '../src/lib/settings.js'
import type { WalletSource } from '../src/lib/wallet.js'
import { credential, exchange, session, stubWallet } from './support.js'

function fakeSource() {
  const wallet = stubWallet()
  const seen: Settings[] = []
  const close = vi.fn().mockResolvedValue(undefined)
  const source = (getSettings: () => Settings): WalletSource => ({
    get: () => {
      seen.push({ ...getSettings() })
      return wallet.getWallet()
    },
    close,
  })
  return { ...wallet, source, seen, close }
}

beforeEach(() => {
  localStorage.clear()
  location.hash = ''
})
afterEach(() => localStorage.clear())

describe('App', () => {
  it('wraps every page in the Credimi chrome', () => {
    render(App, { source: fakeSource().source })
    expect(screen.getAllByRole('img', { name: 'Credimi' })).toHaveLength(2)
    expect(screen.getByText('Medusa wallet')).toBeTruthy()
    const strips = screen.getAllByText(/This app is part of/)
    expect(strips).toHaveLength(2)
    for (const link of screen.getAllByRole('link', { name: 'Credimi' })) {
      expect(link.getAttribute('href')).toBe('https://credimi.io')
      expect(link.getAttribute('target')).toBe('_blank')
      expect(link.getAttribute('rel')).toBe('noopener')
    }
    expect(screen.getByRole('link', { name: 'ForkBomb BV' }).getAttribute('href')).toBe('https://forkbomb.solutions/')
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Get a credential or verify it')
    expect(screen.getByRole('link', { name: 'Skip to content' })).toBeTruthy()
  })

  it('navigates between screens by hash and marks the current one', async () => {
    const { stub, source } = fakeSource()
    stub.list.mockResolvedValue([credential()])
    stub.get.mockResolvedValue(credential())
    stub.exchanges.list.mockResolvedValue([exchange()])
    stub.exchanges.get.mockResolvedValue(exchange())
    render(App, { source })
    const nav = within(screen.getByRole('navigation', { name: 'Main' }))
    expect(nav.getAllByRole('link').map((link) => link.textContent)).toEqual([
      'Home',
      'Issuance',
      'Verification',
      'Settings',
    ])
    expect(nav.getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBe('page')

    const user = userEvent.setup()
    await user.click(nav.getByRole('link', { name: 'Issuance' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Receive a credential' })).toBeTruthy()
    expect(nav.getByRole('link', { name: 'Issuance' }).getAttribute('aria-current')).toBe('page')

    await user.click(nav.getByRole('link', { name: 'Verification' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Verify a credential' })).toBeTruthy()
    expect(screen.getByText('Verification is coming soon')).toBeTruthy()
    expect(nav.getByRole('link', { name: 'Verification' }).getAttribute('aria-current')).toBe('page')

    await user.click(nav.getByRole('link', { name: 'Home' }))
    await user.click(await screen.findByRole('tab', { name: /Verifications/ }))
    expect(await screen.findByText('No verifications yet')).toBeTruthy()
    expect(screen.getByRole('tab', { name: /Verifications/ }).getAttribute('aria-selected')).toBe('true')
    await user.click(screen.getByRole('tab', { name: /Issuances/ }))

    await user.click(await screen.findByRole('link', { name: /^Log of urn:eudi:pid:1/ }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Exchange log' })).toBeTruthy()
    expect(nav.getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBe('page')
    await user.click(await screen.findByRole('link', { name: 'See the credential' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'urn:eudi:pid:1' })).toBeTruthy()

    await user.click(nav.getByRole('link', { name: 'Home' }))
    await user.click(await screen.findByRole('link', { name: 'urn:eudi:pid:1' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'urn:eudi:pid:1' })).toBeTruthy()
    expect(nav.getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBe('page')

    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))
    expect(await screen.findByRole('tab', { name: /Issuances/ })).toBeTruthy()
    expect(location.hash).toBe('#/issuances')
  })

  it('carries a credential_deleted the issuer did not get from the credential page to Home, until it is left', async () => {
    const { stub, source } = fakeSource()
    stub.get.mockResolvedValue(credential())
    stub.delete.mockResolvedValue({
      credentialId: 'cred-1',
      event: 'credential_deleted' as const,
      exchangeId: 'n-1',
      error: { name: 'IssuanceError', message: 'Notification (credential_deleted) failed: expired (HTTP 401)' },
    })
    location.hash = '#/credentials/cred-1'
    render(App, { source })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }))
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    expect(await screen.findByText('The issuer was not notified')).toBeTruthy()
    expect(location.hash).toBe('#/issuances')
    location.hash = '#/settings'
    await screen.findByRole('heading', { level: 1, name: 'Settings' })
    location.hash = '#/issuances'
    await screen.findByRole('tab', { name: /Issuances/ })
    expect(screen.queryByText('The issuer was not notified')).toBeNull()
  })

  it('completes a login on the callback page once, at #/receive, with the code out of the address bar', async () => {
    const { stub, source } = fakeSource()
    stub.completeAuthorization.mockResolvedValue([credential()])
    savePendingAuthorization(session())
    // A static host serves callback/index.html at /callback/.
    history.replaceState(null, '', '/callback/?code=abc&iss=https%3A%2F%2Fissuer.example')
    try {
      render(App, { source })

      expect(location.pathname).toBe('/')
      expect(location.search).toBe('')
      expect(location.hash).toBe('#/receive')
      expect(await screen.findByText('1 credential received')).toBeTruthy()
      expect(stub.completeAuthorization).toHaveBeenCalledWith(
        session(),
        `${location.origin}/callback?code=abc&iss=https%3A%2F%2Fissuer.example`,
      )
      expect(loadPendingAuthorization()).toBeUndefined()

      const user = userEvent.setup()
      const nav = within(screen.getByRole('navigation', { name: 'Main' }))
      await user.click(nav.getByRole('link', { name: 'Home' }))
      await user.click(nav.getByRole('link', { name: 'Issuance' }))
      expect(await screen.findByRole('heading', { level: 1, name: 'Receive a credential' })).toBeTruthy()
      expect(screen.queryByText('No login waiting')).toBeNull()
      expect(stub.completeAuthorization).toHaveBeenCalledTimes(1)
    } finally {
      history.replaceState(null, '', '/')
      sessionStorage.clear()
    }
  })
})

describe('Settings', () => {
  it('starts from the default proxy and warns that the proxy sees tokens and credentials', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const proxy = (await screen.findByLabelText('CORS proxy URL')) as HTMLInputElement
    expect(proxy.value).toBe(DEFAULT_PROXY_URL)
    expect(screen.getByText('The proxy sees everything')).toBeTruthy()
    expect(screen.getByText(/access tokens and the credentials you receive/)).toBeTruthy()
    expect((screen.getByRole('switch', { name: 'Allow insecure http' }) as HTMLInputElement).checked).toBe(false)
  })

  it('persists settings to localStorage, closes the wallet and uses them on next use', async () => {
    location.hash = '#/settings'
    const { source, close, seen, stub } = fakeSource()
    stub.list.mockResolvedValue([])
    const view = render(App, { source })
    const user = userEvent.setup()

    const proxy = await screen.findByLabelText('CORS proxy URL')
    await user.clear(proxy)
    await user.type(proxy, ' http://localhost:8787/ ')
    await user.click(screen.getByRole('switch', { name: 'Allow insecure http' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? '')).toEqual({
      proxyUrl: 'http://localhost:8787/',
      allowInsecureHttp: true,
      trustAnchors: '',
    })
    expect(close).toHaveBeenCalledTimes(1)

    await user.click(screen.getByRole('link', { name: 'Home' }))
    await screen.findByText('No issuances yet')
    expect(seen.at(-1)).toEqual({ proxyUrl: 'http://localhost:8787/', allowInsecureHttp: true, trustAnchors: '' })

    // A fresh page load reads the stored settings back.
    view.unmount()
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    expect(((await screen.findByLabelText('CORS proxy URL')) as HTMLInputElement).value).toBe('http://localhost:8787/')
    expect((screen.getByRole('switch', { name: 'Allow insecure http' }) as HTMLInputElement).checked).toBe(true)
    expect(loadSettings().allowInsecureHttp).toBe(true)
  })

  it('adds trust anchors given with their JWKS, and refuses one without keys', async () => {
    location.hash = '#/settings'
    const { source, seen, stub } = fakeSource()
    stub.list.mockResolvedValue([])
    render(App, { source })
    const user = userEvent.setup()
    expect(screen.getAllByText('https://federation.credimi.io')).not.toEqual([])

    const anchors = await screen.findByLabelText('More trust anchors')
    await user.click(anchors)
    await user.paste('[{"entityId":"https://anchor.example","jwks":{"keys":[]}}]')
    expect(screen.getByText('The JWKS of https://anchor.example has no keys.')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true)

    await user.clear(anchors)
    const anchor = {
      entityId: 'https://anchor.example',
      jwks: { keys: [{ kty: 'EC', kid: 'k1', crv: 'P-256', x: 'x', y: 'y' }] },
    }
    await user.click(anchors)
    await user.paste(JSON.stringify([anchor]))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(JSON.parse(loadSettings().trustAnchors)).toEqual([anchor])
    await user.click(screen.getByRole('link', { name: 'Home' }))
    await screen.findByText('No issuances yet')
    expect(JSON.parse(seen.at(-1)?.trustAnchors ?? '')).toEqual([anchor])
  })

  it('refuses an invalid proxy URL', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const proxy = await screen.findByLabelText('CORS proxy URL')
    await user.clear(proxy)
    await user.type(proxy, 'not a url')

    expect(screen.getByText(/Enter a full URL/)).toBeTruthy()
    expect(proxy.getAttribute('aria-invalid')).toBe('true')
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true)
    expect(localStorage.getItem(SETTINGS_KEY)).toBeNull()
  })

  it('accepts an empty proxy URL, which sends requests directly', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    await user.clear(await screen.findByLabelText('CORS proxy URL'))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().proxyUrl).toBe('')
  })

  it('restores the defaults without saving them', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const proxy = (await screen.findByLabelText('CORS proxy URL')) as HTMLInputElement
    await user.clear(proxy)
    await user.type(proxy, 'https://other.example/')
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(proxy.value).toBe(DEFAULT_PROXY_URL)
  })

  it('says so when the browser refuses to store the settings', async () => {
    location.hash = '#/settings'
    const setItem = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Settings not stored')).toBeTruthy()
    setItem.mockRestore()
  })
})
