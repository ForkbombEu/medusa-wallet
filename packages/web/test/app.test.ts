import defaults from '@medusa-wallet/config/defaults.json'
import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { selfSignedCertificate } from '../../core/test/support/certificate.js'
import App from '../src/App.svelte'
import { loadPendingAuthorization, savePendingAuthorization } from '../src/lib/authorization.js'
import type { DeploymentAttester } from '../src/lib/deployment-attester.js'
import {
  DEFAULT_PROXY_URL,
  DEFAULT_SETTINGS,
  DEPLOYMENT,
  DEPLOYMENT_ATTESTER,
  loadSettings,
  SETTINGS_KEY,
  type Settings,
} from '../src/lib/settings.js'
import type { WalletSource } from '../src/lib/wallet.js'
import { credential, exchange, session, stubWallet } from './support.js'

const DEFAULT_FEDERATION_TRUST_ANCHORS = defaults.federation.trustAnchors

const summary = { subject: '', issuer: '', notBefore: '2026-12-22T00:00:00Z', notAfter: '2036-12-19T00:00:00Z' }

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
    expect(screen.getByLabelText('Request deeplink')).toBeTruthy()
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
    const findings = screen.getByRole('region', { name: 'Findings' })
    const strict = within(findings).getByRole('switch', { name: 'Strict mode' }) as HTMLInputElement
    expect(strict.checked).toBe(false)
    await user.click(strict)
    const areas = within(findings).getByRole('group', { name: 'Strict mode applies to' })
    expect((within(areas).getByRole('switch', { name: 'Credential status' }) as HTMLInputElement).checked).toBe(true)
    await user.click(within(areas).getByRole('switch', { name: 'Presentation' }))
    await user.click(within(areas).getByRole('switch', { name: 'Trust (issuers and verifiers)' }))
    const level = within(findings).getByRole('radiogroup', { name: 'Findings shown' })
    expect((within(level).getByRole('radio', { name: 'Warning' }) as HTMLInputElement).checked).toBe(true)
    await user.click(within(level).getByRole('radio', { name: 'Info' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    const saved = {
      proxyUrl: 'http://localhost:8787/',
      allowInsecureHttp: true,
      federation: true,
      trustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS,
      issuerTrustAnchors: [],
      verifierTrustAnchors: [],
      verifierTrustedClientIds: [],
      verifierAttesters: [],
      walletProviders: ['https://wallet-provider.eudiw.dev/key-attestation/jwk-set'],
      walletProvider: 'https://wallet-provider.eudiw.dev/key-attestation/jwk-set',
      findingsLevel: 'info',
      strict: true,
      // In the order of core's areas, whatever order they were chosen in.
      strictAreas: ['status', 'trust', 'presentation'],
      requestUriPost: { walletMetadata: true, walletNonce: true, encryption: true },
      scopes: {},
    }
    expect(JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? '')).toEqual(saved)
    expect(close).toHaveBeenCalledTimes(1)

    await user.click(screen.getByRole('link', { name: 'Home' }))
    await screen.findByText('No issuances yet')
    expect(seen.at(-1)).toEqual(saved)

    // A fresh page load reads the stored settings back.
    view.unmount()
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    expect(((await screen.findByLabelText('CORS proxy URL')) as HTMLInputElement).value).toBe('http://localhost:8787/')
    expect((screen.getByRole('switch', { name: 'Allow insecure http' }) as HTMLInputElement).checked).toBe(true)
    expect((screen.getByRole('switch', { name: 'Strict mode' }) as HTMLInputElement).checked).toBe(true)
    expect((screen.getByRole('switch', { name: 'Presentation' }) as HTMLInputElement).checked).toBe(true)
    expect((screen.getByRole('radio', { name: 'Info' }) as HTMLInputElement).checked).toBe(true)
    expect(loadSettings().allowInsecureHttp).toBe(true)
  })

  it('shows the default federation, checked, with the thumbprint of each pinned key', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })

    const federation = within(await screen.findByRole('region', { name: /^Federation/ }))
    expect((federation.getByRole('switch', { name: 'Check issuer trust' }) as HTMLInputElement).checked).toBe(true)
    const [row] = within(federation.getByRole('table', { name: 'Trust anchors' }))
      .getAllByRole('row')
      .slice(1)
    expect(row?.textContent).toContain('https://federation.credimi.io')
    const kid = '95J7AyYs3Z8iG76fb5SWoBAKxlMckr6QV_fJ_Qnx9bo'
    expect(row?.textContent).toContain(`Key ${kid}`)
    expect(await within(row as HTMLElement).findByText(`SHA-256 thumbprint ${kid}`)).toBeTruthy()
    // Already the default: nothing to restore.
    expect(federation.queryByRole('button', { name: 'Restore default' })).toBeNull()
  })

  it('replaces the default federation with an anchor given with its JWKS, then restores it', async () => {
    location.hash = '#/settings'
    const { source, seen, stub } = fakeSource()
    stub.list.mockResolvedValue([])
    render(App, { source })
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Remove https://federation.credimi.io' }))
    expect(screen.getByText('No trust anchors')).toBeTruthy()

    await user.type(screen.getByLabelText('Entity identifier'), 'https://anchor.example')
    const jwks = screen.getByLabelText('JWKS')
    await user.click(jwks)
    await user.paste('{"keys":[]}')
    expect(screen.getByText('The JWKS of https://anchor.example has no keys.')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Add' }) as HTMLButtonElement).disabled).toBe(true)

    const anchor = {
      entityId: 'https://anchor.example',
      jwks: { keys: [{ kty: 'EC', kid: 'k1', crv: 'P-256', x: 'x', y: 'y' }] },
    }
    await user.clear(jwks)
    await user.click(jwks)
    await user.paste(JSON.stringify(anchor.jwks))
    expect(screen.getByText('Keys to pin')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Add' }))
    expect(screen.getByRole('button', { name: 'Remove https://anchor.example' })).toBeTruthy()
    expect((screen.getByLabelText('Entity identifier') as HTMLInputElement).value).toBe('')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().trustAnchors).toEqual([anchor])
    await user.click(screen.getByRole('link', { name: 'Home' }))
    await screen.findByText('No issuances yet')
    expect(seen.at(-1)?.trustAnchors).toEqual([anchor])

    await user.click(screen.getByRole('link', { name: 'Settings' }))
    await user.click(await screen.findByRole('button', { name: 'Restore default' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().trustAnchors).toEqual(DEFAULT_FEDERATION_TRUST_ANCHORS)
  })

  it('turns the issuer trust check off', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    await user.click(await screen.findByRole('switch', { name: 'Check issuer trust' }))
    expect(screen.getByText(/Off: the wallet sends no federation request/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings()).toMatchObject({ federation: false, trustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS })
  })

  it("fetches an anchor's keys through the proxy in the form, for the user to check before adding them", async () => {
    location.hash = '#/settings'
    const anchor = {
      entityId: 'https://anchor.example',
      jwks: { keys: [{ kty: 'EC', kid: 'fetched', crv: 'P-256', x: 'x', y: 'y' }] },
    }
    const fetchAnchor = vi
      .fn()
      .mockRejectedValueOnce(new Error('https://anchor.example publishes no Entity Configuration (HTTP 404)'))
      .mockResolvedValueOnce({ anchor, issuedAt: '2026-12-09T13:18:26.000Z', expiresAt: '2026-12-10T13:18:26.000Z' })
    render(App, { source: fakeSource().source, fetchAnchor })
    const user = userEvent.setup()

    await user.type(await screen.findByLabelText('Entity identifier'), 'https://anchor.example')
    await user.click(screen.getByRole('button', { name: 'Fetch keys' }))
    expect(await screen.findByText('The keys could not be fetched')).toBeTruthy()
    expect(screen.getByText('https://anchor.example publishes no Entity Configuration (HTTP 404).')).toBeTruthy()

    await user.click(screen.getByRole('button', { name: 'Fetch keys' }))
    expect(await screen.findByText('Check these keys before you add them')).toBeTruthy()
    expect(fetchAnchor).toHaveBeenLastCalledWith('https://anchor.example', {
      proxyUrl: DEFAULT_PROXY_URL,
      allowInsecureHttp: false,
    })
    expect(JSON.parse((screen.getByLabelText('JWKS') as HTMLTextAreaElement).value)).toEqual(anchor.jwks)
    expect(screen.queryByText('The keys could not be fetched')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Add' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().trustAnchors).toEqual([...DEFAULT_FEDERATION_TRUST_ANCHORS, anchor])
  })

  it('adds a verifier trust anchor in Settings, and the wallet opens with it', async () => {
    location.hash = '#/settings'
    const certificate = selfSignedCertificate('Verifier CA')
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    expect(await screen.findByText('No verifier trust anchors')).toBeTruthy()
    const section = screen.getByRole('region', { name: 'Verifier trust' })
    expect(section.textContent?.replace(/\s+/g, ' ')).toContain(
      "without anchors an x509 request's chain cannot be validated, and with anchors it must reach one of them: an error otherwise (OpenID4VP 1.0 §5.9.3).",
    )
    const field = within(section).getByLabelText('Certificate') as HTMLTextAreaElement
    await user.type(field, 'not a certificate!')
    expect(within(section).getByText('Paste a certificate, PEM or base64 DER.')).toBeTruthy()
    await user.clear(field)
    await user.click(field)
    await user.paste(certificate)
    await user.click(within(section).getByRole('button', { name: 'Add certificate' }))
    expect(within(section).getByText(/Verifier CA/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().verifierTrustAnchors).toEqual([certificate])
  })

  it('adds an issuer trust anchor in Settings, removes it, and saves it', async () => {
    location.hash = '#/settings'
    const certificate = selfSignedCertificate('Issuer CA')
    const other = selfSignedCertificate('Other CA')
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    expect(await screen.findByText('No issuer trust anchors')).toBeTruthy()
    const section = screen.getByRole('region', { name: 'Issuer trust' })
    const field = within(section).getByLabelText('Certificate') as HTMLTextAreaElement
    for (const anchor of [certificate, other]) {
      await user.click(field)
      await user.paste(anchor)
      await user.click(within(section).getByRole('button', { name: 'Add certificate' }))
    }
    await user.click(field)
    await user.paste(certificate)
    expect(within(section).getByText('This certificate is an issuer trust anchor already.')).toBeTruthy()
    await user.click(within(section).getByRole('button', { name: 'Clear' }))
    await user.click(within(section).getByRole('button', { name: /^Remove .*Other CA/ }))
    expect(within(section).queryByText(/Other CA/)).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().issuerTrustAnchors).toEqual([certificate])
    expect(loadSettings().verifierTrustAnchors).toEqual([])
  })

  it('adds and removes trusted verifier client ids in Settings, refusing duplicates, and restores none', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    expect(await screen.findByText('No trusted client identifiers')).toBeTruthy()
    const section = screen.getByRole('region', { name: 'Verifier trust' })
    const field = within(section).getByLabelText('Client identifier') as HTMLInputElement
    const add = within(section).getByRole('button', { name: 'Add client id' }) as HTMLButtonElement
    await user.type(field, 'redirect_uri:https://verifier.example/cb')
    expect(within(section).getByText(/^A redirect_uri client id cannot be trusted/)).toBeTruthy()
    expect(field.getAttribute('aria-invalid')).toBe('true')
    expect(add.disabled).toBe(true)
    await user.clear(field)
    await user.type(field, 'x509_san_dns:verifier.example')
    await user.click(add)
    // Enter adds the client id, and does not save the settings.
    await user.type(field, 'x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk{Enter}')
    expect(localStorage.getItem(SETTINGS_KEY)).toBeNull()
    expect(within(section).getByRole('cell', { name: 'x509_san_dns:verifier.example' })).toBeTruthy()
    await user.type(field, 'x509_san_dns:verifier.example')
    expect(within(section).getByText('x509_san_dns:verifier.example is a trusted client id already.')).toBeTruthy()
    await user.clear(field)
    await user.click(within(section).getByRole('button', { name: 'Remove x509_san_dns:verifier.example' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().verifierTrustedClientIds).toEqual(['x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk'])
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(screen.getByText('No trusted client identifiers')).toBeTruthy()
  })

  it('adds a wallet provider in Settings, chooses who signs key attestations, and restores the default', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const eudi = 'https://wallet-provider.eudiw.dev/key-attestation/jwk-set'
    const own = "Medusa's own test attester (self-signed)"

    const section = await screen.findByRole('region', { name: 'Key attestation' })
    const choice = within(section).getByLabelText('Key attestations signed by') as HTMLSelectElement
    const chosen = () => choice.selectedOptions[0]?.textContent
    expect(chosen()).toBe(eudi)
    expect(within(section).getByText(/Each new holder public key is sent to this provider/)).toBeTruthy()

    const field = within(section).getByLabelText('Key attestation URL') as HTMLInputElement
    const add = within(section).getByRole('button', { name: 'Add provider' }) as HTMLButtonElement
    await user.type(field, 'http://provider.example/keys')
    expect(within(section).getByText('http://provider.example/keys is not an https URL.')).toBeTruthy()
    expect(field.getAttribute('aria-invalid')).toBe('true')
    expect(add.disabled).toBe(true)
    await user.clear(field)
    await user.type(field, eudi)
    expect(within(section).getByText(`${eudi} is a wallet provider already.`)).toBeTruthy()
    await user.clear(field)
    // Enter adds the provider without choosing it, and does not save the settings.
    await user.type(field, 'https://provider.example/keys{Enter}')
    expect(localStorage.getItem(SETTINGS_KEY)).toBeNull()
    expect(chosen()).toBe(eudi)
    await user.selectOptions(choice, 'https://provider.example/keys')
    await user.click(within(section).getByRole('button', { name: `Remove ${eudi}` }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings()).toMatchObject({
      walletProviders: ['https://provider.example/keys'],
      walletProvider: 'https://provider.example/keys',
    })

    // Removing the provider in use leaves medusa's own attester, which the choice shows.
    await user.click(within(section).getByRole('button', { name: 'Remove https://provider.example/keys' }))
    expect(within(section).getByText('No wallet providers')).toBeTruthy()
    expect(chosen()).toBe(own)
    expect(within(section).getByText(/no request leaves for a provider/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(loadSettings()).toMatchObject({ walletProviders: [], walletProvider: null })

    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(chosen()).toBe(eudi)
  })

  it("offers this deployment's attester with its certificate, and stores it when chosen", async () => {
    const user = userEvent.setup()
    const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
    const readAttester = async (): Promise<DeploymentAttester> => ({
      state: 'available',
      certificate: { anchor: 'MIIB', summary: { ...summary, subject: 'CN=Shared' } },
      pem,
      fingerprint: 'AA:BB',
    })
    location.hash = '#/settings'
    render(App, { source: fakeSource().source, readAttester })

    const section = await screen.findByRole('region', { name: 'Key attestation' })
    const table = await within(section).findByRole('table', { name: "This deployment's attester certificate" })
    expect(table.textContent).toContain('CN=Shared')
    expect(table.textContent).toContain('AA:BB')
    expect(within(section).getByText('Its private key is public')).toBeTruthy()
    // The default stays the EUDI wallet provider.
    const choice = within(section).getByLabelText('Key attestations signed by') as HTMLSelectElement
    expect(choice.value).toBe(DEFAULT_SETTINGS.walletProvider)
    await user.click(within(section).getByRole('button', { name: 'Copy certificate' }))
    expect(await within(section).findByText('Copied')).toBeTruthy()
    expect(await navigator.clipboard.readText()).toBe(pem)

    await user.selectOptions(choice, DEPLOYMENT_ATTESTER)
    expect(within(section).getByText(/signs with the key this site gives everyone/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(loadSettings().walletProvider).toBe(DEPLOYMENT)
  })

  it.each<[DeploymentAttester, RegExp]>([
    [{ state: 'absent' }, /This deployment serves no key attester of its own/],
    [{ state: 'unusable', problem: 'it has no certificate' }, /cannot be used: it has no certificate/],
  ])("does not offer this deployment's attester when it is $state, and says why", async (attester, reason) => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source, readAttester: async () => attester })

    const section = await screen.findByRole('region', { name: 'Key attestation' })
    expect(await within(section).findByText(reason)).toBeTruthy()
    expect(within(section).queryByRole('option', { name: DEPLOYMENT_ATTESTER })).toBeNull()
    expect(within(section).queryByText('The chosen attester is not available')).toBeNull()
  })

  it("keeps showing this deployment's attester as chosen when it is no longer served, with a warning", async () => {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify({ walletProviders: [], walletProvider: DEPLOYMENT }))
    location.hash = '#/settings'
    render(App, { source: fakeSource().source, readAttester: async () => ({ state: 'absent' }) })

    const section = await screen.findByRole('region', { name: 'Key attestation' })
    expect(await within(section).findByText('The chosen attester is not available')).toBeTruthy()
    const choice = within(section).getByLabelText('Key attestations signed by') as HTMLSelectElement
    expect(choice.selectedOptions[0]?.textContent).toBe(DEPLOYMENT_ATTESTER)
  })

  it('does not save a plain-http wallet provider once insecure http is no longer allowed', async () => {
    const plain = 'http://localhost:8080/keys'
    localStorage.setItem(
      SETTINGS_KEY,
      JSON.stringify({ allowInsecureHttp: true, walletProviders: [plain], walletProvider: plain }),
    )
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    await user.click(await screen.findByRole('switch', { name: 'Allow insecure http' }))

    expect(screen.getByText('A wallet provider is not usable')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('adds and removes verifier attesters in Settings, refusing one it cannot use, and restores none', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()

    expect(await screen.findByText('No verifier attesters')).toBeTruthy()
    const section = screen.getByRole('region', { name: 'Verifier trust' })
    const issuer = within(section).getByLabelText('Issuer') as HTMLInputElement
    const jwks = within(section).getByLabelText('Attester JWKS') as HTMLTextAreaElement
    const add = within(section).getByRole('button', { name: 'Add attester' }) as HTMLButtonElement
    await user.type(issuer, 'https://attester.example')
    await user.click(jwks)
    await user.paste('{ "keys": [{ "kty": "EC", "kid": "a1", "crv": "P-256", "d": "secret" }] }')
    expect(
      within(section).getByText('The JWKS of https://attester.example: key 0 holds private key material.'),
    ).toBeTruthy()
    expect(jwks.getAttribute('aria-invalid')).toBe('true')
    expect(add.disabled).toBe(true)
    await user.clear(jwks)
    await user.click(jwks)
    await user.paste('{ "keys": [{ "kty": "EC", "kid": "a1", "crv": "P-256", "x": "x", "y": "y" }] }')
    await user.click(add)
    expect(within(section).getByRole('cell', { name: 'https://attester.example' })).toBeTruthy()
    expect(within(section).getByText('Key a1')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().verifierAttesters).toEqual([
      { issuer: 'https://attester.example', jwks: { keys: [{ kty: 'EC', kid: 'a1', crv: 'P-256', x: 'x', y: 'y' }] } },
    ])
    await user.click(within(section).getByRole('button', { name: 'Remove https://attester.example' }))
    expect(screen.getByText('No verifier attesters')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(screen.getByText('No verifier attesters')).toBeTruthy()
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

  it('turns parts of the request_uri POST off for negative tests, and restores them', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const section = await screen.findByRole('region', { name: 'Request URI POST' })
    const sent = within(section).getByRole('group', { name: 'Send' })
    const [metadata, encryption, nonce] = within(sent).getAllByRole('switch') as HTMLInputElement[]
    expect([metadata, encryption, nonce].map((item) => item?.checked)).toEqual([true, true, true])
    await user.click(nonce as HTMLInputElement)
    await user.click(metadata as HTMLInputElement)
    // No wallet_metadata, nowhere to put a key.
    expect(encryption?.disabled).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? '').requestUriPost).toEqual({
      walletMetadata: false,
      walletNonce: false,
      encryption: true,
    })
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect([metadata, encryption, nonce].map((item) => item?.checked)).toEqual([true, true, true])
  })

  it('maps OpenID4VP scopes to DCQL queries, refusing what is not a map of queries', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const scopes = (await screen.findByLabelText('Scopes')) as HTMLTextAreaElement
    expect(scopes.value).toBe('')
    await user.click(scopes)
    await user.paste('{ "pid": {} }')
    expect(screen.getByText('The query for pid is not a DCQL query: give an object with "credentials".')).toBeTruthy()
    expect(scopes.getAttribute('aria-invalid')).toBe('true')
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true)

    await user.clear(scopes)
    await user.click(scopes)
    await user.paste('{ "pid": { "credentials": [{ "id": "pid", "format": "dc+sd-jwt" }] } }')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Settings saved')).toBeTruthy()
    expect(loadSettings().scopes).toEqual({ pid: { credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] } })
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(scopes.value).toBe('')
  })

  it('restores the defaults without saving them', async () => {
    location.hash = '#/settings'
    render(App, { source: fakeSource().source })
    const user = userEvent.setup()
    const proxy = (await screen.findByLabelText('CORS proxy URL')) as HTMLInputElement
    await user.clear(proxy)
    await user.type(proxy, 'https://other.example/')
    const strict = screen.getByRole('switch', { name: 'Strict mode' }) as HTMLInputElement
    await user.click(strict)
    expect(screen.getByText(/^On: an error finding in one of the areas below refuses the flow/)).toBeTruthy()
    const trust = screen.getByRole('switch', { name: 'Trust (issuers and verifiers)' }) as HTMLInputElement
    await user.click(trust)
    const errors = screen.getByRole('radio', { name: 'Error' }) as HTMLInputElement
    await user.click(errors)
    expect(screen.getByText('Errors only: what breaks a MUST of the specification.')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Restore defaults' }))
    expect(proxy.value).toBe(DEFAULT_PROXY_URL)
    expect(strict.checked).toBe(false)
    expect(trust.checked).toBe(false)
    expect((screen.getByRole('radio', { name: 'Warning' }) as HTMLInputElement).checked).toBe(true)
    expect(screen.getByText(/^Off: every finding is reported/)).toBeTruthy()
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
