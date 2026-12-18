import { IssuanceError, OfferResolutionError, type ResolvedOffer, TxCodeRequiredError } from '@medusa-wallet/core'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Receive from '../src/components/Receive.svelte'
import { loadPendingAuthorization, savePendingAuthorization } from '../src/lib/authorization.js'
import { credential, exchange, finding, offer, session, stubWallet } from './support.js'

async function paste(text = 'openid-credential-offer://?credential_offer_uri=https://issuer.example/o/1') {
  const user = userEvent.setup()
  await user.click(screen.getByLabelText('Offer deeplink'))
  await user.paste(text)
  await user.click(screen.getByRole('button', { name: 'Receive' }))
  return user
}

function setup(proxyUrl = 'https://it.proxy.credimi.io/') {
  const wallet = stubWallet()
  const navigate = vi.fn()
  render(Receive, { getWallet: wallet.getWallet, proxyUrl, navigate })
  return { ...wallet, navigate }
}

const AUTHORIZATION_URL = 'https://issuer.example/authorize?client_id=medusa-wallet&request_uri=urn%3Apar%3A1'
const REDIRECT_URL = `${location.origin}/callback?code=abc&iss=https%3A%2F%2Fissuer.example`

/** The page as the callback opens it: the authorization server's answer handed over by App. */
function callback(redirectUrl = REDIRECT_URL) {
  const wallet = stubWallet()
  const onredirecthandled = vi.fn()
  render(Receive, {
    getWallet: wallet.getWallet,
    proxyUrl: 'https://it.proxy.credimi.io/',
    redirectUrl,
    onredirecthandled,
  })
  return { ...wallet, onredirecthandled }
}

afterEach(() => sessionStorage.clear())

/** An offer of a PID in two formats. */
function twoConfigurations(grants: ResolvedOffer['grants'] = { preAuthorizedCode: { txCode: undefined } }) {
  return offer({
    credentialConfigurations: [
      { id: 'pid-sd-jwt', format: 'dc+sd-jwt', type: 'urn:eudi:pid:1' },
      { id: 'pid-mdoc', format: 'mso_mdoc', type: 'eu.europa.ec.eudi.pid.1' },
    ],
    grants,
  })
}

const configurationSwitch = (id: string) =>
  screen.getByRole('switch', { name: new RegExp(`^${id} `) }) as HTMLInputElement

/** The page's one primary action: Receive resolves the offer, and once a choice shows, requests what it holds. */
const receiveButton = () => screen.getByRole('button', { name: 'Receive' }) as HTMLButtonElement

describe('Receive', () => {
  it('disables Receive until there is an offer', () => {
    setup()
    expect((screen.getByRole('button', { name: 'Receive' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.queryByRole('button', { name: 'Inspect' })).toBeNull()
  })

  it('asks for the transaction code the offer declares before calling the issuer', async () => {
    const { stub } = setup()
    const resolved = offer({ grants: { preAuthorizedCode: { txCode: { inputMode: 'numeric', length: 4 } } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = await paste()

    const input = await screen.findByLabelText('Transaction code')
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
    expect(screen.getByText('4 digits')).toBeTruthy()
    await user.type(input, '1234')
    await user.click(screen.getByRole('button', { name: 'Receive with code' }))

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledTimes(1)
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, { txCode: '1234' })
  })

  it('marks a received credential kept unverified', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential({ verification: 'failed' })])
    await paste()

    const alert = (await screen.findByText('1 credential received')).closest('.alert') as HTMLElement
    expect(within(alert).getByText('Unverified')).toBeTruthy()
  })

  it('sends the proof type chosen under Advanced, and leaves it to core by default', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    const proofType = screen.getByRole('radiogroup', { name: 'Proof type' })
    expect((within(proofType).getByRole('radio', { name: 'Default' }) as HTMLInputElement).checked).toBe(true)
    await user.click(within(proofType).getByRole('radio', { name: 'Attestation' }))
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, { proofType: 'attestation' })
  })

  it('keeps the chosen proof type in the session of a login', async () => {
    const { stub } = setup()
    const resolved = offer({ grants: { authorizationCode: { issuerState: 'state-1' } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.startAuthorization.mockResolvedValue({ authorizationUrl: AUTHORIZATION_URL, session: session() })
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    await user.click(screen.getByRole('radio', { name: 'JWT' }))
    await paste()

    expect(await screen.findByText("Opening the issuer's login…")).toBeTruthy()
    expect(stub.startAuthorization).toHaveBeenCalledWith(resolved, {
      redirectUri: `${location.origin}/callback`,
      proofType: 'jwt',
    })
  })

  it('logs in at the issuer when the offer has only the authorization code grant, keeping the session', async () => {
    const { stub, navigate } = setup()
    const resolved = offer({ grants: { authorizationCode: { issuerState: 'state-1' } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.startAuthorization.mockResolvedValue({ authorizationUrl: AUTHORIZATION_URL, session: session() })
    await paste()

    expect(await screen.findByText("Opening the issuer's login…")).toBeTruthy()
    expect(stub.startAuthorization).toHaveBeenCalledWith(resolved, { redirectUri: `${location.origin}/callback` })
    expect(loadPendingAuthorization()).toEqual(session())
    expect(navigate).toHaveBeenCalledWith(AUTHORIZATION_URL)
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
    expect((screen.getByRole('button', { name: 'Receiving…' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('asks core to encrypt when the switch under Advanced is on', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    const encrypt = screen.getByRole('switch', { name: 'Encrypt the credential request and response' })
    expect((encrypt as HTMLInputElement).checked).toBe(false)
    await user.click(encrypt)
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, { encrypt: true })
  })

  it('asks core for authorization details when the switch under Advanced is on, after the other options', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    const switches = screen.getAllByRole('switch')
    const details = screen.getByRole('switch', { name: 'Request by credential identifier (authorization_details)' })
    expect(switches.at(-1)).toBe(details)
    expect((details as HTMLInputElement).checked).toBe(false)
    await user.click(details)
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, { authorizationDetails: true })
  })

  it('keeps authorization details with the login session of the authorization code flow', async () => {
    const { stub } = setup()
    const resolved = offer({ grants: { authorizationCode: { issuerState: 'state-1' } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.startAuthorization.mockResolvedValue({ authorizationUrl: AUTHORIZATION_URL, session: session() })
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    await user.click(screen.getByRole('switch', { name: 'Request by credential identifier (authorization_details)' }))
    await paste()

    expect(await screen.findByText("Opening the issuer's login…")).toBeTruthy()
    expect(stub.startAuthorization).toHaveBeenCalledWith(resolved, {
      redirectUri: `${location.origin}/callback`,
      authorizationDetails: true,
    })
  })

  it('keeps encryption and the proof type with the login session of the authorization code flow', async () => {
    const { stub, navigate } = setup()
    const resolved = offer({ grants: { authorizationCode: { issuerState: 'state-1' } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.startAuthorization.mockResolvedValue({ authorizationUrl: AUTHORIZATION_URL, session: session() })
    const user = userEvent.setup()
    await user.click(screen.getByText('Advanced'))
    await user.click(screen.getByRole('radio', { name: 'Attestation' }))
    await user.click(screen.getByRole('switch', { name: 'Encrypt the credential request and response' }))
    await paste()

    expect(await screen.findByText("Opening the issuer's login…")).toBeTruthy()
    expect(stub.startAuthorization).toHaveBeenCalledWith(resolved, {
      redirectUri: `${location.origin}/callback`,
      proofType: 'attestation',
      encrypt: true,
    })
    expect(navigate).toHaveBeenCalledWith(AUTHORIZATION_URL)
  })

  it('prefers the pre-authorized flow when the offer has both grants', async () => {
    const { stub, navigate } = setup()
    const resolved = offer({
      grants: { preAuthorizedCode: { txCode: undefined }, authorizationCode: { issuerState: undefined } },
    })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {})
    expect(stub.startAuthorization).not.toHaveBeenCalled()
    expect(navigate).not.toHaveBeenCalled()
  })

  it('lets core report an offer with no grant at all, as the CLI does', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer({ grants: {} }))
    stub.receivePreAuthorized.mockRejectedValue(
      new IssuanceError('The offer has no pre-authorized_code grant', undefined),
    )
    await paste()

    expect(await screen.findByText('The offer has no pre-authorized_code grant')).toBeTruthy()
    expect(stub.startAuthorization).not.toHaveBeenCalled()
  })

  it('stays on the page when the login cannot start, linking to the log', async () => {
    const { stub, navigate } = setup()
    stub.resolveOffer.mockResolvedValue(offer({ grants: { authorizationCode: { issuerState: undefined } } }))
    stub.startAuthorization.mockRejectedValue(
      new IssuanceError('Authorization request failed: invalid_request', { error: 'invalid_request' }),
    )
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'par', status: 'failed', credentialIds: [] })])
    await paste()

    expect(await screen.findByText('Authorization request failed: invalid_request')).toBeTruthy()
    expect((await screen.findByRole('link', { name: 'See the exchange log ↗' })).getAttribute('href')).toBe(
      '#/issuances/par/log',
    )
    expect(navigate).not.toHaveBeenCalled()
    expect(loadPendingAuthorization()).toBeUndefined()
  })

  it('does not leave when the browser refuses to keep the session', async () => {
    const wallet = stubWallet()
    const navigate = vi.fn()
    const storage = {
      setItem: () => {
        throw new Error('blocked')
      },
    } as unknown as Storage
    render(Receive, { getWallet: wallet.getWallet, proxyUrl: '', navigate, storage })
    wallet.stub.resolveOffer.mockResolvedValue(offer({ grants: { authorizationCode: { issuerState: undefined } } }))
    wallet.stub.startAuthorization.mockResolvedValue({ authorizationUrl: AUTHORIZATION_URL, session: session() })
    await paste()

    expect(await screen.findByText(/refused to keep the login session/)).toBeTruthy()
    expect(navigate).not.toHaveBeenCalled()
  })

  it('completes the login on the callback page, links to the credential and drops the session', async () => {
    savePendingAuthorization(session())
    const { stub, onredirecthandled } = callback()
    stub.completeAuthorization.mockResolvedValue([credential({ id: 'auth code' })])

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.completeAuthorization).toHaveBeenCalledWith(session(), REDIRECT_URL)
    expect(onredirecthandled).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('link', { name: 'urn:eudi:pid:1' }).getAttribute('href')).toBe('#/credentials/auth%20code')
    expect(loadPendingAuthorization()).toBeUndefined()
  })

  it('shows the login is being completed', async () => {
    savePendingAuthorization(session())
    const { stub } = callback()
    stub.completeAuthorization.mockReturnValue(new Promise(() => {}))
    expect(await screen.findByText('Completing the login with the issuer…')).toBeTruthy()
  })

  it('says so when the callback finds no login waiting in this tab', async () => {
    const { stub } = callback()
    expect(await screen.findByText('No login waiting')).toBeTruthy()
    expect(stub.completeAuthorization).not.toHaveBeenCalled()
  })

  it('links a failed login to the log of its exchange and drops the spent session', async () => {
    savePendingAuthorization(session())
    const { stub } = callback(`${location.origin}/callback?error=access_denied`)
    stub.completeAuthorization.mockRejectedValue(
      new IssuanceError('Authorization failed: access_denied', { error: 'access_denied' }),
    )
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'pending-1', status: 'failed', credentialIds: [] })])

    expect(await screen.findByText('Authorization failed: access_denied')).toBeTruthy()
    expect((await screen.findByRole('link', { name: 'See the exchange log ↗' })).getAttribute('href')).toBe(
      '#/issuances/pending-1/log',
    )
    expect(screen.queryByText('1 credential received')).toBeNull()
    expect(loadPendingAuthorization()).toBeUndefined()
  })

  it('hands a session for another redirect_uri to core, which refuses it', async () => {
    savePendingAuthorization(session({ redirectUri: 'https://elsewhere.example/callback' }))
    const { stub } = callback()
    stub.completeAuthorization.mockRejectedValue(
      new IssuanceError(`${REDIRECT_URL} is not a redirect to https://elsewhere.example/callback`, undefined),
    )

    expect(await screen.findByText(/is not a redirect to https:\/\/elsewhere\.example\/callback/)).toBeTruthy()
    expect(stub.completeAuthorization).toHaveBeenCalledWith(
      session({ redirectUri: 'https://elsewhere.example/callback' }),
      REDIRECT_URL,
    )
    expect(loadPendingAuthorization()).toBeUndefined()
  })

  it('receives with the pre-authorized flow and links to the new credential', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    await paste('  haip-vci://?credential_offer=abc  ')

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.resolveOffer).toHaveBeenCalledWith('  haip-vci://?credential_offer=abc  ')
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {})
    expect(screen.getByRole('link', { name: 'urn:eudi:pid:1' }).getAttribute('href')).toBe('#/credentials/new%20id')
    expect(screen.getByRole('link', { name: 'See all issuances ↗' }).getAttribute('href')).toBe('#/issuances')
    expect(screen.queryByRole('link', { name: /exchange log/ })).toBeNull()
    // One configuration: nothing to choose.
    expect(screen.queryByRole('group', { name: 'Credentials to request' })).toBeNull()
  })

  it('opens Advanced on the credentials to request when the offer lists several, all of them by default', async () => {
    const { stub } = setup()
    const resolved = twoConfigurations()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential(), credential({ id: 'two' })])
    const user = await paste()

    const group = await screen.findByRole('group', { name: 'Credentials to request' })
    const advanced = group.closest('details')
    expect(advanced?.open).toBe(true)
    expect(advanced?.querySelector('summary')?.textContent).toBe('Advanced')
    expect(
      within(group)
        .getAllByRole('switch')
        .map((input) => (input as HTMLInputElement).checked),
    ).toEqual([true, true])
    expect(screen.getByText('The offer lists 2 credentials: Receive requests the ones switched on.')).toBeTruthy()
    // Receive stays the only action: no second button to request with.
    expect(screen.queryByRole('button', { name: 'Request' })).toBeNull()
    expect(configurationSwitch('pid-mdoc').labels?.[0]?.textContent).toMatch(
      /pid-mdoc\s+· mDoc · eu\.europa\.ec\.eudi\.pid\.1/,
    )
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()

    await user.click(receiveButton())
    expect(await screen.findByText('2 credentials received')).toBeTruthy()
    expect(stub.resolveOffer).toHaveBeenCalledTimes(1)
    // Every configuration chosen is the default request, as without --config.
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {})
    expect(screen.queryByRole('group', { name: 'Credentials to request' })).toBeNull()
  })

  it('requests only the chosen credentials', async () => {
    const { stub } = setup()
    const resolved = twoConfigurations()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'mdoc' })])
    const user = await paste()

    await user.click(await screen.findByRole('switch', { name: /^pid-sd-jwt / }))
    await user.click(receiveButton())
    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, { credentialConfigurationIds: ['pid-mdoc'] })
  })

  it('requires at least one credential', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(twoConfigurations())
    const user = await paste()

    await user.click(await screen.findByRole('switch', { name: /^pid-sd-jwt / }))
    await user.click(configurationSwitch('pid-mdoc'))
    expect(screen.getByText('Switch on at least one credential to receive.')).toBeTruthy()
    expect(receiveButton().disabled).toBe(true)
    await user.click(configurationSwitch('pid-mdoc'))
    expect(receiveButton().disabled).toBe(false)
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
  })

  it('keeps the choice through the transaction code prompt', async () => {
    const { stub } = setup()
    const resolved = twoConfigurations({ preAuthorizedCode: { txCode: { inputMode: 'numeric', length: 4 } } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = await paste()

    await user.click(await screen.findByRole('switch', { name: /^pid-mdoc / }))
    await user.click(receiveButton())
    await user.type(await screen.findByLabelText('Transaction code'), '1234')
    await user.click(screen.getByRole('button', { name: 'Receive with code' }))

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {
      txCode: '1234',
      credentialConfigurationIds: ['pid-sd-jwt'],
    })
  })

  it('narrows the authorization request to the chosen credentials', async () => {
    const { stub, navigate } = setup()
    const resolved = twoConfigurations({ authorizationCode: { issuerState: undefined } })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.startAuthorization.mockResolvedValue({
      authorizationUrl: AUTHORIZATION_URL,
      session: session({ credentialConfigurationIds: ['pid-mdoc'] }),
    })
    const user = await paste()

    await user.click(await screen.findByRole('switch', { name: /^pid-sd-jwt / }))
    await user.click(receiveButton())
    expect(await screen.findByText("Opening the issuer's login…")).toBeTruthy()
    expect(stub.startAuthorization).toHaveBeenCalledWith(resolved, {
      redirectUri: `${location.origin}/callback`,
      credentialConfigurationIds: ['pid-mdoc'],
    })
    expect(navigate).toHaveBeenCalledWith(AUTHORIZATION_URL)
  })

  it('sends the proof type chosen under Advanced with the chosen credentials', async () => {
    const { stub } = setup()
    const resolved = twoConfigurations()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    const user = await paste()

    await user.click(await screen.findByRole('switch', { name: /^pid-mdoc / }))
    await user.click(screen.getByRole('radio', { name: 'Attestation' }))
    await user.click(receiveButton())
    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {
      proofType: 'attestation',
      credentialConfigurationIds: ['pid-sd-jwt'],
    })
  })

  it('drops the choice when the offer is edited, and resolves the new one on Receive', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(twoConfigurations())
    const user = await paste()

    await screen.findByRole('group', { name: 'Credentials to request' })
    await user.type(screen.getByLabelText('Offer deeplink'), 'x')
    expect(screen.queryByRole('group', { name: 'Credentials to request' })).toBeNull()
    expect(screen.queryByRole('status')).toBeNull()
    await user.click(receiveButton())
    await screen.findByRole('group', { name: 'Credentials to request' })
    expect(stub.resolveOffer).toHaveBeenCalledTimes(2)
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
  })

  it('links a failed request after the choice to its log', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(twoConfigurations())
    stub.receivePreAuthorized.mockRejectedValue(new IssuanceError('Credential request failed', undefined))
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'chosen', status: 'failed', credentialIds: [] })])
    const user = await paste()

    await screen.findByRole('group', { name: 'Credentials to request' })
    await user.click(receiveButton())
    expect((await screen.findByRole('link', { name: 'See the exchange log ↗' })).getAttribute('href')).toBe(
      '#/issuances/chosen/log',
    )
  })

  const notValid = finding({
    code: 'status.not_valid',
    severity: 'error',
    message: "The credential's status is INVALID (0x01) in https://status.example/1 at index 3",
    spec: 'draft-ietf-oauth-status-list-16 §8.3',
    step: 'status',
    area: 'status',
  })
  const notNotified = finding({
    code: 'issuance.notification_failed',
    severity: 'warning',
    message: 'the issuer was not notified (credential_accepted): Notification (credential_accepted) failed',
    spec: 'OpenID4VCI 1.0 §11',
    step: 'notification',
    area: 'issuance',
  })
  const trusted = finding({
    code: 'trust.trusted',
    severity: 'info',
    message: 'trusted via https://federation.credimi.io',
    step: 'federation',
    area: 'trust',
  })

  it('shows what the issuance was found with from the level up, the credential stored, with its log', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    stub.exchanges.list.mockResolvedValue([
      exchange({ id: 'other', credentialIds: [], findings: [notNotified] }),
      exchange({ id: 'stored', credentialIds: ['new id'], findings: [trusted, notValid, notNotified] }),
    ])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    // Core checks on every receipt: there is no option to ask for it.
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {})
    const alert = (await screen.findByText('What the issuance was found with')).closest('.alert') as HTMLElement
    expect(alert.classList.contains('alert-warning')).toBe(true)
    expect(alert.textContent).toContain("Error · Credential status: The credential's status is INVALID (0x01)")
    expect(alert.textContent).toContain('status.not_valid · draft-ietf-oauth-status-list-16 §8.3')
    expect(alert.textContent).toContain('Warning · Issuance: the issuer was not notified (credential_accepted)')
    expect(alert.textContent).not.toContain('trusted via')
    expect(alert.textContent).toContain('1 more finding is below the level shown (Settings).')
    expect(within(alert).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/issuances/stored/log',
    )
    expect(stub.exchanges.list).toHaveBeenCalledWith({ kind: 'issuance' })
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('shows every finding at level info, and errors only at level error', async () => {
    for (const [findingsLevel, shown] of [
      ['info', ['trusted via', 'status is INVALID', 'not notified']],
      ['error', ['status is INVALID']],
    ] as const) {
      const wallet = stubWallet()
      const view = render(Receive, { getWallet: wallet.getWallet, proxyUrl: '', findingsLevel })
      wallet.stub.resolveOffer.mockResolvedValue(offer())
      wallet.stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
      wallet.stub.exchanges.list.mockResolvedValue([
        exchange({ id: 'stored', credentialIds: ['new id'], findings: [trusted, notValid, notNotified] }),
      ])
      await paste()
      const alert = (await screen.findByText('What the issuance was found with')).closest('.alert') as HTMLElement
      const items = within(alert)
        .getAllByRole('listitem')
        .map((item) => item.textContent ?? '')
      expect(items).toHaveLength(shown.length)
      for (const [index, text] of shown.entries()) expect(items[index]).toContain(text)
      view.unmount()
    }
  })

  it('shows nothing when the issuance was found with nothing at the level', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'stored', credentialIds: ['new id'], findings: [trusted] })])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(screen.queryByText('What the issuance was found with')).toBeNull()
  })

  it('shows the findings after a login too', async () => {
    savePendingAuthorization(session())
    const { stub } = callback()
    stub.completeAuthorization.mockResolvedValue([credential()])
    stub.exchanges.list.mockResolvedValue([exchange({ findings: [notNotified] })])

    const alert = (await screen.findByText('What the issuance was found with')).closest('.alert') as HTMLElement
    expect(alert.textContent).toContain('the issuer was not notified')
  })

  it('shows what the federation found about the issuer, linking to the log', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    stub.exchanges.list.mockResolvedValue([
      exchange({
        id: 'stored',
        credentialIds: ['new id'],
        issuerTrust: {
          status: 'trusted',
          anchor: 'https://federation.credimi.io',
          chain: [],
          metadata: { matches: false, differences: ['credential_endpoint'], policy: 'none' },
          checkedAt: '2026-05-20T12:32:00.500Z',
        },
      }),
    ])
    await paste()

    const alert = (await screen.findByText('Issuer trusted via https://federation.credimi.io')).closest(
      '.alert',
    ) as HTMLElement
    expect(alert.classList.contains('alert-warning')).toBe(true)
    expect(within(alert).getByText(/differs from the metadata the wallet used, in credential_endpoint\.$/)).toBeTruthy()
    expect(within(alert).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/issuances/stored/log',
    )
  })

  it('shows an invalid chain, the credentials received all the same', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    stub.exchanges.list.mockResolvedValue([
      exchange({ issuerTrust: { status: 'invalid', reason: 'the signature does not verify', checkedAt: '' } }),
    ])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    const alert = (await screen.findByText('Issuer trust chain invalid')).closest('.alert') as HTMLElement
    expect(within(alert).getByText(/^The signature does not verify\. /)).toBeTruthy()
  })

  it('does not warn when the notification went through', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential()])
    stub.exchanges.list.mockResolvedValue([
      exchange({ steps: [{ name: 'notification', startedAt: '2026-05-20T12:32:01.000Z', messages: [] }] }),
    ])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    await waitFor(() => expect(stub.exchanges.list).toHaveBeenCalled())
    expect(screen.queryByText('The issuer was not notified')).toBeNull()
  })

  const noIssuer = finding({
    code: 'vci.as_metadata.issuer_missing',
    severity: 'error',
    message: 'https://issuer.example: the Authorization Server Metadata has no issuer',
    spec: 'RFC 8414 §2',
    step: 'offer',
    area: 'issuance',
  })
  const noAttestation = finding({
    code: 'haip.vci.wallet_attestation_not_advertised',
    severity: 'info',
    message: 'https://issuer.example does not list attest_jwt_client_auth',
    spec: 'OpenID4VC HAIP 1.0 §4.4.1',
    step: 'offer',
    area: 'issuance',
  })

  it('shows the issuer assessment on the offer review, before the credentials are requested', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue({ ...twoConfigurations(), findings: [noIssuer, noAttestation] })
    await paste()

    const alert = (await screen.findByText('What the issuer was found with')).closest('.alert') as HTMLElement
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
    expect(alert.textContent).toContain(
      'Error · Issuance: https://issuer.example: the Authorization Server Metadata has no issuer',
    )
    expect(alert.textContent).toContain('vci.as_metadata.issuer_missing · RFC 8414 §2')
    expect(alert.textContent).not.toContain('attest_jwt_client_auth')
    expect(alert.textContent).toContain('1 more finding is below the level shown (Settings).')
  })

  it('shows what the assessment found when the offer cannot be resolved', async () => {
    const { stub } = setup()
    const failure = new OfferResolutionError('Could not resolve the credential offer: Validation of metadata failed')
    failure.findings = [noIssuer]
    stub.resolveOffer.mockRejectedValue(failure)
    await paste()

    expect(await screen.findByText('OfferResolutionError')).toBeTruthy()
    const alert = screen.getByText('What the issuer was found with').closest('.alert') as HTMLElement
    expect(alert.textContent).toContain('vci.as_metadata.issuer_missing')
  })

  it('shows the findings a failed issuance carries, once', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer({ findings: [noIssuer] }))
    const failure = new IssuanceError('Token request failed', { error: 'invalid_grant' })
    failure.findings = [noIssuer, finding({ code: 'trust.not_in_federation', area: 'trust', step: 'federation' })]
    stub.receivePreAuthorized.mockRejectedValue(failure)
    await paste()

    expect(await screen.findByText('IssuanceError')).toBeTruthy()
    expect(screen.getAllByText('What the issuer was found with')).toHaveLength(1)
    const alert = screen.getByText('What the issuer was found with').closest('.alert') as HTMLElement
    expect(alert.textContent).toContain('vci.as_metadata.issuer_missing')
    expect(alert.textContent).toContain('trust.not_in_federation')
  })

  it('links a failed receive to the log of its exchange, the newest one', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockRejectedValue(
      new IssuanceError('Credential request failed', { error: 'invalid_proof' }),
    )
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'newest', status: 'failed' }), exchange()])
    const user = await paste()

    const link = await screen.findByRole('link', { name: 'See the exchange log ↗' })
    expect(link.getAttribute('href')).toBe('#/issuances/newest/log')
    expect(stub.exchanges.list).toHaveBeenCalledWith({ kind: 'issuance' })
    await user.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(screen.queryByRole('link', { name: 'See the exchange log ↗' })).toBeNull()
  })

  it('links an offer that failed to resolve to its log too', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockRejectedValue(new OfferResolutionError('Could not resolve the offer'))
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'resolve', status: 'failed', credentialIds: [] })])
    await paste()
    expect((await screen.findByRole('link', { name: 'See the exchange log ↗' })).getAttribute('href')).toBe(
      '#/issuances/resolve/log',
    )
  })

  it('shows the error without a link when the log cannot be read', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockRejectedValue(new OfferResolutionError('Could not resolve the offer'))
    stub.exchanges.list.mockRejectedValue(new Error('store closed'))
    await paste()
    expect(await screen.findByText('Could not resolve the offer')).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'See the exchange log ↗' })).toBeNull()
  })

  it('prompts for a numeric tx_code when the issuer asks for one, and retries with it', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized
      .mockRejectedValueOnce(new TxCodeRequiredError({ inputMode: 'numeric', length: 6, description: 'Sent by SMS' }))
      .mockResolvedValueOnce([credential(), credential({ id: 'two', type: 'org.iso.18013.5.1.mDL' })])
    const user = await paste()

    const input = (await screen.findByLabelText('Transaction code')) as HTMLInputElement
    expect(screen.getByText('Sent by SMS')).toBeTruthy()
    expect(screen.getByText('6 digits')).toBeTruthy()
    expect(input.getAttribute('inputmode')).toBe('numeric')
    expect(input.getAttribute('maxlength')).toBe('6')
    expect(input.getAttribute('pattern')).toBe('[0-9]*')
    expect((screen.getByRole('button', { name: 'Receive with code' }) as HTMLButtonElement).disabled).toBe(true)

    await user.type(input, '123456')
    await user.click(screen.getByRole('button', { name: 'Receive with code' }))

    expect(await screen.findByText('2 credentials received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenLastCalledWith(resolved, { txCode: '123456' })
    expect(screen.queryByLabelText('Transaction code')).toBeNull()
  })

  it('accepts a text tx_code without a length', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockRejectedValueOnce(new TxCodeRequiredError({ inputMode: 'text' }))
    const user = await paste()
    const input = (await screen.findByLabelText('Transaction code')) as HTMLInputElement
    expect(input.getAttribute('inputmode')).toBe('text')
    expect(input.hasAttribute('maxlength')).toBe(false)
    expect(screen.queryByText(/digits|characters/)).toBeNull()
  })

  it('keeps asking when the issuer rejects the tx_code, and shows the response', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized
      .mockRejectedValueOnce(new TxCodeRequiredError({ inputMode: 'numeric', length: 4 }))
      .mockRejectedValueOnce(new IssuanceError('Token request failed: invalid_grant', { error: 'invalid_grant' }))
    const user = await paste()
    await user.type(await screen.findByLabelText('Transaction code'), '0000')
    await user.click(screen.getByRole('button', { name: 'Receive with code' }))

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('IssuanceError')).toBeTruthy()
    expect(within(alert).getByText('Token request failed: invalid_grant')).toBeTruthy()
    expect(JSON.parse(within(alert).getByLabelText('Issuer response').textContent ?? '')).toEqual({
      error: 'invalid_grant',
    })
    expect(screen.getByLabelText('Transaction code')).toBeTruthy()
  })

  it('shows the error name and message when the offer cannot be resolved, keeping line breaks', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockRejectedValue(
      new OfferResolutionError('Could not resolve the credential offer: 404\nsecond line'),
    )
    await paste()

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('OfferResolutionError')).toBeTruthy()
    const message = within(alert).getByText(/Could not resolve/)
    expect(message.textContent).toBe('Could not resolve the credential offer: 404\nsecond line')
    // brand/style.css keeps line breaks inside .alert-body (asserted in brand.test.ts).
    expect(message.closest('.alert-body')).toBeTruthy()
    expect(stub.receivePreAuthorized).not.toHaveBeenCalled()
  })

  it('clears the result when the offer is edited', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValueOnce(offer())
    stub.receivePreAuthorized.mockResolvedValueOnce([credential()])
    const user = await paste()
    expect(await screen.findByText('1 credential received')).toBeTruthy()
    await user.type(screen.getByLabelText('Offer deeplink'), 'x')
    await waitFor(() => expect(screen.queryByText('1 credential received')).toBeNull())
  })

  it('notes that requests go direct when no proxy is set', () => {
    setup('  ')
    expect(screen.getByText('Requests go direct')).toBeTruthy()
  })

  it('stays quiet about the proxy when one is set', () => {
    setup()
    expect(screen.queryByText('Requests go direct')).toBeNull()
  })
})
