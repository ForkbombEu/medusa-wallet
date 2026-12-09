import { IssuanceError, OfferResolutionError, TxCodeRequiredError } from '@medusa-wallet/core'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Receive from '../src/components/Receive.svelte'
import { loadPendingAuthorization, savePendingAuthorization } from '../src/lib/authorization.js'
import { credential, exchange, offer, session, stubWallet } from './support.js'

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
  })

  it('warns when the issuer was not notified, linking to the log of the issuance that stored the credential', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    stub.exchanges.list.mockResolvedValue([
      exchange({ id: 'other', credentialIds: [] }),
      exchange({
        id: 'stored',
        credentialIds: ['new id'],
        steps: [
          {
            name: 'notification',
            startedAt: '2026-05-20T12:32:01.000Z',
            messages: [],
            error: { name: 'IssuanceError', message: 'Notification (credential_accepted) failed' },
          },
        ],
      }),
    ])
    await paste()

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    const warning = (await screen.findByText('The issuer was not notified')).closest('.alert') as HTMLElement
    expect(within(warning).getByText('Notification (credential_accepted) failed')).toBeTruthy()
    expect(within(warning).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/issuances/stored/log',
    )
    expect(stub.exchanges.list).toHaveBeenCalledWith({ kind: 'issuance' })
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('warns after a login too when the issuer was not notified', async () => {
    savePendingAuthorization(session())
    const { stub } = callback()
    stub.completeAuthorization.mockResolvedValue([credential()])
    stub.exchanges.list.mockResolvedValue([
      exchange({
        steps: [
          {
            name: 'notification',
            startedAt: '2026-05-20T12:32:01.000Z',
            messages: [],
            error: { name: 'IssuanceError', message: 'Notification (credential_accepted) failed' },
          },
        ],
      }),
    ])

    expect(await screen.findByText('The issuer was not notified')).toBeTruthy()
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
