import { IssuanceError, OfferResolutionError, TxCodeRequiredError } from '@medusa-wallet/core'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import Receive from '../src/components/Receive.svelte'
import { credential, exchange, offer, stubWallet } from './support.js'

async function paste(text = 'openid-credential-offer://?credential_offer_uri=https://issuer.example/o/1') {
  const user = userEvent.setup()
  await user.click(screen.getByLabelText('Offer deeplink'))
  await user.paste(text)
  await user.click(screen.getByRole('button', { name: 'Inspect' }))
  return user
}

function setup(proxyUrl = 'https://it.proxy.credimi.io/') {
  const wallet = stubWallet()
  render(Receive, { getWallet: wallet.getWallet, proxyUrl })
  return wallet
}

describe('Receive', () => {
  it('disables Inspect until there is an offer', () => {
    setup()
    expect((screen.getByRole('button', { name: 'Inspect' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('inspects an offer: issuer, configurations and grants', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(
      offer({
        credentialConfigurations: [
          { id: 'pid-sd-jwt', format: 'dc+sd-jwt', type: 'urn:eudi:pid:1' },
          { id: 'mdl', format: 'mso_mdoc', type: 'org.iso.18013.5.1.mDL' },
        ],
      }),
    )
    await paste('  haip-vci://?credential_offer=abc  ')

    expect(await screen.findByText('https://issuer.example')).toBeTruthy()
    expect(stub.resolveOffer).toHaveBeenCalledWith('  haip-vci://?credential_offer=abc  ')
    const table = screen.getByRole('table', { name: 'Offered credential configurations' })
    expect(within(table).getByText('pid-sd-jwt')).toBeTruthy()
    expect(within(table).getByText('SD-JWT VC')).toBeTruthy()
    expect(within(table).getByText('mDoc')).toBeTruthy()
    expect(within(table).getByText('org.iso.18013.5.1.mDL')).toBeTruthy()
    expect(screen.getByText('Offered')).toBeTruthy()
    expect(screen.getByText('Not offered')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Receive' })).toBeTruthy()
  })

  it('says when a type is not declared and when a tx_code is needed', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(
      offer({
        credentialConfigurations: [{ id: 'x', format: 'jwt_vc_json', type: undefined }],
        grants: { preAuthorizedCode: { txCode: { length: 4 } } },
      }),
    )
    await paste()
    expect(await screen.findByText('Offered, requires a transaction code')).toBeTruthy()
    expect(screen.getByText('—')).toBeTruthy()
  })

  it('offers nothing to receive when only the authorization code grant is present', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer({ grants: { authorizationCode: { issuerState: undefined } } }))
    await paste()
    expect(await screen.findByText('Nothing to receive here')).toBeTruthy()
    expect(screen.getByText('Offered, not supported yet')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Receive' })).toBeNull()
  })

  it('receives with the pre-authorized flow and links to the new credential', async () => {
    const { stub } = setup()
    const resolved = offer()
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized.mockResolvedValue([credential({ id: 'new id' })])
    const user = await paste()
    await user.click(await screen.findByRole('button', { name: 'Receive' }))

    expect(await screen.findByText('1 credential received')).toBeTruthy()
    expect(stub.receivePreAuthorized).toHaveBeenCalledWith(resolved, {})
    expect(screen.getByRole('link', { name: 'urn:eudi:pid:1' }).getAttribute('href')).toBe('#/credentials/new%20id')
    expect(screen.getByRole('link', { name: 'See all issuances ↗' }).getAttribute('href')).toBe('#/issuances')
    expect(screen.queryByRole('link', { name: /exchange log/ })).toBeNull()
  })

  it('links a failed receive to the log of its exchange, the newest one', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockRejectedValue(
      new IssuanceError('Credential request failed', { error: 'invalid_proof' }),
    )
    stub.exchanges.list.mockResolvedValue([exchange({ id: 'newest', status: 'failed' }), exchange()])
    const user = await paste()
    await user.click(await screen.findByRole('button', { name: 'Receive' }))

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

  it('prompts for a numeric tx_code of the stated length and retries with it', async () => {
    const { stub } = setup()
    const resolved = offer({
      grants: { preAuthorizedCode: { txCode: { inputMode: 'numeric', length: 6, description: 'Sent by SMS' } } },
    })
    stub.resolveOffer.mockResolvedValue(resolved)
    stub.receivePreAuthorized
      .mockRejectedValueOnce(new TxCodeRequiredError({ inputMode: 'numeric', length: 6, description: 'Sent by SMS' }))
      .mockResolvedValueOnce([credential(), credential({ id: 'two', type: 'org.iso.18013.5.1.mDL' })])
    const user = await paste()
    await user.click(await screen.findByRole('button', { name: 'Receive' }))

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
    await user.click(await screen.findByRole('button', { name: 'Receive' }))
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
    await user.click(await screen.findByRole('button', { name: 'Receive' }))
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
    expect(screen.queryByText('What the issuer offers')).toBeNull()
  })

  it('dismisses an error and clears the result when the offer is edited', async () => {
    const { stub } = setup()
    stub.resolveOffer.mockResolvedValueOnce(offer())
    const user = await paste()
    expect(await screen.findByText('What the issuer offers')).toBeTruthy()
    await user.type(screen.getByLabelText('Offer deeplink'), 'x')
    await waitFor(() => expect(screen.queryByText('What the issuer offers')).toBeNull())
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
