import { WalletOpenError } from '@medusa-wallet/core'
import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it } from 'vitest'
import Home from '../src/components/Home.svelte'
import type { HomeTab } from '../src/lib/route.js'
import { credential, exchange, stubWallet, verification } from './support.js'

const cells = (row: HTMLElement) =>
  within(row)
    .getAllByRole('cell')
    .map((cell) => cell.textContent?.replace(/\s+/g, ' ').trim())

/** A succeeded issuance, a failed one that stored nothing (offer by value), and a credential stored before logs. */
function setup(tab: HomeTab = 'issuances') {
  const wallet = stubWallet()
  wallet.stub.list.mockResolvedValue([
    credential(),
    credential({
      id: 'old',
      format: 'mso_mdoc',
      type: 'org.iso.18013.5.1.mDL',
      issuer: 'C=NL, CN=Old issuer',
      storedAt: new Date(2026, 0, 2, 8, 0),
    }),
  ])
  wallet.stub.exchanges.list.mockResolvedValue([
    exchange({
      id: 'ex-2',
      status: 'failed',
      startedAt: new Date(2026, 5, 1, 10, 0).toISOString(),
      offer: `openid-credential-offer://?credential_offer=${encodeURIComponent(
        JSON.stringify({ credential_issuer: 'https://other.example', credential_configuration_ids: ['mdl'] }),
      )}`,
      counterparty: 'https://other.example',
      credentialIds: [],
      error: { name: 'IssuanceError', message: 'Token request failed' },
      steps: [],
    }),
    exchange({ startedAt: new Date(2026, 4, 20, 14, 32).toISOString() }),
  ])
  const view = render(Home, { tab, getWallet: wallet.getWallet })
  return { ...wallet, view }
}

beforeEach(() => {
  location.hash = ''
})

describe('Home', () => {
  it('says what the wallet does, with a way to receive and a way to verify', async () => {
    setup()
    expect(screen.getByRole('heading', { level: 1, name: 'Get a credential or verify it' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Receive a credential' }).getAttribute('href')).toBe('#/receive')
    const verify = screen.getByRole('link', { name: 'Verify' })
    expect(verify.getAttribute('href')).toBe('#/verify')
    expect(screen.queryByText(/coming soon/)).toBeNull()
    expect(screen.getByText(/failures included/)).toBeTruthy()
    expect(screen.getByText('Supported').nextElementSibling?.textContent).toBe('OpenID4VCI and OpenID4VP')
    expect(screen.queryByRole('heading', { level: 2, name: 'Exchanges' })).toBeNull()
    expect(screen.getByText('EUDI Issuance and Verification').nextElementSibling?.textContent).toBe(
      'OpenID4VCI · pre-authorized code · tx_code · OpenID4VP · DCQL',
    )
  })

  it('shows Issuances and Verifications as tabs with counts', async () => {
    setup()
    const tabs = within(screen.getByRole('tablist', { name: 'Exchanges' })).getAllByRole('tab')
    expect(tabs.map((tab) => tab.textContent?.trim())).toEqual(['Issuances', 'Verifications'])
    await screen.findByRole('table', { name: 'Issuances' })
    expect(tabs.map((tab) => tab.textContent?.replace(/\s+/g, ' ').trim())).toEqual(['Issuances3', 'Verifications0'])
    const [issuances, verifications] = tabs as [HTMLElement, HTMLElement]
    expect(issuances.getAttribute('aria-selected')).toBe('true')
    expect(issuances.getAttribute('tabindex')).toBe('0')
    expect(verifications.getAttribute('aria-selected')).toBe('false')
    expect(verifications.getAttribute('tabindex')).toBe('-1')
    expect(screen.getByRole('tabpanel', { name: /Issuances/ })).toBeTruthy()
    expect(document.getElementById('panel-verifications')?.hidden).toBe(true)
  })

  it('selects a tab by its route, with a click or the arrow keys', async () => {
    const { view } = setup()
    const user = userEvent.setup()
    await user.click(screen.getByRole('tab', { name: /Verifications/ }))
    expect(location.hash).toBe('#/verifications')
    // The app passes the tab of the new route back in.
    await view.rerender({ tab: 'verifications' })
    await user.keyboard('{ArrowRight}')
    expect(location.hash).toBe('#/issuances')
    expect(document.activeElement?.id).toBe('tab-issuances')
  })

  it('says there is no verification yet on the Verifications tab, with a way to verify', async () => {
    setup('verifications')
    expect(screen.getByRole('tab', { name: /Verifications/ }).getAttribute('aria-selected')).toBe('true')
    expect(await screen.findByText('No verifications yet')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Verify a credential' }).getAttribute('href')).toBe('#/verify')
    expect(document.getElementById('panel-issuances')?.hidden).toBe(true)
  })

  it('lists verifications newest first: verifier, what was presented, date, status and log', async () => {
    const wallet = stubWallet()
    wallet.stub.list.mockResolvedValue([credential()])
    wallet.stub.exchanges.list.mockResolvedValue([
      exchange(),
      verification(),
      verification({
        id: 'vp-2',
        status: 'failed',
        startedAt: new Date(2026, 5, 2, 9, 0).toISOString(),
        counterparty: 'redirect_uri:https://other.example/response',
        credentialIds: [],
      }),
    ])
    render(Home, { tab: 'verifications', getWallet: wallet.getWallet })

    const table = await screen.findByRole('table', { name: 'Verifications' })
    const [, failed, presented] = within(table).getAllByRole('row') as HTMLElement[]
    expect(cells(failed as HTMLElement).slice(0, 4)).toEqual([
      'redirect_uri:https://other.example/response',
      'None',
      '02 Jun 2026, 09:00',
      'Failed',
    ])
    expect(cells(presented as HTMLElement).slice(0, 2)).toEqual(['x509_hash:verifier-hash', 'urn:eudi:pid:1'])
    expect(
      within(presented as HTMLElement)
        .getByRole('link', { name: 'urn:eudi:pid:1' })
        .getAttribute('href'),
    ).toBe('#/credentials/cred-1')
    expect(
      within(presented as HTMLElement)
        .getByRole('link', { name: /^Log of x509_hash:verifier-hash/ })
        .getAttribute('href'),
    ).toBe('#/verifications/vp-1/log')
    expect(screen.getByRole('tab', { name: /Verifications/ }).textContent?.replace(/\s+/g, '')).toBe('Verifications2')
  })

  it('lists issuances newest first, failed ones and credentials stored before the log included', async () => {
    setup()
    const table = await screen.findByRole('table', { name: 'Issuances' })
    const [, failed, succeeded, old] = within(table).getAllByRole('row') as HTMLElement[]

    expect(cells(failed as HTMLElement).slice(0, 5)).toEqual([
      'mdl',
      '—',
      'https://other.example',
      '01 Jun 2026, 10:00',
      'Failed',
    ])
    expect(
      within(failed as HTMLElement)
        .getByRole('link', { name: 'mdl' })
        .getAttribute('href'),
    ).toBe('#/issuances/ex-2')
    expect(
      within(failed as HTMLElement)
        .getByRole('link', { name: /^Log/ })
        .getAttribute('href'),
    ).toBe('#/issuances/ex-2/log')

    expect(cells(succeeded as HTMLElement).slice(0, 5)).toEqual([
      'urn:eudi:pid:1',
      'SD-JWT VC',
      'https://issuer.example',
      '20 May 2026, 14:32',
      'Succeeded',
    ])
    expect(
      within(succeeded as HTMLElement)
        .getByRole('link', { name: 'urn:eudi:pid:1' })
        .getAttribute('href'),
    ).toBe('#/credentials/cred-1')

    expect(cells(old as HTMLElement).slice(0, 5)).toEqual([
      'org.iso.18013.5.1.mDL',
      'mDoc',
      'C=NL, CN=Old issuer',
      '02 Jan 2026, 08:00',
      'Received',
    ])
    expect(within(old as HTMLElement).queryByRole('link', { name: /^Log/ })).toBeNull()
    expect(within(old as HTMLElement).getByText('No log')).toBeTruthy()
  })

  it('marks a credential kept unverified in its row', async () => {
    const wallet = stubWallet()
    wallet.stub.list.mockResolvedValue([credential({ verification: 'failed' })])
    wallet.stub.exchanges.list.mockResolvedValue([exchange()])
    render(Home, { tab: 'issuances', getWallet: wallet.getWallet })
    const table = await screen.findByRole('table', { name: 'Issuances' })
    const [, row] = within(table).getAllByRole('row') as HTMLElement[]
    expect(cells(row as HTMLElement)[0]).toBe('urn:eudi:pid:1 Unverified')
    expect(
      within(row as HTMLElement)
        .getByRole('link', { name: 'urn:eudi:pid:1' })
        .getAttribute('href'),
    ).toBe('#/credentials/cred-1')
  })

  it('marks a credential stored before medusa recorded verification as not checked', async () => {
    const wallet = stubWallet()
    wallet.stub.list.mockResolvedValue([credential({ verification: 'unchecked' })])
    wallet.stub.exchanges.list.mockResolvedValue([])
    render(Home, { tab: 'issuances', getWallet: wallet.getWallet })
    const table = await screen.findByRole('table', { name: 'Issuances' })
    const [, row] = within(table).getAllByRole('row') as HTMLElement[]
    expect(cells(row as HTMLElement)[0]).toBe('urn:eudi:pid:1 Not checked')
  })

  it('deletes one issuance and the credential it stored, once confirmed', async () => {
    const { stub } = setup()
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Issuances' })
    await user.click(within(table).getByRole('button', { name: /^Delete urn:eudi:pid:1/ }))

    expect(screen.getByText('Delete this issuance?')).toBeTruthy()
    expect(screen.getByText(/forgets the log of this issuance and the 1 credential it stored/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByText('Delete this issuance?')).toBeNull()

    await user.click(within(table).getByRole('button', { name: /^Delete urn:eudi:pid:1/ }))
    expect(
      (screen.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }) as HTMLInputElement).checked,
    ).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Delete issuance' }))
    expect(stub.delete).toHaveBeenCalledWith('cred-1', { notifyIssuer: false })
    expect(stub.exchanges.delete).toHaveBeenCalledWith('ex-1')
    expect(stub.exchanges.deleteAll).not.toHaveBeenCalled()
    // The list reloads after the delete.
    await expect.poll(() => stub.exchanges.list.mock.calls.length).toBe(2)
  })

  it('deletes a credential stored before the log on its own', async () => {
    const { stub } = setup()
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Issuances' })
    await user.click(within(table).getByRole('button', { name: /^Delete org.iso.18013.5.1.mDL/ }))
    expect(screen.getByText('Delete this credential?')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))
    expect(stub.delete).toHaveBeenCalledWith('old', { notifyIssuer: false })
    expect(stub.exchanges.delete).not.toHaveBeenCalled()
  })

  it('deletes every issuance and credential with Delete all, once confirmed', async () => {
    const { stub } = setup()
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Issuances' })
    await user.click(screen.getByRole('button', { name: 'Delete all' }))

    expect(screen.getByText('Delete every issuance and credential?')).toBeTruthy()
    expect(
      screen.getByText('The wallet forgets 2 issuance logs and 2 credentials for good. Issuers are not told.'),
    ).toBeTruthy()
    expect(stub.deleteAll).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Delete everything' }))

    expect(stub.deleteAll).toHaveBeenCalledWith({ notifyIssuer: false })
  })

  it('shows an empty state with a way to receive', async () => {
    const { getWallet } = stubWallet()
    render(Home, { tab: 'issuances', getWallet })
    expect(await screen.findByText('No issuances yet')).toBeTruthy()
    expect(screen.queryByRole('table')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete all' })).toBeNull()
  })

  it('shows the error when the wallet cannot be opened', async () => {
    render(Home, {
      tab: 'issuances',
      getWallet: () => Promise.reject(new WalletOpenError('Could not open the wallet store')),
    })
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('WalletOpenError')).toBeTruthy()
    expect(within(alert).getByText('Could not open the wallet store')).toBeTruthy()
  })
})

describe('Home after a delete the issuer did not get', () => {
  const refused = {
    credentialId: 'cred-1',
    event: 'credential_deleted' as const,
    exchangeId: 'n-1',
    error: { name: 'IssuanceError', message: 'Notification (credential_deleted) failed: expired (HTTP 401)' },
  }

  it('warns once an issuance is deleted, linking to the log of the notification', async () => {
    const { stub } = setup()
    stub.delete.mockResolvedValue(refused)
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Issuances' })
    await user.click(within(table).getByRole('button', { name: /^Delete urn:eudi:pid:1/ }))
    await user.click(screen.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }))
    expect(screen.getByText(/The issuer is told \(credential_deleted\) if it asked to be notified/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Delete issuance' }))

    expect(stub.delete).toHaveBeenCalledWith('cred-1', { notifyIssuer: true })
    const warning = (await screen.findByText('The issuer was not notified')).closest('.alert') as HTMLElement
    expect(within(warning).getByText(refused.error.message)).toBeTruthy()
    expect(within(warning).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/notifications/n-1/log',
    )
    await user.click(within(warning).getByRole('button', { name: 'Dismiss' }))
    expect(screen.queryByText('The issuer was not notified')).toBeNull()
  })

  it('warns after Delete all for each issuer that did not get it', async () => {
    const { stub } = setup()
    stub.deleteAll.mockResolvedValue([refused, { credentialId: 'old', event: 'credential_deleted', exchangeId: 'n-2' }])
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Issuances' })
    await user.click(screen.getByRole('button', { name: 'Delete all' }))
    await user.click(screen.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }))
    await user.click(screen.getByRole('button', { name: 'Delete everything' }))

    expect(stub.deleteAll).toHaveBeenCalledWith({ notifyIssuer: true })
    const warning = (await screen.findByText('The issuer was not notified')).closest('.alert') as HTMLElement
    expect(
      within(warning)
        .getAllByRole('link')
        .map((link) => link.getAttribute('href')),
    ).toEqual(['#/notifications/n-1/log'])
  })

  it('shows what a delete on another page told the issuers', async () => {
    const { getWallet } = stubWallet()
    render(Home, { tab: 'issuances', getWallet, notifications: [refused] })
    expect(await screen.findByText('The issuer was not notified')).toBeTruthy()
  })
})
