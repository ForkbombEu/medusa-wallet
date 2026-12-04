import { WalletOpenError } from '@medusa-wallet/core'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import CredentialDetail from '../src/components/CredentialDetail.svelte'
import Credentials from '../src/components/Credentials.svelte'
import { credential, stubWallet } from './support.js'

describe('Credentials', () => {
  it('lists format, type, issuer, issued and expiry', async () => {
    const { stub, getWallet } = stubWallet()
    stub.list.mockResolvedValue([
      credential(),
      credential({
        id: 'cred-2',
        format: 'mso_mdoc',
        type: 'org.iso.18013.5.1.mDL',
        issuer: undefined,
        expiresAt: undefined,
        issuedAt: undefined,
      }),
    ])
    render(Credentials, { getWallet })

    const table = await screen.findByRole('table', { name: 'Held credentials' })
    const [, first, second] = within(table).getAllByRole('row')
    expect(first).toBeTruthy()
    const cells = within(first as HTMLElement).getAllByRole('cell')
    expect(cells.map((cell) => cell.textContent)).toEqual([
      'urn:eudi:pid:1',
      'SD-JWT VC',
      'https://issuer.example',
      '20/05/2026',
      '20/05/2027',
    ])
    expect(
      within(first as HTMLElement)
        .getByRole('link')
        .getAttribute('href'),
    ).toBe('#/credentials/cred-1')
    // A credential with no issued date shows when the wallet stored it.
    expect(
      within(second as HTMLElement)
        .getAllByRole('cell')
        .map((cell) => cell.textContent),
    ).toEqual(['org.iso.18013.5.1.mDL', 'mDoc', '—', '21/05/2026', '—'])
    expect(screen.getByLabelText('2 credentials')).toBeTruthy()
  })

  it('shows an empty state with a way to receive one', async () => {
    const { getWallet } = stubWallet()
    render(Credentials, { getWallet })
    expect(await screen.findByText('No credentials yet')).toBeTruthy()
    const links = screen.getAllByRole('link', { name: 'Receive a credential' })
    expect(links.every((link) => link.getAttribute('href') === '#/receive')).toBe(true)
    expect(screen.queryByRole('table')).toBeNull()
  })

  it('shows the error when the wallet cannot be opened', async () => {
    render(Credentials, { getWallet: () => Promise.reject(new WalletOpenError('Could not open the wallet store')) })
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('WalletOpenError')).toBeTruthy()
    expect(within(alert).getByText('Could not open the wallet store')).toBeTruthy()
  })
})

describe('CredentialDetail', () => {
  function setup(found = credential()) {
    const wallet = stubWallet()
    wallet.stub.get.mockResolvedValue(found)
    const deleted: string[] = []
    render(CredentialDetail, { id: found.id, getWallet: wallet.getWallet, ondeleted: () => deleted.push(found.id) })
    return { ...wallet, deleted }
  }

  it('renders the metadata and the claims readably', async () => {
    const { stub } = setup()
    expect(await screen.findByRole('heading', { level: 1, name: 'urn:eudi:pid:1' })).toBeTruthy()
    expect(stub.get).toHaveBeenCalledWith('cred-1')
    expect(screen.getByText('20 May 2026, 14:32')).toBeTruthy()
    expect(screen.getByText('21 May 2026, 09:05')).toBeTruthy()
    const claims = screen.getByRole('table', { name: 'Claims' })
    const rows = within(claims)
      .getAllByRole('row')
      .slice(1)
      .map((row) =>
        within(row)
          .getAllByRole('cell')
          .map((cell) => cell.textContent?.trim()),
      )
    expect(rows).toEqual([
      ['given_name', 'Ada'],
      ['address.country', 'NL'],
      ['nationalities[0]', 'NL'],
      ['nationalities[1]', 'IT'],
      ['portrait', '4 bytes'],
    ])
  })

  it('switches to the raw JSON with the keyboard', async () => {
    setup()
    await screen.findByRole('table', { name: 'Claims' })
    const user = userEvent.setup()
    const claimsTab = screen.getByRole('tab', { name: 'Claims' })
    expect(claimsTab.getAttribute('aria-selected')).toBe('true')
    claimsTab.focus()
    await user.keyboard('{ArrowRight}')

    const jsonTab = screen.getByRole('tab', { name: 'Raw JSON' })
    expect(jsonTab.getAttribute('aria-selected')).toBe('true')
    expect(document.activeElement).toBe(jsonTab)
    const json = JSON.parse(screen.getByLabelText('Credential as JSON').textContent ?? '')
    expect(json).toMatchObject({
      id: 'cred-1',
      type: 'urn:eudi:pid:1',
      claims: { given_name: 'Ada', portrait: '0x00000000' },
      raw: 'eyJ.sd.jwt~',
    })
    expect(screen.getByRole('tabpanel', { name: 'Raw JSON' })).toBeTruthy()
    expect(screen.queryByRole('tabpanel', { name: 'Claims' })).toBeNull()
  })

  it('asks for an inline confirmation before deleting, and can be cancelled', async () => {
    const { stub, deleted } = setup()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))

    expect(screen.getByText('Delete this credential?')).toBeTruthy()
    expect(stub.delete).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByText('Delete this credential?')).toBeNull()
    expect(stub.delete).not.toHaveBeenCalled()
    expect(deleted).toEqual([])
  })

  it('deletes once confirmed and tells the app', async () => {
    const { stub, deleted } = setup()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    expect(stub.delete).toHaveBeenCalledWith('cred-1')
    await screen.findByText('Details')
    expect(deleted).toEqual(['cred-1'])
  })

  it('shows a failed delete as an error and returns to the plain button', async () => {
    const { stub } = setup()
    stub.delete.mockRejectedValue(new WalletOpenError('disk full'))
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    expect(await screen.findByText('disk full')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Delete' })).toBeTruthy()
  })

  it('shows the error for a credential that is gone', async () => {
    const wallet = stubWallet()
    wallet.stub.get.mockRejectedValue(new WalletOpenError('No credential with id nope'))
    render(CredentialDetail, { id: 'nope', getWallet: wallet.getWallet, ondeleted: () => {} })
    expect(await screen.findByText('No credential with id nope')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull()
  })

  it('says so when the credential carries no claims', async () => {
    setup(credential({ claims: {} }))
    expect(await screen.findByText('The credential carries no claims.')).toBeTruthy()
  })

  it('renders image claims as bounded images with the claim name as alt, never as text', async () => {
    const uri = `data:image/jpeg;base64,${'A'.repeat(600)}`
    setup(credential({ claims: { picture: uri, portrait: Uint8Array.from([0xff, 0xd8, 0xff, 0xe0]) } }))
    const picture = (await screen.findByRole('img', { name: 'picture' })) as HTMLImageElement
    expect(picture.getAttribute('src')).toBe(uri)
    expect(picture.classList.contains('claim-image')).toBe(true)
    expect((screen.getByRole('img', { name: 'portrait' }) as HTMLImageElement).src).toMatch(/^data:image\/jpeg;base64,/)
    expect(screen.getByRole('table', { name: 'Claims' }).textContent).not.toContain('AAAAAAAA')
  })

  it('truncates long strings behind an accessible Show all toggle', async () => {
    const long = `${'abc'.repeat(100)}END`
    setup(credential({ claims: { note: long } }))
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Claims' })
    expect(table.textContent).not.toContain('END')
    const toggle = within(table).getByRole('button', { name: 'Show all of note' })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')

    await user.click(toggle)
    expect(table.textContent).toContain(long)
    const less = within(table).getByRole('button', { name: 'Show less of note' })
    expect(less.getAttribute('aria-expanded')).toBe('true')
    await user.click(less)
    expect(table.textContent).not.toContain('END')
  })

  it('builds Raw JSON only when its tab opens, highlighted by Shiki and complete', async () => {
    const uri = `data:image/jpeg;base64,${'A'.repeat(600)}`
    setup(credential({ claims: { picture: uri, name: 'Ada' } }))
    await screen.findByRole('table', { name: 'Claims' })
    expect(screen.queryByLabelText('Credential as JSON')).toBeNull()

    await userEvent.setup().click(screen.getByRole('tab', { name: 'Raw JSON' }))
    const block = screen.getByLabelText('Credential as JSON')
    expect(block.textContent).toContain(uri)

    await waitFor(() => expect(block.querySelector('pre.shiki span[style]')).not.toBeNull())
    const pre = block.querySelector('pre') as HTMLElement
    expect(pre.classList.contains('shiki')).toBe(true)
    expect(pre.classList.contains('catppuccin-frappe')).toBe(true)
    expect(pre.classList.contains('code-display-scroller')).toBe(true)
    expect(pre.getAttribute('tabindex')).toBe('0')
    expect(JSON.parse(pre.textContent ?? '')).toMatchObject({ id: 'cred-1', claims: { picture: uri, name: 'Ada' } })
  }, 20_000)
})
