import { WalletOpenError } from '@medusa-wallet/core'
import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import CredentialDetail from '../src/components/CredentialDetail.svelte'
import { credential, exchange, stubWallet } from './support.js'

describe('CredentialDetail', () => {
  function setup(found = credential(), logged = [exchange()]) {
    const wallet = stubWallet()
    wallet.stub.get.mockResolvedValue(found)
    wallet.stub.exchanges.list.mockResolvedValue(logged)
    const deleted: string[] = []
    render(CredentialDetail, { id: found.id, getWallet: wallet.getWallet, ondeleted: () => deleted.push(found.id) })
    return { ...wallet, deleted }
  }

  it('renders the metadata and the claims readably, grouping nested keys', async () => {
    const { stub } = setup()
    expect(await screen.findByRole('heading', { level: 1, name: 'urn:eudi:pid:1' })).toBeTruthy()
    expect(stub.get).toHaveBeenCalledWith('cred-1')
    expect(screen.getByText('20 May 2026, 14:32')).toBeTruthy()
    expect(screen.getByText('21 May 2026, 09:05')).toBeTruthy()
    const claims = screen.getByRole('table', { name: 'Claims' })
    const rows = within(claims)
      .getAllByRole('row')
      .slice(1)
      .map((row) => Array.from(row.querySelectorAll('td, th'), (cell) => cell.textContent?.trim()))
    expect(rows).toEqual([
      ['given_name', 'Ada'],
      ['address.country', 'NL'],
      ['nationalities'],
      ['[0]', 'NL'],
      ['[1]', 'IT'],
      ['portrait', '4 bytes'],
    ])
    // The full path stays available on hover.
    expect(within(claims).getByText('[1]').getAttribute('title')).toBe('nationalities[1]')
  })

  it('links to the log of the issuance that stored it, and has no way back to a list', async () => {
    const { stub } = setup(credential(), [exchange({ id: 'other', credentialIds: ['cred-9'] }), exchange()])
    const log = await screen.findByRole('link', { name: 'See the exchange log' })
    expect(log.getAttribute('href')).toBe('#/issuances/ex-1/log')
    expect(stub.exchanges.list).toHaveBeenCalledWith({ kind: 'issuance' })
    expect(screen.queryByRole('link', { name: /Back to/ })).toBeNull()
  })

  it('has no log link for a credential stored before the wallet kept logs', async () => {
    setup(credential(), [])
    expect(await screen.findByRole('table', { name: 'Claims' })).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'See the exchange log' })).toBeNull()
  })

  it('shows claims and the encoded view together, with no tabs', async () => {
    setup()
    expect(await screen.findByRole('table', { name: 'Claims' })).toBeTruthy()
    expect(await screen.findByText('Encoded SD-JWT')).toBeTruthy()
    expect(screen.queryByRole('tab')).toBeNull()
    expect(screen.queryByRole('tablist')).toBeNull()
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

  it('deletes once confirmed, with the log of its issuance, and tells the app', async () => {
    const { stub, deleted } = setup()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(screen.getByText(/forgets it and the log of the issuance that stored it/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    // core deletes the log with the credential.
    expect(stub.delete).toHaveBeenCalledWith('cred-1', { notifyIssuer: false })
    await screen.findByText('Details')
    expect(deleted).toEqual(['cred-1'])
  })

  it('hands the app what deleting told the issuer', async () => {
    const wallet = stubWallet()
    wallet.stub.get.mockResolvedValue(credential())
    const refused = {
      credentialId: 'cred-1',
      event: 'credential_deleted' as const,
      exchangeId: 'n-1',
      error: { name: 'IssuanceError', message: 'Notification (credential_deleted) failed: expired (HTTP 401)' },
    }
    wallet.stub.delete.mockResolvedValue(refused)
    const ondeleted = vi.fn()
    render(CredentialDetail, { id: 'cred-1', getWallet: wallet.getWallet, ondeleted })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(screen.getByText(/The issuer is not told\./)).toBeTruthy()
    await user.click(screen.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }))
    expect(screen.getByText(/The issuer is told \(credential_deleted\)/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    expect(wallet.stub.delete).toHaveBeenCalledWith('cred-1', { notifyIssuer: true })
    await vi.waitFor(() => expect(ondeleted).toHaveBeenCalledWith([refused]))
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
})
