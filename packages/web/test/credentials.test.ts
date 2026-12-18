import {
  type Credential,
  type EstablishedCredentialStatus,
  StrictModeError,
  type UnestablishedCredentialStatus,
  WalletOpenError,
} from '@medusa-wallet/core'
import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import CredentialDetail from '../src/components/CredentialDetail.svelte'
import { credential, exchange, finding, stubWallet } from './support.js'

const UNVERIFIED: Partial<Credential> = {
  verification: 'failed',
  verificationReport: {
    verified: false,
    checkedOn: 'receipt',
    checkedAt: new Date(2026, 4, 21, 9, 5),
    keyHeld: false,
    findings: [
      finding({
        code: 'issuance.credential.signature_invalid',
        severity: 'error',
        message: 'the SD-JWT VC signature does not verify with the key of its `x5c` leaf certificate',
        spec: 'RFC 7515 §5.2',
        step: 'issuance',
        area: 'issuance',
      }),
    ],
  },
}

describe('CredentialDetail', () => {
  function setup(found = credential(), logged = [exchange()]) {
    const wallet = stubWallet()
    wallet.stub.get.mockResolvedValue(found)
    wallet.stub.exchanges.list.mockResolvedValue(logged)
    const deleted: string[] = []
    render(CredentialDetail, {
      id: found.id,
      getWallet: wallet.getWallet,
      ondeleted: () => deleted.push(found.id),
    })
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

  it('says a credential verified on receipt, with nothing more', async () => {
    setup()
    expect(await screen.findByText('Verified')).toBeTruthy()
    expect(screen.getByText('Yes, on receipt')).toBeTruthy()
    expect(screen.queryByText('Unverified')).toBeNull()
  })

  it('says an imported credential was verified on import', async () => {
    setup(
      credential({
        verificationReport: {
          verified: true,
          checkedOn: 'import',
          checkedAt: new Date(2026, 4, 21, 9, 5),
          keyHeld: true,
          findings: [],
        },
      }),
    )
    expect(await screen.findByText('Yes, on import')).toBeTruthy()
  })

  it('says a credential stored before medusa recorded verification was not checked', async () => {
    setup(credential({ verification: 'unchecked' }))
    expect(await screen.findByText('Not checked')).toBeTruthy()
    expect(screen.queryByText(/^Yes/)).toBeNull()
    expect(screen.queryByText(/What verifying it/)).toBeNull()
  })

  it('marks a credential kept unverified, with what failed and why it cannot be presented', async () => {
    setup(credential(UNVERIFIED))
    expect(await screen.findByText('Unverified')).toBeTruthy()
    expect(screen.getByText('Bound to a key the wallet does not hold')).toBeTruthy()
    expect(screen.getByText('What verifying it on receipt found')).toBeTruthy()
    expect(screen.getByText('issuance.credential.signature_invalid')).toBeTruthy()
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

  describe('status', () => {
    const statusList = { uri: 'https://status.example/lists/1', idx: 7 }
    const checked = (overrides: Partial<EstablishedCredentialStatus> = {}): EstablishedCredentialStatus => ({
      credentialId: 'cred-1',
      established: true,
      status: 'INVALID',
      value: 1,
      idx: 7,
      uri: statusList.uri,
      signer: { method: 'x5c', subject: 'CN=Status List', issuer: 'CN=Status List', thumbprint: 'thumb' },
      signerLinkedToIssuer: false,
      list: { format: 'jwt', issuedAt: new Date(2026, 4, 22, 10, 0), bits: 1 },
      checkedAt: new Date(2026, 4, 22, 10, 1),
      exchangeId: 'st-1',
      findings: [],
      ...overrides,
    })
    const statusSection = () => screen.getByRole('region', { name: 'Status' })

    const notValid = finding({
      code: 'status.not_valid',
      severity: 'error',
      message: "The credential's status is INVALID (0x01) in https://status.example/lists/1 at index 7",
      spec: 'draft-ietf-oauth-status-list-16 §8.3',
      step: 'status',
      area: 'status',
    })
    const unlinked = finding({
      code: 'status.signer_not_linked',
      severity: 'info',
      message: "the status list is not signed by the credential's issuer key: CN=Status List",
      spec: 'draft-ietf-oauth-status-list-16 §11.3',
      step: 'status',
      area: 'status',
    })

    it('checks on demand and reports the status, who signed the list, and what the check found', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValue(checked({ findings: [notValid, unlinked] }))
      const user = userEvent.setup()
      await screen.findByRole('button', { name: 'Check status' })
      expect(statusSection().textContent).toContain(statusList.uri)
      expect(within(statusSection()).queryByText('Status', { selector: 'dt' })).toBeNull()

      await user.click(screen.getByRole('button', { name: 'Check status' }))

      expect(stub.checkStatus).toHaveBeenCalledWith('cred-1', { aggregation: false })
      const section = statusSection()
      expect(await within(section).findByText('Invalid (revoked)', { exact: false, selector: 'dd' })).toBeTruthy()
      expect(within(section).getByText('0x01')).toBeTruthy()
      expect(within(section).getAllByText('CN=Status List', { exact: false }).length).toBeGreaterThan(0)
      // Reported, never a failure: the error is shown, the unlinked signer (info) is below the default level.
      const found = within(section).getByText('What the check found').closest('.alert') as HTMLElement
      expect(found.textContent).toContain("Error · Credential status: The credential's status is INVALID (0x01)")
      expect(found.textContent).toContain('status.not_valid · draft-ietf-oauth-status-list-16 §8.3')
      expect(found.textContent).not.toContain('not signed by')
      expect(found.textContent).toContain('1 more finding is below the level shown (Settings).')
      expect(within(section).getByText('22 May 2026, 10:01')).toBeTruthy()
      const log = within(section).getByRole('link', { name: 'See the exchange log ↗' })
      expect(log.getAttribute('href')).toBe('#/statuses/st-1/log')
      // Reporting only: nothing is deleted.
      expect(stub.delete).not.toHaveBeenCalled()
    })

    it('raises no warning when the issuer key signed the list', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValue(checked({ status: 'VALID', value: 0, signerLinkedToIssuer: true }))
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      expect(await within(statusSection()).findByText('Valid', { exact: false, selector: 'dd' })).toBeTruthy()
      expect(within(statusSection()).getByText('0x00')).toBeTruthy()
      expect(screen.queryByText('What the check found')).toBeNull()
    })

    it('lists what is wrong with a list the status was read from', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValue(
        checked({
          findings: [
            finding({
              code: 'status.list_expired',
              severity: 'error',
              message: 'the Status List Token expired at 2026-05-22T09:00:00.000Z',
              area: 'status',
              step: 'status',
            }),
          ],
        }),
      )
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      const title = await within(statusSection()).findByText('What the check found')
      expect(title.closest('.alert')?.textContent).toContain('expired at 2026-05-22T09:00:00.000Z')
      expect(title.closest('.alert')?.textContent).toContain('status.list_expired')
    })

    const unestablished = (overrides: Partial<UnestablishedCredentialStatus> = {}): UnestablishedCredentialStatus => ({
      credentialId: 'cred-1',
      established: false,
      reason: { code: 'status.http_error', message: 'The status list answered HTTP 503', response: 'down' },
      idx: 7,
      uri: statusList.uri,
      checkedAt: new Date(2026, 4, 22, 10, 1),
      exchangeId: 'st-2',
      findings: [
        finding({
          code: 'status.http_error',
          severity: 'error',
          message: 'The status list answered HTTP 503',
          spec: 'draft-ietf-oauth-status-list-16 §8.3',
          step: 'status',
          area: 'status',
        }),
      ],
      ...overrides,
    })

    it('reports a status it cannot establish, with why, the answer and the log, never as a failure', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValue(unestablished())
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      const section = statusSection()
      const title = await within(section).findByText('No status established')
      const alert = title.closest('.alert') as HTMLElement
      expect(alert.getAttribute('role')).toBe('status')
      expect(alert.textContent).toContain('The status list answered HTTP 503')
      expect(alert.textContent).toContain('status.http_error')
      expect(alert.textContent).toContain('Status list response')
      expect(within(section).queryByRole('alert')).toBeNull()
      expect(within(section).getByText('Not established', { exact: false, selector: 'dd' })).toBeTruthy()
      const found = within(section).getByText('What the check found').closest('.alert') as HTMLElement
      expect(found.textContent).toContain('status.http_error')
      expect(within(section).queryByText("Issuer's key")).toBeNull()
      expect(within(section).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
        '#/statuses/st-2/log',
      )
    })

    /** A status not established for a credential with no reference it can follow: no `idx` nor `uri`. */
    const withoutReference = (overrides: Partial<UnestablishedCredentialStatus>): UnestablishedCredentialStatus => {
      const { idx: _idx, uri: _uri, ...status } = unestablished(overrides)
      return status
    }

    // A credential with no reference can still be checked: core says so, and the aggregation of its issuer can be listed.
    it('checks a credential without a status list, and says, as information, that it carries no reference', async () => {
      const { stub } = setup(credential())
      stub.checkStatus.mockResolvedValue(
        withoutReference({
          reason: { code: 'status.no_reference', message: 'The credential carries no status list reference' },
          findings: [
            finding({
              code: 'status.no_reference',
              severity: 'info',
              message: 'The credential carries no status list reference',
              spec: 'draft-ietf-oauth-status-list-16 §8.3',
              step: 'status',
              area: 'status',
            }),
          ],
        }),
      )
      const user = userEvent.setup()
      const intro = 'The credential points at no status list the wallet can follow.'
      expect(await screen.findByText(intro, { exact: false })).toBeTruthy()
      expect(within(statusSection()).queryByText('Status list', { selector: 'dt' })).toBeNull()

      await user.click(screen.getByRole('button', { name: 'Check status' }))

      expect(stub.checkStatus).toHaveBeenCalledWith('cred-1', { aggregation: false })
      const section = statusSection()
      const alert = (await within(section).findByText('No status established')).closest('.alert') as HTMLElement
      expect(alert.classList.contains('alert-info')).toBe(true)
      expect(alert.textContent).toContain('The credential carries no status list reference')
      expect(alert.textContent).toContain('[status.no_reference]')
      expect(within(section).getByText('Not established', { exact: false, selector: 'dd' })).toBeTruthy()
      expect(within(section).queryByText('Status list', { selector: 'dt' })).toBeNull()
      expect(within(section).queryByText('Index', { selector: 'dt' })).toBeNull()
      expect(within(section).queryByText(intro, { exact: false })).toBeNull()
      // The info finding is below the default level: the alert above is what says it.
      expect(within(section).queryByText('What the check found')).toBeNull()
      expect(within(section).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
        '#/statuses/st-2/log',
      )
    })

    it('checks a credential whose reference is malformed, and reports why as a warning', async () => {
      const malformed = finding({
        code: 'status.reference_malformed',
        severity: 'error',
        message:
          "The credential's status list reference is malformed: `status.status_list.idx` is not a non-negative integer",
        spec: 'draft-ietf-oauth-status-list-16 §8.3',
        step: 'status',
        area: 'status',
      })
      const { stub } = setup(
        credential({
          statusOnReceipt: { checkedAt: new Date(2026, 4, 22, 9, 30), strict: false, findings: [malformed] },
        }),
      )
      stub.checkStatus.mockResolvedValue(
        withoutReference({
          reason: { code: malformed.code, message: malformed.message },
          findings: [malformed],
        }),
      )
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      const section = statusSection()
      const alert = (await within(section).findByText('No status established')).closest('.alert') as HTMLElement
      expect(alert.classList.contains('alert-warning')).toBe(true)
      expect(alert.textContent).toContain('[status.reference_malformed]')
      expect(within(section).queryByRole('alert')).toBeNull()
      expect(within(section).getByText('On receipt').nextElementSibling?.textContent).toMatch(/^\s*Unknown,/)
      expect(within(section).getByText('Not established', { exact: false, selector: 'dd' })).toBeTruthy()
      const found = within(section).getByText('What the check found').closest('.alert') as HTMLElement
      expect(found.textContent).toContain('status.reference_malformed')
    })

    it('shows what a list whose signature does not verify says, as unverified', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValue(
        unestablished({
          reason: { code: 'status.unverifiable', message: 'the Status List Token signature does not verify' },
          signer: { method: 'x5c', subject: 'CN=Forged', issuer: 'CN=Forged', thumbprint: 'thumb' },
          list: { format: 'jwt', bits: 1 },
          unverified: { status: 'INVALID', value: 1 },
          findings: [],
        }),
      )
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      const section = statusSection()
      const status = await within(section).findByText('Not established', { exact: false, selector: 'dd' })
      expect(status.textContent).toContain('the list, unverified, says Invalid (revoked)')
      expect(status.textContent).toContain('0x01')
      expect(within(section).getByText('Signed by, as the list says')).toBeTruthy()
      expect(within(section).getByText('CN=Forged')).toBeTruthy()
      expect(within(section).queryByText('Status list response')).toBeNull()
    })

    it('fails a check in strict mode when the status is not Valid, with the log of the check', async () => {
      const { stub } = setup(credential({ statusList }))
      const notValid = finding({
        code: 'status.not_valid',
        severity: 'error',
        message: "The credential's status is INVALID (0x01) in https://status.example/lists/1 at index 7",
        area: 'status',
      })
      stub.checkStatus.mockRejectedValue(
        new StrictModeError([notValid], { exchangeId: 'st-3', status: checked({ exchangeId: 'st-3' }) }),
      )
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Check status' }))

      const alert = await within(statusSection()).findByRole('alert')
      expect(alert.textContent).toContain('StrictModeError')
      expect(alert.textContent).toContain("Strict mode (status) refuses it: The credential's status is INVALID (0x01)")
      expect(within(statusSection()).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
        '#/statuses/st-3/log',
      )
    })

    it('shows what the check on receipt found, and its warnings', async () => {
      const statusOnReceipt = {
        checkedAt: new Date(2026, 4, 22, 9, 30),
        strict: false,
        status: 'INVALID' as const,
        value: 1,
        signerLinkedToIssuer: false,
        findings: [
          finding({
            code: 'status.not_valid',
            severity: 'error',
            message: "The credential's status is INVALID (0x01) in https://status.example/lists/1 at index 7",
            area: 'status',
          }),
        ],
      }
      setup(credential({ statusList, statusOnReceipt }))
      await screen.findByRole('button', { name: 'Check status' })

      const section = statusSection()
      expect(within(section).getByText('On receipt').nextElementSibling?.textContent).toMatch(
        /^\s*Invalid \(revoked\),\s*22 May 2026, 09:30\s*$/,
      )
      const title = within(section).getByText('What the check on receipt found')
      expect(title.closest('.alert')?.textContent).toContain('status is INVALID (0x01)')
    })

    it("lists the issuer's status lists when asked for the aggregation", async () => {
      const { stub } = setup(credential({ statusList }))
      const aggregationUri = 'https://status.example/aggregation'
      stub.checkStatus.mockResolvedValue(
        checked({
          list: { format: 'cwt', issuedAt: new Date(2026, 4, 22, 10, 0), bits: 1, aggregationUri },
          aggregation: {
            source: 'status_list',
            uri: aggregationUri,
            statusLists: [statusList.uri, `${statusList.uri}2`],
          },
        }),
      )
      const user = userEvent.setup()
      await screen.findByRole('button', { name: 'Check status' })
      await user.click(screen.getByRole('switch', { name: "Also list the issuer's status lists (aggregation)" }))
      await user.click(screen.getByRole('button', { name: 'Check status' }))

      expect(stub.checkStatus).toHaveBeenCalledWith('cred-1', { aggregation: true })
      const section = statusSection()
      await within(section).findByText('Status lists')
      expect(within(section).getByText(aggregationUri)).toBeTruthy()
      expect(
        within(section)
          .getAllByRole('listitem')
          .map((item) => item.textContent),
      ).toEqual([statusList.uri, `${statusList.uri}2`])
    })

    it('says when no aggregation is advertised, and shows the finding when it could not be fetched', async () => {
      const { stub } = setup(credential({ statusList }))
      stub.checkStatus.mockResolvedValueOnce(checked())
      const user = userEvent.setup()
      await screen.findByRole('button', { name: 'Check status' })
      await user.click(screen.getByRole('switch', { name: "Also list the issuer's status lists (aggregation)" }))
      await user.click(screen.getByRole('button', { name: 'Check status' }))
      expect(await within(statusSection()).findByText(/No status list aggregation is advertised/)).toBeTruthy()

      stub.checkStatus.mockResolvedValueOnce(
        checked({
          aggregation: {
            source: 'issuer_metadata',
            uri: 'https://status.example/aggregation',
            error: { name: 'StatusCheckError', message: 'The status list aggregation answered HTTP 503' },
          },
          findings: [
            finding({
              code: 'status.aggregation_unavailable',
              severity: 'warning',
              message:
                'the status list aggregation could not be fetched: The status list aggregation answered HTTP 503',
              area: 'status',
              step: 'status',
            }),
          ],
        }),
      )
      await user.click(screen.getByRole('button', { name: 'Check status' }))
      expect(await within(statusSection()).findByText('What the check found')).toBeTruthy()
      expect(statusSection().textContent).toContain('answered HTTP 503')
      expect(screen.queryByText(/No status list aggregation is advertised/)).toBeNull()
    })
  })
})
