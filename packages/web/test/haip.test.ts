import { PresentationRequestError, type ProfileReport, StrictModeError } from '@medusa-wallet/core'
import { cleanup, render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import ExchangeLog from '../src/components/ExchangeLog.svelte'
import Verify from '../src/components/Verify.svelte'
import { profileSummary, ruleLabel } from '../src/lib/profiles.js'
import {
  credential,
  declineResult,
  presentationRequest,
  presentationResult,
  stubWallet,
  verification,
} from './support.js'

/*
 * The HAIP 1.0 report core makes of a request (`ResolvedPresentationRequest.profiles.haip`, or a failure's) and keeps on
 * its exchange, shown with the request on the Verify page, then in its result, and in the exchange log: a summary chip, `N over M rules met`, and one row per rule.
 */

const REPORT: ProfileReport = {
  met: false,
  items: [
    {
      rule: 'request_uri_signed',
      met: true,
      spec: 'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §5.10',
      detail: 'a signed Request Object fetched from request_uri (GET)',
    },
    {
      rule: 'response_mode',
      met: false,
      spec: 'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §8.3',
      detail: 'response_mode direct_post, not direct_post.jwt',
    },
  ],
}

const REQUEST_URI = 'openid4vp://?client_id=x509_hash%3Averifier-hash&request_uri=https%3A%2F%2Fverifier.example%2Fr'

function rows(table: HTMLElement) {
  return within(table)
    .getAllByRole('row')
    .slice(1)
    .map((row) =>
      within(row)
        .getAllByRole('cell')
        .map((cell) => cell.textContent?.trim()),
    )
}

/** Pastes the request on the Verify page and resolves it. */
async function resolve(wallet: ReturnType<typeof stubWallet>) {
  render(Verify, { getWallet: wallet.getWallet, proxyUrl: '' })
  const user = userEvent.setup()
  await user.click(screen.getByLabelText('Request deeplink'))
  await user.paste(REQUEST_URI)
  await user.click(screen.getByRole('button', { name: 'Resolve' }))
  return user
}

/** Resolves a request with `requestReport`, then answers it: the exchange has `report`. */
async function answer(action: 'Share' | 'Decline', report: ProfileReport | undefined, requestReport?: ProfileReport) {
  const wallet = stubWallet()
  wallet.stub.resolveRequest.mockResolvedValue(
    presentationRequest({ ...(requestReport && { profiles: { haip: requestReport } }) }),
  )
  wallet.stub.list.mockResolvedValue([credential()])
  wallet.stub.present.mockResolvedValue(presentationResult())
  wallet.stub.decline.mockResolvedValue(declineResult())
  wallet.stub.exchanges.get.mockImplementation(async (id: string) =>
    verification({ id, ...(report && { profiles: { haip: report } }) }),
  )
  const user = await resolve(wallet)
  await screen.findByRole('heading', { level: 2, name: 'Verifier' })
  await user.click(screen.getByRole('button', { name: action }))
  return wallet
}

describe('HAIP 1.0 report', () => {
  it('shows with the resolved request, before any answer', async () => {
    const wallet = stubWallet()
    wallet.stub.resolveRequest.mockResolvedValue(presentationRequest({ profiles: { haip: REPORT } }))
    await resolve(wallet)

    const section = (await screen.findByText('HAIP 1.0 profile:')).closest('section') as HTMLElement
    expect(within(section).getByRole('heading', { level: 2, name: 'Verifier' })).toBeTruthy()
    expect(within(section).getByText(/1 over 2 rules met/)).toBeTruthy()
    expect(wallet.stub.present).not.toHaveBeenCalled()
  })

  it("gives way to the exchange's once answered", async () => {
    await answer('Share', { ...REPORT, met: true }, REPORT)
    await screen.findByText('Presented to the verifier')
    await waitFor(() => expect(screen.getAllByText('HAIP 1.0 profile:')).toHaveLength(1))
    const section = screen.getByText('HAIP 1.0 profile:').closest('section') as HTMLElement
    expect(within(section).queryByRole('heading', { level: 2, name: 'Verifier' })).toBeNull()
  })

  it('shows under the error of a request that failed to resolve, or that strict mode refused', async () => {
    for (const failure of [
      new PresentationRequestError('transaction_data names no query', 'invalid_transaction_data'),
      new StrictModeError([]),
    ]) {
      failure.profiles = { haip: REPORT }
      const wallet = stubWallet()
      wallet.stub.resolveRequest.mockRejectedValue(failure)
      await resolve(wallet)

      expect(await screen.findByText('HAIP 1.0 profile:')).toBeTruthy()
      expect(screen.queryByRole('heading', { level: 2, name: 'Verifier' })).toBeNull()
      cleanup()
    }
  })

  it('shows under the Verify result once shared, read from the exchange', async () => {
    const { stub } = await answer('Share', REPORT)

    const heading = await screen.findByText('HAIP 1.0 profile:')
    const report = heading.closest('.profile-report') as HTMLElement
    expect(stub.exchanges.get).toHaveBeenCalledWith('vp-1')
    expect(within(report).getByText(/1 over 2 rules met\. A report only/)).toBeTruthy()
    expect(rows(within(report).getByRole('table'))).toEqual([
      [
        'Signed request by request_uri request_uri_signed',
        'Met',
        'a signed Request Object fetched from request_uri (GET)',
        'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §5.10',
      ],
      [
        'Response mode direct_post.jwt response_mode',
        'Not met',
        'response_mode direct_post, not direct_post.jwt',
        'OpenID4VC HAIP 1.0 §5.1, OpenID4VP 1.0 §8.3',
      ],
    ])
  })

  it('shows once declined too, and nothing for an exchange without one', async () => {
    const { stub } = await answer('Decline', { ...REPORT, met: true, items: [REPORT.items[0] as never] })
    expect(await screen.findByText('HAIP 1.0 profile:')).toBeTruthy()
    expect(stub.exchanges.get).toHaveBeenCalledWith('vp-2')
    expect(screen.getAllByText('Met').length).toBeGreaterThan(0)
  })

  it('shows nothing when the exchange has no report', async () => {
    await answer('Share', undefined)
    await screen.findByText('Presented to the verifier')
    expect(screen.queryByText('HAIP 1.0 profile:')).toBeNull()
  })

  it('shows in the presentation step of the exchange log', async () => {
    const wallet = stubWallet()
    wallet.stub.exchanges.get.mockResolvedValue(verification({ profiles: { haip: REPORT } }))
    render(ExchangeLog, { id: 'vp-1', getWallet: wallet.getWallet })

    const heading = await screen.findByText('HAIP 1.0 profile:')
    const section = heading.closest('section') as HTMLElement
    expect(within(section).getByRole('heading', { level: 2 }).textContent).toMatch(/present/i)
    expect(screen.getAllByText('HAIP 1.0 profile:')).toHaveLength(1)
  })

  it('shows in the request step of the exchange log when nothing was answered', async () => {
    const wallet = stubWallet()
    const logged = verification({ profiles: { haip: REPORT } })
    wallet.stub.exchanges.get.mockResolvedValue({
      ...logged,
      steps: logged.steps.filter(({ name }) => name !== 'presentation'),
    })
    render(ExchangeLog, { id: 'vp-1', getWallet: wallet.getWallet })

    const section = (await screen.findByText('HAIP 1.0 profile:')).closest('section') as HTMLElement
    expect(within(section).getByRole('heading', { level: 2 }).textContent).toMatch(/request/i)
  })
})

describe('profile labels', () => {
  it('names each rule, falling back to its id, and counts the rules met', () => {
    expect(ruleLabel('x5c_no_trust_anchor')).toBe('No trust anchor in x5c')
    expect(ruleLabel('some_future_rule')).toBe('some_future_rule')
    expect(profileSummary(REPORT)).toEqual({ label: 'Not met', count: '1 over 2 rules met', met: false })
  })
})
