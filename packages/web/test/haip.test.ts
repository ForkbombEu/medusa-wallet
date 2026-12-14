import type { ProfileReport } from '@medusa-wallet/core'
import { render, screen, within } from '@testing-library/svelte'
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
 * The HAIP 1.0 report core keeps on a verification exchange (`profiles.haip`), shown in the Verify result and in the
 * exchange log: a summary chip, `N over M rules met`, and one row per rule.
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

async function answer(action: 'Share' | 'Decline', report: ProfileReport | undefined) {
  const wallet = stubWallet()
  wallet.stub.resolveRequest.mockResolvedValue(presentationRequest())
  wallet.stub.list.mockResolvedValue([credential()])
  wallet.stub.present.mockResolvedValue(presentationResult())
  wallet.stub.decline.mockResolvedValue(declineResult())
  wallet.stub.exchanges.get.mockImplementation(async (id: string) =>
    verification({ id, ...(report && { profiles: { haip: report } }) }),
  )
  render(Verify, { getWallet: wallet.getWallet, proxyUrl: '' })
  const user = userEvent.setup()
  await user.click(screen.getByLabelText('Request deeplink'))
  await user.paste(REQUEST_URI)
  await user.click(screen.getByRole('button', { name: 'Resolve' }))
  await screen.findByRole('heading', { level: 2, name: 'Verifier' })
  await user.click(screen.getByRole('button', { name: action }))
  return wallet
}

describe('HAIP 1.0 report', () => {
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
})

describe('profile labels', () => {
  it('names each rule, falling back to its id, and counts the rules met', () => {
    expect(ruleLabel('x5c_no_trust_anchor')).toBe('No trust anchor in x5c')
    expect(ruleLabel('some_future_rule')).toBe('some_future_rule')
    expect(profileSummary(REPORT)).toEqual({ label: 'Not met', count: '1 over 2 rules met', met: false })
  })
})
