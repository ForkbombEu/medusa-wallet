import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { render, screen } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import CredentialDetail from '../src/components/CredentialDetail.svelte'
import Home from '../src/components/Home.svelte'
import Receive from '../src/components/Receive.svelte'
import Spinner from '../src/components/Spinner.svelte'
import type { WalletLike } from '../src/lib/wallet.js'
import { credential, offer, stubWallet } from './support.js'

const css = readFileSync(resolve(import.meta.dirname, '../src/app.css'), 'utf8')
const rule = (selector: string) => css.match(new RegExp(`(?:^|\\n)${selector} \\{([^}]*)\\}`))?.[1] ?? ''

describe('Spinner', () => {
  it('is a ring hidden from assistive technology, so the text beside it names what is loading', () => {
    const { container } = render(Spinner)
    const ring = container.querySelector('.spinner')
    expect(ring?.getAttribute('aria-hidden')).toBe('true')
    expect(ring?.textContent).toBe('')
  })

  it('is a plain indigo ring from the brand tokens, still under reduced motion (DESIGN.md section 10)', () => {
    expect(rule('\\.spinner')).toContain('border: 2px solid var(--brand-primary)')
    expect(rule('\\.spinner')).toContain('animation: spinner-turn')
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.spinner \{\s*animation: none;/)
  })

  it('shows beside the loading text while the wallet opens', () => {
    render(Home, { tab: 'issuances', getWallet: () => new Promise<WalletLike>(() => {}) })
    const status = screen.getByRole('status')
    expect(status.textContent).toBe('Loading issuances…')
    expect(status.querySelector('.spinner')).not.toBeNull()
  })

  it('turns in the Receive button while the offer is received, keeping its label', async () => {
    const { stub, getWallet } = stubWallet()
    stub.resolveOffer.mockResolvedValue(offer())
    stub.receivePreAuthorized.mockReturnValue(new Promise(() => {}))
    render(Receive, { getWallet, proxyUrl: 'https://it.proxy.credimi.io/', navigate: vi.fn() })
    const user = userEvent.setup()
    await user.click(screen.getByLabelText('Offer deeplink'))
    await user.paste('openid-credential-offer://?credential_offer_uri=https://issuer.example/o/1')
    await user.click(screen.getByRole('button', { name: 'Receive' }))

    const button = await screen.findByRole('button', { name: 'Receiving…' })
    expect(button.querySelector('.spinner')).not.toBeNull()
  })

  it('turns in the Delete button while the credential is deleted', async () => {
    const { stub, getWallet } = stubWallet()
    stub.get.mockResolvedValue(credential())
    stub.delete.mockReturnValue(new Promise(() => {}))
    render(CredentialDetail, { id: 'cred-1', getWallet, ondeleted: vi.fn() })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Delete credential' }))

    const button = await screen.findByRole('button', { name: 'Deleting…' })
    expect(button.querySelector('.spinner')).not.toBeNull()
  })
})
