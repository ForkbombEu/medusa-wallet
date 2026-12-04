import { existsSync } from 'node:fs'
import type { Browser, Page } from 'playwright-core'
import { chromium } from 'playwright-core'
import type { PreviewServer } from 'vite'
import { build, preview } from 'vite'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

// Smoke test of the built app in a real browser against capture-wallet, through the default CORS proxy (ghisa).
// It needs CAPTURE_WALLET_URL and a Chromium (WEB_E2E_CHROME, or the one Playwright installed).
const captureWalletUrl = process.env.CAPTURE_WALLET_URL?.replace(/\/$/, '')
const chromePath = process.env.WEB_E2E_CHROME ?? chromium.executablePath()
const runnable = Boolean(captureWalletUrl) && existsSync(chromePath)

const SESSION = {
  issuer_configuration_id: 'eu-pid-jwt-proof-only',
  credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
  flow: 'pre_authorized_code',
}

describe.skipIf(!runnable)('web wallet against capture-wallet', () => {
  let server: PreviewServer
  let browser: Browser
  let page: Page
  let offer: string

  beforeAll(async () => {
    const root = import.meta.dirname.replace(/\/test$/, '')
    await build({ root, logLevel: 'error' })
    server = await preview({ root, logLevel: 'error', preview: { port: 4181, strictPort: false, open: false } })
    const response = await fetch(`${captureWalletUrl}/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(SESSION),
    })
    expect(response.ok).toBe(true)
    offer = ((await response.json()) as { deeplink: string }).deeplink
    browser = await chromium.launch({ executablePath: chromePath })
    page = await browser.newPage()
    await page.goto(server.resolvedUrls?.local[0] ?? 'http://localhost:4181/')
  }, 60_000)

  afterAll(async () => {
    await browser?.close()
    await new Promise<void>((done) => (server ? server.httpServer.close(() => done()) : done()))
  })

  it('shows the branded shell', async () => {
    expect(await page.title()).toBe('Medusa wallet')
    await expect.poll(() => page.getByRole('heading', { level: 1 }).textContent()).toBe('Get a credential or verify it')
    expect(await page.getByRole('img', { name: 'Credimi' }).count()).toBeGreaterThan(0)
    expect(await page.getByRole('tab', { name: /Issuances/ }).getAttribute('aria-selected')).toBe('true')
    await page.getByRole('link', { name: 'Receive a credential' }).first().click()
    await expect.poll(() => page.getByRole('heading', { level: 1 }).textContent()).toBe('Receive a credential')
  })

  it('resolves the offer through the proxy and shows issuer, configuration and grants', async () => {
    await page.getByLabel('Offer deeplink').fill(offer)
    await page.getByRole('button', { name: 'Inspect' }).click()
    await page.getByText('What the issuer offers').waitFor({ timeout: 30_000 })

    const body = (await page.locator('main').textContent()) ?? ''
    expect(body).toContain(new URL(captureWalletUrl ?? '').host)
    expect(body).toContain('Offered')
    expect(body).toContain(SESSION.credential_configuration_id)
    expect(await page.getByRole('button', { name: 'Receive', exact: true }).isVisible()).toBe(true)
  }, 60_000)

  it('receives the credential through the proxy', async () => {
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 45_000 })

    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }

    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.textContent()).toContain('SD-JWT VC')
    expect(await table.textContent()).toContain('Succeeded')

    // The log keeps every request and answer of the issuance, in steps.
    await table
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    await page.getByRole('heading', { level: 2, name: 'Issuance' }).waitFor()
    const steps = await page.getByRole('heading', { level: 2 }).allTextContents()
    expect(steps.map((step) => step.trim())).toEqual(['Offer and metadata', 'Authorization', 'Issuance', 'Storage'])
    const token = page.locator('summary', { hasText: /POST .*\/token/ })
    expect(await token.textContent()).toMatch(/200/)
    await token.click()
    await page
      .getByRole('table', { name: 'Request body, form fields' })
      .getByText('pre-authorized_code')
      .first()
      .waitFor()
    expect(await page.getByRole('group', { name: 'Response body' }).first().textContent()).toContain('access_token')
    expect(await page.locator('summary', { hasText: /POST .*\/credential/ }).count()).toBe(1)

    // The detail page shows claims beside the received SD-JWT taken apart: every disclosure digest must match the signed part.
    await page.getByRole('link', { name: 'Home' }).click()
    await table.getByRole('link', { name: /pid/ }).first().click()
    await page.getByRole('link', { name: 'See the exchange log' }).waitFor()
    await page.getByRole('button', { name: /^Disclosure 1:/ }).waitFor()
    expect(await page.getByText('Digest not found in the signed part').count()).toBe(0)
    expect(await page.getByText('Digest matches the signed part').count()).toBeGreaterThan(0)
  }, 90_000)
})
