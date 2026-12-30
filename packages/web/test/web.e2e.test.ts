import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Browser, Page } from 'playwright-core'
import { chromium } from 'playwright-core'
import type { PreviewServer } from 'vite'
import { build, preview } from 'vite'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  createPresentationSession,
  getPresentationSession,
  SD_JWT_PID_DCQL,
} from '../../core/test/support/capture-wallet.js'
import { generateKeyAttester } from '../../core/test/support/certificate.js'
import { TestIssuer } from '../../core/test/support/test-issuer.js'
import { retryUpstream } from '../../core/test/support/upstream.js'
import { DEPLOYMENT_ATTESTER, OWN_ATTESTER } from '../src/lib/settings.js'

// Smoke test of the built app in a real browser against capture-wallet, through the default CORS proxy (ghisa).
// It needs CAPTURE_WALLET_URL and a Chromium (WEB_E2E_CHROME, or the one Playwright installed).
const captureWalletUrl = process.env.CAPTURE_WALLET_URL?.replace(/\/$/, '')
const chromePath = process.env.WEB_E2E_CHROME ?? chromium.executablePath()
const runnable = Boolean(captureWalletUrl) && existsSync(chromePath)
// Skipped, these tests leave a green check that says nothing about the web wallet: in CI a missing Chromium is a failure.
if (captureWalletUrl && !runnable && process.env.GITHUB_ACTIONS === 'true') {
  throw new Error(`No Chromium at ${chromePath}: the e2e job installs it before the tests (.github/workflows/ci.yml)`)
}

const SESSION = {
  issuer_configuration_id: 'eu-pid-jwt-proof-only',
  credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
}

// Offers both the jwt and the attestation proof type, each requiring key attestations.
const DEVICE_BOUND_SESSION = {
  issuer_configuration_id: 'eu-pid-device-bound',
  credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.key-attestation-required',
}

// The session of each offer, to read what capture-wallet heard.
const sessions = new Map<string, string>()

/**
 * A capture-wallet session for `flow`, returning its id and offer deeplink. Asked for again on an upstream failure:
 * neither the hook nor these tests are retried, and nothing has used the session yet.
 */
async function createSession(
  flow: 'pre_authorized_code' | 'authorization_code',
  session: Record<string, string> = SESSION,
  options: Record<string, unknown> = {},
): Promise<{ session_id: string; deeplink: string }> {
  return retryUpstream('POST /sessions', async () => {
    const response = await fetch(`${captureWalletUrl}/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...session, flow, ...options }),
    })
    // Not an assertion: one is never taken for an upstream failure.
    if (!response.ok)
      throw new Error(`capture-wallet ${response.url}: HTTP ${response.status} ${await response.text()}`)
    return (await response.json()) as { session_id: string; deeplink: string }
  })
}

/** A capture-wallet session for `flow`, returning its offer deeplink. */
async function createOffer(
  flow: 'pre_authorized_code' | 'authorization_code',
  options: Record<string, unknown> = {},
): Promise<string> {
  const { deeplink, session_id } = await createSession(flow, SESSION, options)
  sessions.set(deeplink, session_id)
  return deeplink
}

/** The events capture-wallet received at its notification endpoint for the offer's session. */
async function notified(deeplink: string): Promise<string[] | undefined> {
  const response = await fetch(`${captureWalletUrl}/sessions/${sessions.get(deeplink)}`)
  const { notifications } = (await response.json()) as { notifications?: Array<{ received: Array<{ event: string }> }> }
  return notifications?.flatMap((notification) => notification.received.map((report) => report.event))
}

// No retry: the tests are the steps of one visit, sharing a page and its wallet, so one cannot run again on its own.
describe.skipIf(!runnable)('web wallet against capture-wallet', { retry: 0 }, () => {
  let server: PreviewServer
  let browser: Browser
  let page: Page
  let appUrl: string
  let offer: string

  beforeAll(async () => {
    const root = import.meta.dirname.replace(/\/test$/, '')
    await build({ root, logLevel: 'error' })
    // Static hosts serve the authorization callback from this copy of the page (docs/web.md).
    expect(existsSync(join(root, 'dist/callback/index.html'))).toBe(true)
    server = await preview({ root, logLevel: 'error', preview: { port: 4181, strictPort: false, open: false } })
    offer = await createOffer('pre_authorized_code')
    browser = await chromium.launch({ executablePath: chromePath })
    page = await browser.newPage()
    appUrl = server.resolvedUrls?.local[0] ?? 'http://localhost:4181/'
    await page.goto(appUrl)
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

  it('receives the offer through the proxy in one step', async () => {
    await page.getByLabel('Offer deeplink').fill(offer)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })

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
    expect(steps.map((step) => step.trim())).toEqual([
      'Offer and metadata',
      'Federation trust',
      'Authorization',
      'Issuance',
      'Storage',
      'Notification',
    ])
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
    // The issuer heard, through the proxy, that the credential was stored.
    const notification = page.locator('summary', { hasText: /POST .*\/notification/ })
    expect(await notification.textContent()).toMatch(/204/)
    expect(await page.getByRole('alert').count()).toBe(0)

    // The detail page shows claims beside the received SD-JWT taken apart: every disclosure digest must match the signed part.
    await page.getByRole('link', { name: 'Home' }).click()
    await table.getByRole('link', { name: /pid/ }).first().click()
    await page.getByRole('link', { name: 'See the exchange log' }).waitFor()
    await page.getByRole('button', { name: /^Disclosure 1:/ }).waitFor()
    // Disclosure cards start collapsed, with an alert line only for a digest that is not matched.
    expect(await page.getByText('Digest not found in the signed part').count()).toBe(0)
    const details = page.getByRole('button', { name: /^Details of #1 : / })
    expect(await details.getAttribute('aria-expanded')).toBe('false')
    await details.click()
    expect(await details.getAttribute('aria-expanded')).toBe('true')
    await page.getByText('Digest matches the signed part').first().waitFor()

    // Deleting it with Tell the issuer, within the access token's lifetime, tells the issuer through the proxy.
    await page.getByRole('button', { name: 'Delete', exact: true }).click()
    // The switch's input is visually hidden (DESIGN.md): the label toggles it.
    await page.locator('label.switch', { hasText: 'Tell the issuer (credential_deleted)' }).click()
    expect(await page.getByRole('switch', { name: 'Tell the issuer (credential_deleted)' }).isChecked()).toBe(true)
    await page.getByRole('button', { name: 'Delete credential' }).click()
    await page.getByRole('table', { name: 'Issuances' }).or(page.getByText('No issuances yet')).first().waitFor()
    await expect.poll(() => notified(offer)).toEqual(['credential_accepted', 'credential_deleted'])
    expect(await page.getByText('The issuer was not notified').count()).toBe(0)
  }, 90_000)

  it('receives an offer encrypted and shows the decrypted credential exchange', async () => {
    const session = await createSession('pre_authorized_code')
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(session.deeplink)
    await page.getByText('Advanced').click()
    // The switch's native input is visually hidden: the user clicks its label.
    await page.getByText('Encrypt the credential request and response').click()
    expect(await page.getByRole('switch', { name: 'Encrypt the credential request and response' }).isChecked()).toBe(
      true,
    )
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }

    // capture-wallet received a JWE and answered with one.
    const requests = (await (await fetch(`${captureWalletUrl}/sessions/${session.session_id}/requests`)).json()) as {
      requests: Array<{ path: string; headers: Record<string, unknown>; response?: { content_type?: string } }>
    }
    const credentialRequest = requests.requests.find((request) => request.path.endsWith('/credential'))
    expect(credentialRequest?.headers['content-type']).toBe('application/jwt')
    expect(credentialRequest?.response?.content_type).toMatch(/^application\/jwt/)

    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    await page.getByRole('heading', { level: 2, name: 'Issuance' }).waitFor()
    await page.locator('summary', { hasText: /POST .*\/credential/ }).click()
    await page.getByRole('group', { name: 'Request body before encryption' }).waitFor()
    expect(await page.getByText('JWE, as sent').count()).toBe(2)
    expect(await page.getByRole('group', { name: 'Request body before encryption' }).textContent()).toContain(
      'credential_response_encryption',
    )
    expect(await page.getByRole('group', { name: 'Response body, decrypted' }).textContent()).toContain('credentials')
  }, 90_000)

  it('requests by credential identifier when authorization_details is switched on', async () => {
    const session = await createSession('pre_authorized_code')
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(session.deeplink)
    await page.getByText('Advanced').click()
    // The switch's native input is visually hidden: the user clicks its label.
    await page.getByText('Request by credential identifier (authorization_details)').click()
    expect(
      await page.getByRole('switch', { name: 'Request by credential identifier (authorization_details)' }).isChecked(),
    ).toBe(true)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }

    // capture-wallet received authorization_details at the token endpoint and a credential request by identifier.
    const requests = (await (await fetch(`${captureWalletUrl}/sessions/${session.session_id}/requests`)).json()) as {
      requests: Array<{ path: string; body: unknown }>
    }
    const token = requests.requests.find((request) => request.path.endsWith('/token'))
    expect(JSON.stringify(token?.body)).toContain('authorization_details')
    const credentialRequests = requests.requests.filter((request) => request.path.endsWith('/credential'))
    expect(credentialRequests).toMatchObject([{ body: { credential_identifier: expect.any(String) } }])
    expect(credentialRequests[0]?.body).not.toHaveProperty('credential_configuration_id')
  }, 90_000)

  // capture-wallet's authorization server approves at once and redirects to any redirect_uri, here the preview's.
  it('receives an authorization code offer through the login and back to /callback', async () => {
    const authorizationOffer = await createOffer('authorization_code')
    await page.goto(`${appUrl}#/receive`)
    const callback = page.waitForRequest((request) => request.url().startsWith(`${appUrl}callback?`), {
      timeout: 60_000,
    })
    await page.getByLabel('Offer deeplink').fill(authorizationOffer)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()

    expect(new URL((await callback).url()).searchParams.get('code')).toBeTruthy()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }
    // The code leaves the address bar.
    expect(page.url()).toBe(`${appUrl}#/receive`)
    expect(await page.getByText(/the issuer was not notified/).count()).toBe(0)

    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    await page.getByRole('heading', { level: 2, name: 'Issuance' }).waitFor()
    expect(await page.locator('summary', { hasText: /POST .*\/par/ }).count()).toBeGreaterThan(0)
    expect(await page.locator('summary', { hasText: /POST .*\/notification/ }).textContent()).toMatch(/204/)
    const token = page.locator('summary', { hasText: /POST .*\/token/ })
    expect(await token.textContent()).toMatch(/200/)
    await token.click()
    await page
      .getByRole('table', { name: 'Request body, form fields' })
      .getByText('authorization_code')
      .first()
      .waitFor()

    // Deleting it without Tell the issuer tells the issuer nothing.
    await page.getByRole('link', { name: 'Home' }).click()
    const rows = page.getByRole('table', { name: 'Issuances' }).locator('tbody tr')
    await rows.first().waitFor()
    const count = await rows.count()
    await rows
      .first()
      .getByRole('button', { name: /^Delete / })
      .click()
    await page.getByRole('button', { name: 'Delete issuance' }).click()
    await expect.poll(() => rows.count()).toBe(count - 1)
    expect(await notified(authorizationOffer)).toEqual(['credential_accepted'])
  }, 90_000)

  // The next issuance then trusts the anchor through the keys pinned here, not the default's.
  it('pins the keys Fetch keys gets through the proxy in place of the default federation', async () => {
    await page.goto(`${appUrl}#/settings`)
    const anchor = 'https://federation.credimi.io'
    await page.getByRole('button', { name: `Remove ${anchor}` }).click()
    await page.getByText('No trust anchors').waitFor()
    await page.getByLabel('Entity identifier').fill(anchor)
    await page.getByRole('button', { name: 'Fetch keys' }).click()
    await page
      .getByText('Check these keys before you add them')
      .or(page.getByText('The keys could not be fetched'))
      .first()
      .waitFor({ timeout: 30_000 })
    expect(await page.getByText('The keys could not be fetched').count()).toBe(0)
    // The anchor still serves the key the default pins: its kid is its RFC 7638 thumbprint.
    await page.getByText('SHA-256 thumbprint 95J7AyYs3Z8iG76fb5SWoBAKxlMckr6QV_fJ_Qnx9bo').first().waitFor()
    await page.getByRole('button', { name: 'Add', exact: true }).click()
    await page.getByRole('button', { name: `Remove ${anchor}` }).waitFor()
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByText('Settings saved').waitFor()
  }, 60_000)

  // The key attester runs on WebCrypto here, and the attestation carries the nonce the issuer handed out.
  it('sends the attestation proof type chosen under Advanced', async () => {
    // medusa's own attester signs, so the test does not depend on an external wallet provider.
    await page.goto(`${appUrl}#/settings`)
    await page.getByLabel('Key attestations signed by').selectOption({ label: OWN_ATTESTER })
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByText('Settings saved').waitFor()
    const session = await createSession('pre_authorized_code', DEVICE_BOUND_SESSION)
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(session.deeplink)
    await page.getByText('Advanced').click()
    // The segmented control hides the radio itself: the user clicks its label.
    const proofType = page.getByRole('radiogroup', { name: 'Proof type' })
    await proofType.getByText('Attestation', { exact: true }).click()
    expect(await proofType.getByRole('radio', { name: 'Attestation' }).isChecked()).toBe(true)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }

    // eu-pid-device-bound is in the Credimi federation: its chain, resolved through the proxy, reaches the pinned anchor.
    await page.getByText('Issuer trusted via https://federation.credimi.io').waitFor()

    const issued = (await (await fetch(`${captureWalletUrl}/sessions/${session.session_id}`)).json()) as {
      status: string
      checks: Record<string, unknown>
    }
    expect(issued.status).toBe('credential_issued')
    expect(issued.checks).toMatchObject({
      proof_attestation_present: true,
      proof_jwt_present: false,
      key_attestation_verified: true,
      nonce_verified: true,
    })

    // The log shows the credential request with its attestation proof.
    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    // The federation step shows the trust result above the entity statements it fetched.
    const federation = page.locator('section', {
      has: page.getByRole('heading', { level: 2, name: 'Federation trust' }),
    })
    await federation.getByText('Issuer trusted via https://federation.credimi.io').waitFor()
    expect(await federation.locator('summary', { hasText: /GET .*federation_fetch\?sub=/ }).count()).toBe(1)
    expect(await page.getByRole('table', { name: 'Key attestation' }).textContent()).toContain(OWN_ATTESTER)
    await page.locator('summary', { hasText: /POST .*\/credential/ }).click()
    expect(await page.getByRole('group', { name: 'Request body' }).first().textContent()).toContain('"attestation": [')
  }, 90_000)

  // The Docker image makes the file (image.e2e.test.ts); here it is put beside the built app for the test.
  it("signs with this deployment's attester once chosen, and fails without it", async () => {
    const file = join(import.meta.dirname, '../dist/key-attester.json')
    const attester = generateKeyAttester('Medusa web e2e attester')
    writeFileSync(file, JSON.stringify(attester))
    try {
      // A new document, so Settings reads the file.
      await page.goto('about:blank')
      await page.goto(`${appUrl}#/settings`)
      await page.getByRole('table', { name: "This deployment's attester certificate" }).waitFor()
      const downloading = page.waitForEvent('download')
      await page.getByRole('button', { name: 'Download certificate' }).click()
      const pem = readFileSync(await (await downloading).path(), 'utf8')
      expect(pem.replace(/-----[^-]+-----|\s/g, '')).toBe(attester.certificate)
      await page.getByLabel('Key attestations signed by').selectOption({ label: DEPLOYMENT_ATTESTER })
      await page.getByRole('button', { name: 'Save' }).click()
      await page.getByText('Settings saved').waitFor()

      const session = await createSession('pre_authorized_code', DEVICE_BOUND_SESSION)
      await page.goto(`${appUrl}#/receive`)
      await page.getByLabel('Offer deeplink').fill(session.deeplink)
      await page.getByRole('button', { name: 'Receive', exact: true }).click()
      const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
      await outcome.first().waitFor({ timeout: 60_000 })
      expect(await page.getByRole('alert').allTextContents()).toEqual([])
      const issued = (await (await fetch(`${captureWalletUrl}/sessions/${session.session_id}`)).json()) as {
        checks: Record<string, unknown>
      }
      expect(issued.checks).toMatchObject({ key_attestation_verified: true })
    } finally {
      rmSync(file, { force: true })
    }

    const refused = await createSession('pre_authorized_code', DEVICE_BOUND_SESSION)
    await page.goto(`${appUrl}#/receive`)
    await page.reload()
    await page.getByLabel('Offer deeplink').fill(refused.deeplink)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    await page
      .getByText(/The supplied key attester cannot sign: this deployment serves none/)
      .first()
      .waitFor({
        timeout: 60_000,
      })
    // The tests after this one do not depend on it.
    await page.goto(`${appUrl}#/settings`)
    await page.getByLabel('Key attestations signed by').selectOption({ label: OWN_ATTESTER })
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByText('Settings saved').waitFor()
  }, 120_000)

  // capture-wallet issues the session's configuration; the offer is edited to list a second one to leave out.
  it('requests only the credentials chosen from an offer that lists several', async () => {
    const twoConfigurations = await createOffer('pre_authorized_code', {
      credential_offer_mode: 'credential_offer',
      offer_mutation: {
        set: {
          '/credential_configuration_ids': [
            SESSION.credential_configuration_id,
            'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof',
          ],
        },
      },
    })
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(twoConfigurations)
    const receive = page.getByRole('button', { name: 'Receive', exact: true })
    await receive.click()
    // Receive stops after resolving, opens Advanced on the choice and stays the only action.
    const group = page.getByRole('group', { name: 'Credentials to request' })
    await group.waitFor({ timeout: 60_000 })
    expect(await page.locator('details.disclosure').getAttribute('open')).not.toBeNull()
    expect(await group.getByRole('switch').count()).toBe(2)
    expect(await page.getByRole('button', { name: 'Request' }).count()).toBe(0)
    await group.getByRole('switch', { name: /mdoc/ }).uncheck({ force: true })
    await receive.click()

    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }
    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    await page
      .getByRole('table', { name: 'Issuances' })
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    await page.getByRole('heading', { level: 2, name: 'Issuance' }).waitFor()
    const credentialRequest = page.locator('summary', { hasText: /POST .*\/credential/ })
    expect(await credentialRequest.count()).toBe(1)
    await credentialRequest.click()
    const message = page.locator('details', { has: credentialRequest })
    await expect.poll(() => message.textContent()).toContain(SESSION.credential_configuration_id)
    expect(await message.textContent()).not.toContain('mdoc.jwt-proof')
  }, 90_000)

  // capture-wallet answers with an SD-JWT VC medusa's test issuer signs, its signature broken and bound to a key of the
  // test issuer's own: the wallet keeps it, marked Unverified, with what it breaks.
  it('keeps a credential that does not verify, marked unverified, with the findings', async () => {
    const testIssuer = await TestIssuer.create()
    let injected: string
    try {
      const [jwt = '', ...disclosures] = (await testIssuer.sdJwtVc()).split('~')
      const last = jwt.at(-2) === 'A' ? 'B' : 'A'
      injected = [`${jwt.slice(0, -2)}${last}${jwt.at(-1)}`, ...disclosures].join('~')
    } finally {
      await testIssuer.close()
    }
    const unverifiable = await createOffer('pre_authorized_code', {
      issuance_response_scenario: { credential: { extra_parameters: { credentials: [{ credential: injected }] } } },
    })
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(unverifiable)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }
    expect(await page.locator('.received').getByText('Unverified').count()).toBe(1)
    const found = page.getByText('What the issuance was found with').locator('..')
    expect(await found.textContent()).toContain('issuance.credential.signature_invalid')
    expect(await found.textContent()).toContain('issuance.credential.key_not_held')

    await page.locator('.received').getByRole('link').first().click()
    await page.getByText('Bound to a key the wallet does not hold').waitFor()
    expect(await page.getByText('Unverified').count()).toBe(1)
    expect(await page.getByText('What verifying it on receipt found').locator('..').textContent()).toContain(
      'issuance.credential.signature_invalid',
    )
    await expect.poll(() => notified(unverifiable)).toEqual(['credential_accepted'])
  }, 90_000)

  // The status list is fetched through the proxy, afresh on each check: the revocation shows at once.
  it('checks the status of a received credential on receipt and on demand, reporting or, in strict mode, failing', async () => {
    const session = await createSession('pre_authorized_code', SESSION, { status_list_enabled: true })
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(session.deeplink)
    // Checked on receipt, always, through the proxy: Valid, so no status finding at the default level.
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    const alert = page.getByRole('alert')
    if (await alert.count()) {
      expect.fail(`receive failed:\n${(await alert.first().textContent()) ?? ''}`)
    }
    expect(await page.getByText(/· Credential status:/).count()).toBe(0)

    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table.locator('tbody tr').first().getByRole('link', { name: 'urn:eudi:pid:1', exact: true }).click()
    const status = page.getByRole('region', { name: 'Status' })
    const check = status.getByRole('button', { name: 'Check status' })
    await check.waitFor()
    expect(await status.locator('dt', { hasText: 'On receipt' }).locator('xpath=..').textContent()).toContain('Valid')
    // The service's lists carry an aggregation_uri, fetched through the proxy too.
    // The switch's input is visually hidden (DESIGN.md): the label toggles it.
    await status.locator('label.switch', { hasText: "Also list the issuer's status lists (aggregation)" }).click()
    await check.click()
    await status.getByText('0x00').waitFor({ timeout: 30_000 })
    expect(await status.textContent()).toContain('Valid')
    const issued = (await (await fetch(`${captureWalletUrl}/sessions/${session.session_id}`)).json()) as {
      status_list_references?: Array<{ uri: string }>
    }
    const [reference] = issued.status_list_references ?? []
    expect(await status.getByRole('listitem').allTextContents()).toContain(reference?.uri)
    // capture-wallet's Status List service signs with a certificate of its own: an info finding, below the default
    // level, so the Valid check shows no finding.
    expect(await status.getByText('What the check found', { exact: true }).count()).toBe(0)

    const revoked = await fetch(`${captureWalletUrl}/sessions/${session.session_id}/status`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'revoked' }),
    })
    expect(revoked.ok).toBe(true)
    await check.click()
    await status.getByText('0x01', { exact: true }).waitFor({ timeout: 30_000 })
    expect(await status.textContent()).toContain('Invalid (revoked)')
    // Reported, never a failure, without strict mode: an error finding.
    expect(await status.getByRole('alert').count()).toBe(0)
    const found = status.locator('.alert', { hasText: 'What the check found' })
    expect(await found.textContent()).toContain('status.not_valid')
    const credentialPage = page.url()

    // In strict mode from Settings (its default areas hold credential status), the same check fails, as a relying
    // party must refuse a revoked credential.
    await page.goto(`${appUrl}#/settings`)
    await page.locator('label.switch', { hasText: 'Strict mode' }).click()
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByText('Settings saved').waitFor()
    await page.goto(credentialPage)
    await check.click()
    await status.getByRole('alert').waitFor({ timeout: 30_000 })
    const refused = await status.getByRole('alert').textContent()
    expect(refused).toContain('StrictModeError')
    expect(refused).toContain("Strict mode (status) refuses it: The credential's status is INVALID (0x01)")
    await page.goto(`${appUrl}#/settings`)
    await page.locator('label.switch', { hasText: 'Strict mode' }).click()
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByText('Settings saved').waitFor()
    await page.goto(credentialPage)
    await status.locator('label.switch', { hasText: "Also list the issuer's status lists (aggregation)" }).click()
    await check.click()
    await status.getByText('0x01', { exact: true }).waitFor({ timeout: 30_000 })

    await status.getByRole('link', { name: 'See the exchange log ↗' }).click()
    await page.getByRole('heading', { level: 2, name: 'Status list' }).waitFor()
    expect(await page.locator('summary', { hasText: /GET .*token_status_list\/EU\// }).textContent()).toMatch(/200/)
    // The switch stayed on: the aggregation was fetched in the same step.
    expect(await page.locator('summary', { hasText: /GET .*token_status_list\/aggregation/ }).textContent()).toMatch(
      /200/,
    )
  }, 120_000)
  // capture-wallet's `negative_index` issues a credential whose reference has idx -1, which the draft forbids (§6.2):
  // the page has no list to show, yet Check status runs and says why no status is established.
  it('checks on demand a credential whose status reference is malformed, reporting why no status is established', async () => {
    const session = await createSession('pre_authorized_code', SESSION, {
      status_list_enabled: true,
      status_reference: 'negative_index',
    })
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(session.deeplink)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    const outcome = page.getByText('1 credential received').or(page.getByRole('alert'))
    await outcome.first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`receive failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }
    const received = page.locator('.alert', { hasText: 'What the issuance was found with' })
    expect(await received.textContent()).toContain('status.reference_malformed')

    await page.getByRole('link', { name: 'See all issuances ↗' }).click()
    const table = page.getByRole('table', { name: 'Issuances' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table.locator('tbody tr').first().getByRole('link', { name: 'urn:eudi:pid:1', exact: true }).click()
    const status = page.getByRole('region', { name: 'Status' })
    await status.getByText('The credential points at no status list the wallet can follow.', { exact: false }).waitFor()
    expect(await status.locator('dt', { hasText: 'Status list' }).count()).toBe(0)

    await status.getByRole('button', { name: 'Check status' }).click()
    const notEstablished = status.locator('.alert', { hasText: 'No status established' })
    await notEstablished.waitFor({ timeout: 30_000 })
    expect(await notEstablished.textContent()).toContain('[status.reference_malformed]')
    // Reported, never a failure, without strict mode.
    expect(await status.getByRole('alert').count()).toBe(0)
    expect(
      await status
        .locator('dt', { hasText: /^Status$/ })
        .locator('xpath=..')
        .textContent(),
    ).toContain('Not established')
    const found = status.locator('.alert', { hasText: 'What the check found' })
    expect(await found.textContent()).toContain('status.reference_malformed')
    await status.getByRole('link', { name: 'See the exchange log ↗' }).waitFor()
  }, 120_000)

  // capture-wallet's verifier asks for the PID's names and birth date; the Request Object comes by reference, signed
  // under x509_hash, and the answer goes back encrypted (direct_post.jwt), all through the proxy.
  it("presents a received PID to capture-wallet's verifier with the default choice", async () => {
    const issued = await createSession('pre_authorized_code')
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(issued.deeplink)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    await page.getByText('1 credential received').or(page.getByRole('alert')).first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`receive failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }

    const session = await createPresentationSession({ dcql_query: SD_JWT_PID_DCQL })
    await page.goto(`${appUrl}#/verify`)
    await page.getByLabel('Request deeplink').fill(session.deeplink)
    await page.getByRole('button', { name: 'Resolve' }).click()
    const verifier = page.getByRole('heading', { level: 2, name: 'Verifier' })
    await verifier.or(page.getByRole('alert')).first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`resolve failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }
    const clientId = page.locator('dt', { hasText: /^Client id$/ }).locator('xpath=following-sibling::dd')
    expect(await clientId.textContent()).toMatch(/^x509_hash:/)
    const query = page.getByRole('group', { name: 'pid-sd-jwt' })
    expect(await query.getByRole('table', { name: 'Claims to disclose for pid-sd-jwt' }).textContent()).toContain(
      'family_name',
    )

    await page.getByRole('button', { name: 'Share' }).click()
    await page.getByText('Presented to the verifier').or(page.getByRole('alert')).first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`share failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }
    const verified = await getPresentationSession(session.session_id)
    expect(verified.status).toBe('presentation_validated')
    expect(verified.checks).toMatchObject({
      presentation_valid: true,
      vp_token_format_valid: true,
      nonce_verified: true,
      holder_binding_verified: true,
      dcql_query_matched: true,
    })

    // The exchange is listed under Verifications, its log in two steps.
    await page.getByRole('link', { name: 'See all verifications ↗' }).click()
    const table = page.getByRole('table', { name: 'Verifications' })
    await expect.poll(() => table.locator('tbody tr').first().textContent()).toContain('Succeeded')
    await table
      .getByRole('link', { name: /^Log of / })
      .first()
      .click()
    await page.getByRole('heading', { level: 2, name: 'Presentation', exact: true }).waitFor()
    const steps = await page.getByRole('heading', { level: 2 }).allTextContents()
    expect(steps.map((step) => step.trim())).toEqual(['Presentation request', 'Presentation'])
    expect(await page.locator('summary', { hasText: /POST / }).last().textContent()).toMatch(/200/)
  }, 120_000)

  // A query with two claim sets in a credential set whose first option (an mdoc) the wallet cannot answer: the page
  // answers the SD-JWT VC option, and the claim set picked decides what is disclosed.
  it('presents the claim set picked on the Verify page, the option of the credential set it can answer', async () => {
    const issued = await createSession('pre_authorized_code')
    await page.goto(`${appUrl}#/receive`)
    await page.getByLabel('Offer deeplink').fill(issued.deeplink)
    await page.getByRole('button', { name: 'Receive', exact: true }).click()
    await page.getByText('1 credential received').or(page.getByRole('alert')).first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`receive failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }

    const [sdJwt] = SD_JWT_PID_DCQL.credentials
    const session = await createPresentationSession({
      dcql_query: {
        credentials: [
          {
            ...sdJwt,
            claims: [
              { id: 'given', path: ['given_name'] },
              { id: 'family', path: ['family_name'] },
              { id: 'birth', path: ['birthdate'] },
            ],
            claim_sets: [
              ['given', 'family'],
              ['given', 'birth'],
            ],
          },
          { id: 'pid-mdoc', format: 'mso_mdoc', meta: { doctype_value: 'urn:medusa:e2e:none' } },
        ],
        credential_sets: [{ options: [['pid-mdoc'], ['pid-sd-jwt']] }],
      },
    })
    await page.goto(`${appUrl}#/verify`)
    await page.getByLabel('Request deeplink').fill(session.deeplink)
    await page.getByRole('button', { name: 'Resolve' }).click()
    await page.getByRole('heading', { level: 2, name: 'Verifier' }).or(page.getByRole('alert')).first().waitFor({
      timeout: 60_000,
    })
    if (await page.getByRole('alert').count()) {
      expect.fail(`resolve failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }
    expect(await page.getByRole('combobox', { name: 'Credential set 1' }).inputValue()).toBe('1')
    await page
      .getByRole('combobox', { name: 'Claim set for pid-sd-jwt' })
      .selectOption({ label: 'Claim set 2: given, birth' })
    const claims = await page.getByRole('table', { name: 'Claims to disclose for pid-sd-jwt' }).textContent()
    expect(claims).toContain('birthdate')

    await page.getByRole('button', { name: 'Share' }).click()
    await page.getByText('Presented to the verifier').or(page.getByRole('alert')).first().waitFor({ timeout: 60_000 })
    if (await page.getByRole('alert').count()) {
      expect.fail(`share failed:\n${(await page.getByRole('alert').first().textContent()) ?? ''}`)
    }
    const verified = await getPresentationSession(session.session_id)
    expect(verified.status).toBe('presentation_validated')
    expect(verified.checks).toMatchObject({ presentation_valid: true, dcql_query_matched: true })
  }, 120_000)
})
