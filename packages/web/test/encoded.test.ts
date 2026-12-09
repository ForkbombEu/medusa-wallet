import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import ClaimsTable from '../src/components/ClaimsTable.svelte'
import Encoded from '../src/components/Encoded.svelte'
import { base64UrlEncode } from '../src/lib/bytes.js'
import { claimRows, flattenClaims } from '../src/lib/format.js'

const encoder = new TextEncoder()
const b64 = (value: unknown) => base64UrlEncode(encoder.encode(JSON.stringify(value)))
async function sha256(text: string) {
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))))
}

async function sdJwt({ tamper = false, element = false } = {}) {
  const given = b64(['s1', 'given_name', 'Ada'])
  const family = b64(['s2', 'family_name', 'Lovelace'])
  const address = b64(['s3', 'address', { street: 'Main', locality: 'Rome' }])
  const nationality = b64(['s4', 'NL'])
  const payload = {
    iss: 'https://issuer.example',
    _sd_alg: 'sha-256',
    cnf: { jwk: { kty: 'EC' } },
    _sd: [await sha256(given), tamper ? 'not-a-digest' : await sha256(family)],
    ...(element && { _sd: [await sha256(given), await sha256(family), await sha256(address)] }),
    ...(element && { nationalities: ['IT', { '...': await sha256(nationality) }] }),
  }
  const extra = element ? `${address}~${nationality}~` : ''
  return `${b64({ alg: 'ES256' })}.${b64(payload)}.c2ln~${given}~${family}~${extra}`
}

/** The disclosure card whose first line is `#n : name`. */
const disclosureCard = (n: number) => document.getElementById(`section-disclosure-${n - 1}`) as HTMLElement

const SD_ROWS = flattenClaims({ iss: 'https://issuer.example', given_name: 'Ada', family_name: 'Lovelace' })

describe('Encoded (SD-JWT)', () => {
  it('shows the colour-coded encoded credential beside header, key binding and disclosure columns', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    expect(await screen.findByText('Encoded SD-JWT')).toBeTruthy()
    const legend = within(screen.getByRole('list', { name: 'Colour legend' }))
    for (const name of ['Header', 'Payload', 'Signature', 'Disclosures', 'Separators'])
      expect(legend.getByText(name)).toBeTruthy()
    expect(legend.queryByText('Key binding JWT')).toBeNull()

    expect(screen.getByRole('button', { name: 'Header' })).toBeTruthy()
    expect(screen.queryByRole('tab')).toBeNull()
    expect(screen.getByRole('button', { name: 'Disclosure 2: family_name' })).toBeTruthy()
    for (const heading of ['Claims', 'Issuer-signed JWT and key binding', 'Disclosures']) {
      expect(screen.getByRole('heading', { level: 3, name: new RegExp(heading) })).toBeTruthy()
    }
    expect(
      screen.getByText(
        'This credential ends with ~ and no key binding JWT: the wallet creates one only when presenting it.',
      ),
    ).toBeTruthy()
    // Collapsed cards show no alert line when the digests match.
    expect(screen.queryAllByText('Digest matches the signed part')).toHaveLength(0)
    expect(screen.queryAllByText('Digest not found in the signed part')).toHaveLength(0)
  })

  it('collapses each disclosure to its number and claim, and its value on one line', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt({ element: true }) }, rows: SD_ROWS })
    await screen.findByText('Encoded SD-JWT')
    const lines = (n: number) =>
      [...disclosureCard(n).querySelectorAll(':scope > .enc-disclosure-head .enc-title, :scope > p')].map((line) =>
        line.textContent?.trim(),
      )
    expect(lines(1)).toEqual(['#1 : given_name', 'Ada'])
    expect(lines(2)).toEqual(['#2 : family_name', 'Lovelace'])
    expect(lines(3)).toEqual(['#3 : address', '{"street":"Main","locality":"Rome"}'])
    // An array element has no name: its card names where it sits.
    expect(lines(4)).toEqual(['#4 : nationalities[1]', 'NL'])

    const card = disclosureCard(1)
    const toggle = within(card).getByRole('button', { name: 'Details of #1 : given_name' })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    const details = document.getElementById(toggle.getAttribute('aria-controls') as string) as HTMLElement
    expect(card.contains(details)).toBe(true)
    expect(details.hidden).toBe(true)
    expect(card.querySelector('.enc-facts')).toBeNull()
    expect(card.querySelector('pre')).toBeNull()
    const css = readFileSync(resolve(import.meta.dirname, '../src/app.css'), 'utf8')
    expect(css).toMatch(/\.enc-value \{[^}]*white-space: nowrap;[^}]*text-overflow: ellipsis/)
    expect(css).toMatch(/\.enc-disclosure \.enc-title \{[^}]*white-space: nowrap/)
    expect(css).toMatch(/\.enc-disclosure \.enc-title button \{[^}]*overflow: hidden;[^}]*text-overflow: ellipsis/)
  })

  it('puts the alert on the second line when a digest is not in the signed part', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt({ tamper: true }) }, rows: SD_ROWS })
    await screen.findByText('Encoded SD-JWT')
    const [title, alert, value] = [...disclosureCard(2).querySelectorAll('.enc-title, :scope > p')]
    expect(title?.textContent?.trim()).toBe('#2 : family_name')
    expect(alert?.textContent).toBe('Digest not found in the signed part')
    expect(alert?.classList.contains('enc-match-unmatched')).toBe(true)
    expect(value?.textContent).toBe('Lovelace')
    expect(within(disclosureCard(1)).queryByText(/^Digest/)).toBeNull()
  })

  it('opens and closes a card with its chevron, by pointer and keyboard, showing every detail', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const toggle = await screen.findByRole('button', { name: 'Details of #1 : given_name' })
    const card = disclosureCard(1)
    const details = document.getElementById(toggle.getAttribute('aria-controls') as string) as HTMLElement

    await user.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    expect(details.hidden).toBe(false)
    expect(within(details).getByText('Digest matches the signed part')).toBeTruthy()
    expect(within(details).getByText('s1')).toBeTruthy()
    expect(details.querySelector('pre')).not.toBeNull()
    // The three lines stay above the details, and the other cards stay closed.
    expect(card.querySelector('.enc-value')?.textContent).toBe('Ada')
    expect(
      within(disclosureCard(2))
        .getByRole('button', { name: /^Details of/ })
        .getAttribute('aria-expanded'),
    ).toBe('false')

    toggle.focus()
    await user.keyboard('{Enter}')
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    expect(details.hidden).toBe(true)
    await user.keyboard(' ')
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    // Opening a card selects nothing: highlighting stays on the first line's button.
    expect(card.classList.contains('selected')).toBe(false)
  })

  it('highlights the section of a clicked segment, and the segment of a clicked section', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const segment = await screen.findByRole('button', { name: 'Disclosure 2: family_name' })
    const section = document.getElementById('section-disclosure-1') as HTMLElement
    const other = document.getElementById('section-disclosure-0') as HTMLElement
    expect(segment.getAttribute('aria-pressed')).toBe('false')

    await user.click(segment)
    expect(segment.getAttribute('aria-pressed')).toBe('true')
    expect(segment.classList.contains('selected')).toBe(true)
    expect(section.classList.contains('selected')).toBe(true)
    expect(other.classList.contains('selected')).toBe(false)

    // Clicking the other section moves the selection back to its segment.
    await user.click(within(other).getByRole('button', { name: 'Highlight #1 : given_name in the encoded credential' }))
    expect(section.classList.contains('selected')).toBe(false)
    expect(other.classList.contains('selected')).toBe(true)
    expect(screen.getByRole('button', { name: 'Disclosure 1: given_name', pressed: true })).toBeTruthy()
    expect(segment.classList.contains('selected')).toBe(false)

    // Clicking again clears it.
    await user.click(screen.getByRole('button', { name: 'Disclosure 1: given_name', pressed: true }))
    expect(other.classList.contains('selected')).toBe(false)
  })

  it('previews on focus and hover without selecting', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const segment = await screen.findByRole('button', { name: 'Payload' })
    await user.tab()
    segment.focus()
    const payload = document.getElementById('section-issuer-payload') as HTMLElement
    await waitFor(() => expect(payload.classList.contains('active')).toBe(true))
    expect(payload.classList.contains('selected')).toBe(false)
    segment.blur()
    await waitFor(() => expect(payload.classList.contains('active')).toBe(false))
  })

  it('links the holder key to the payload segment', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /^Highlight Holder key/ }))
    expect(screen.getByRole('button', { name: 'Payload', pressed: true })).toBeTruthy()
  })

  it('shows the key binding JWT parts when the credential ends with one', async () => {
    const kb = `${b64({ typ: 'kb+jwt' })}.${b64({ nonce: 'n' })}.a2Jz`
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: `${await sdJwt()}${kb}` }, rows: SD_ROWS })
    expect(await screen.findByRole('button', { name: 'Key binding header' })).toBeTruthy()
    expect(within(screen.getByRole('list', { name: 'Colour legend' })).getByText('Key binding JWT')).toBeTruthy()
    expect(screen.queryByText(/only when presenting/)).toBeNull()
  })

  it('shows an error when the credential cannot be decoded', async () => {
    render(Encoded, {
      credential: { format: 'mso_mdoc', raw: base64UrlEncode(Uint8Array.from([0x81, 0x01])) },
      rows: [],
    })
    expect(await screen.findByRole('alert')).toBeTruthy()
  })
})

describe('Encoded layout', () => {
  it('lists the columns in order: claims, encoded, issuer-signed with key binding, disclosures', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    await screen.findByText('Encoded SD-JWT')
    const headings = screen
      .getAllByRole('heading', { level: 3 })
      .map((heading) => heading.textContent?.replace(/\s+/g, ' ').trim())
    expect(headings).toEqual(['Claims', 'Encoded SD-JWT', 'Issuer-signed JWT and key binding', 'Disclosures 2'])
    const issuer = screen
      .getByRole('heading', { level: 3, name: /Issuer-signed JWT/ })
      .closest('section') as HTMLElement
    expect(within(issuer).getByRole('heading', { level: 4, name: 'Key binding' })).toBeTruthy()
    expect(within(issuer).getByRole('button', { name: /^Highlight Holder key/ })).toBeTruthy()
    expect(within(issuer).queryByRole('button', { name: /^Highlight #/ })).toBeNull()
    const order = [...document.querySelectorAll('.enc-column')].map((column) =>
      column.querySelector('h3')?.textContent?.trim(),
    )
    expect(order[0]).toBe('Claims')
  })

  it('flows every segment inline: the encoded text is the credential, with no breaks or extra spaces', async () => {
    const raw = await sdJwt()
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw }, rows: SD_ROWS })
    await screen.findByText('Encoded SD-JWT')
    const binary = document.querySelector('.enc-binary') as HTMLElement
    expect(binary.textContent).toBe(raw)
    expect(binary.querySelector('br')).toBeNull()
    expect([...binary.children].every((child) => child.tagName === 'SPAN')).toBe(true)
    const separators = [...binary.querySelectorAll('.kind-separator')]
    expect(separators.map((separator) => separator.textContent).every((text) => text === '.' || text === '~')).toBe(
      true,
    )
    expect(separators.every((separator) => !separator.hasAttribute('role'))).toBe(true)
  })

  it('flows the mdoc hex dump inline too', async () => {
    const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()
    render(Encoded, { credential: { format: 'mso_mdoc', raw }, rows: [] })
    await screen.findByText('Encoded mdoc (CBOR, hex)')
    const binary = document.querySelector('.enc-binary') as HTMLElement
    expect(binary.querySelector('br')).toBeNull()
    expect([...binary.children].every((child) => child.tagName === 'SPAN')).toBe(true)
    expect(binary.textContent?.replace(/ /g, '')).toBe(Buffer.from(raw, 'base64url').toString('hex'))
  })

  it('gives each disclosure fact as a label and value in one element, for one-line display', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const card = (await screen.findByRole('button', { name: /^Highlight #1 : / })).closest('article') as HTMLElement
    await user.click(within(card).getByRole('button', { name: /^Details of/ }))
    const facts = [...card.querySelectorAll('.enc-facts > div')].map((fact) => [
      fact.querySelector('dt')?.textContent,
      fact.querySelector('dd')?.textContent,
    ])
    expect(facts).toEqual([
      ['Salt', 's1'],
      ['Claim', 'given_name'],
      ['Digest', await sha256(b64(['s1', 'given_name', 'Ada']))],
    ])
    expect(card.textContent).toContain('Digest matches the signed part')
    expect(card.querySelector('pre')).not.toBeNull()
    const css = readFileSync(resolve(import.meta.dirname, '../src/app.css'), 'utf8')
    expect(css).toMatch(/\.enc-facts dt \{[^}]*display: inline/)
    expect(css).toMatch(/\.enc-facts dd \{[^}]*display: inline/)
    expect(css).toMatch(/\.enc-facts dt::after \{[^}]*content: ["']:["']/)
  })

  it('copies the encoded credential and confirms briefly', async () => {
    const raw = await sdJwt()
    const writeText = vi.fn().mockResolvedValue(undefined)
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw }, rows: SD_ROWS })
    const user = userEvent.setup()
    // user-event installs its own clipboard stub: replace it after setup.
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    await user.click(await screen.findByRole('button', { name: 'Copy the encoded SD-JWT' }))
    expect(writeText).toHaveBeenCalledWith(raw)
    expect(await screen.findByText('Copied')).toBeTruthy()
    expect(screen.getByText('Copied').getAttribute('role')).toBe('status')
  })

  it('says when copying fails, and copies the base64url of an mdoc', async () => {
    const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()
    const writeText = vi.fn().mockRejectedValue(new Error('denied'))
    render(Encoded, { credential: { format: 'mso_mdoc', raw }, rows: [] })
    const user = userEvent.setup()
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    await user.click(await screen.findByRole('button', { name: 'Copy the encoded mdoc as base64url' }))
    expect(writeText).toHaveBeenCalledWith(raw)
    expect(await screen.findByText('Copy failed')).toBeTruthy()
  })

  it('links a claim to its disclosure and encoded segment, and back', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const claim = await screen.findByRole('button', { name: 'family_name' })
    const row = claim.closest('tr') as HTMLElement
    await user.click(claim)
    expect(row.classList.contains('selected')).toBe(true)
    expect(row.classList.contains('kind-disclosure')).toBe(true)
    expect(document.getElementById('section-disclosure-1')?.classList.contains('selected')).toBe(true)
    expect(screen.getByRole('button', { name: 'Disclosure 2: family_name', pressed: true })).toBeTruthy()
    expect(document.getElementById('section-disclosure-0')?.classList.contains('selected')).toBe(false)

    // From the disclosure's segment back to the other claim.
    await user.click(screen.getByRole('button', { name: 'Disclosure 1: given_name' }))
    expect(row.classList.contains('selected')).toBe(false)
    expect(
      (screen.getByRole('button', { name: 'given_name' }).closest('tr') as HTMLElement).classList.contains('selected'),
    ).toBe(true)
  })

  it('points an always-visible claim at the payload', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const claim = await screen.findByRole('button', { name: 'iss' })
    await user.click(claim)
    expect(claim.closest('tr')?.classList.contains('kind-payload')).toBe(true)
    expect(document.getElementById('section-issuer-payload')?.classList.contains('selected')).toBe(true)
    expect(screen.getByRole('button', { name: 'Payload', pressed: true })).toBeTruthy()
  })

  it('previews a claim on hover without selecting it', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() }, rows: SD_ROWS })
    const user = userEvent.setup()
    const row = (await screen.findByRole('button', { name: 'given_name' })).closest('tr') as HTMLElement
    await user.hover(row)
    await waitFor(() =>
      expect(document.getElementById('section-disclosure-0')?.classList.contains('active')).toBe(true),
    )
    expect(row.classList.contains('selected')).toBe(false)
  })

  it('links mdoc claims by namespace and element', async () => {
    const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()
    render(Encoded, {
      credential: { format: 'mso_mdoc', raw },
      rows: claimRows({ format: 'mso_mdoc', claims: { 'eu.europa.ec.eudi.pid.1': { family_name: 'Rossi' } } }),
    })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'family_name' }))
    const selected = document.querySelector('.enc-section.selected') as HTMLElement
    expect(selected.textContent).toContain('family_name')
    expect(screen.getByRole('button', { name: /^Disclosure \d+: family_name$/, pressed: true })).toBeTruthy()
    expect(screen.getByRole('rowheader', { name: 'eu.europa.ec.eudi.pid.1' })).toBeTruthy()
  })
})

describe('Encoded (mdoc)', () => {
  const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()
  const MDOC_ROWS = claimRows({
    format: 'mso_mdoc',
    claims: { 'eu.europa.ec.eudi.pid.1': { family_name: 'Rossi', birth_date: '1990-01-01' } },
  })

  it('shows a hex dump coloured by structure and the issuer items with matching digests', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw }, rows: MDOC_ROWS })
    expect(await screen.findByText('Encoded mdoc (CBOR, hex)')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Mobile security object' })).toBeTruthy()
    expect(screen.getByRole('button', { name: /^Disclosure 1: / })).toBeTruthy()
    expect(within(screen.getByRole('list', { name: 'Colour legend' })).getByText('CBOR framing')).toBeTruthy()
    expect(screen.getByRole('heading', { level: 3, name: /Issuer signed items/ })).toBeTruthy()
    expect(screen.queryAllByText('Digest not found in the signed part')).toHaveLength(0)
    expect(screen.getByText(/CN=Credimi Test Issuer 002/)).toBeTruthy()
  })

  it('collapses issuer signed items like disclosures, the namespace behind the chevron', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw }, rows: MDOC_ROWS })
    const user = userEvent.setup()
    const highlight = await screen.findByRole('button', { name: /^Highlight #\d+ : family_name in/ })
    const card = highlight.closest('article') as HTMLElement
    expect(card.classList.contains('enc-disclosure')).toBe(true)
    expect(card.querySelector('.enc-value')?.textContent).not.toBe('')
    expect(card.querySelector('.enc-facts')).toBeNull()
    await user.click(within(card).getByRole('button', { name: /^Details of #\d+ : family_name$/ }))
    expect(within(card).getByText('eu.europa.ec.eudi.pid.1')).toBeTruthy()
    expect(within(card).getByText('Digest matches the signed part')).toBeTruthy()
  })

  it('selects the signature section from its segment', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw }, rows: MDOC_ROWS })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Signature' }))
    expect(document.getElementById('section-signature')?.classList.contains('selected')).toBe(true)
  })
})

describe('ClaimsTable', () => {
  const render2 = (claims: Record<string, unknown>) => render(ClaimsTable, { rows: flattenClaims(claims) })

  it('groups consecutive keys that share a parent and leaves lone ones whole', () => {
    render2({ name: 'Ada', address: { country: 'NL', region: 'ZH' }, place: { locality: 'Roma' }, tags: ['a', 'b'] })
    const table = screen.getByRole('table', { name: 'Claims' })
    expect(within(table).getByRole('rowheader', { name: 'address' })).toBeTruthy()
    expect(within(table).getByText('country').getAttribute('title')).toBe('address.country')
    expect(within(table).getByText('place.locality')).toBeTruthy()
    expect(within(table).getByRole('rowheader', { name: 'tags' })).toBeTruthy()
    expect(within(table).getByText('[0]').getAttribute('title')).toBe('tags[0]')
    expect(within(table).queryByText('name')?.getAttribute('title')).toBe('name')
  })

  it('keeps the name column to its content and ellipsizes long names', () => {
    render2({ a_very_long_claim_name_indeed: 'x' })
    const key = screen.getByText('a_very_long_claim_name_indeed')
    expect(key.classList.contains('claim-key')).toBe(true)
    expect(key.closest('td')?.classList.contains('claim-name')).toBe(true)
  })
})
