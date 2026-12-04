import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { render, screen, waitFor, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import ClaimsTable from '../src/components/ClaimsTable.svelte'
import Encoded from '../src/components/Encoded.svelte'
import { base64UrlEncode } from '../src/lib/bytes.js'
import { flattenClaims } from '../src/lib/format.js'

const encoder = new TextEncoder()
const b64 = (value: unknown) => base64UrlEncode(encoder.encode(JSON.stringify(value)))
async function sha256(text: string) {
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))))
}

async function sdJwt() {
  const given = b64(['s1', 'given_name', 'Ada'])
  const family = b64(['s2', 'family_name', 'Lovelace'])
  const payload = {
    iss: 'https://issuer.example',
    _sd_alg: 'sha-256',
    cnf: { jwk: { kty: 'EC' } },
    _sd: [await sha256(given), await sha256(family)],
  }
  return `${b64({ alg: 'ES256' })}.${b64(payload)}.c2ln~${given}~${family}~`
}

describe('Encoded (SD-JWT)', () => {
  it('shows the colour-coded encoded credential beside header, key binding and disclosure columns', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() } })
    expect(await screen.findByText('Encoded SD-JWT')).toBeTruthy()
    const legend = within(screen.getByRole('list', { name: 'Colour legend' }))
    for (const name of ['Header', 'Payload', 'Signature', 'Disclosures', 'Separators'])
      expect(legend.getByText(name)).toBeTruthy()
    expect(legend.queryByText('Key binding JWT')).toBeNull()

    expect(screen.getByRole('button', { name: 'Header' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Disclosure 2: family_name' })).toBeTruthy()
    for (const heading of ['Header, payload and signature', 'Key binding', 'Disclosures']) {
      expect(screen.getByRole('heading', { level: 3, name: new RegExp(heading) })).toBeTruthy()
    }
    expect(
      screen.getByText(
        'This credential ends with ~ and no key binding JWT: the wallet creates one only when presenting it.',
      ),
    ).toBeTruthy()
    expect(screen.getAllByText('Digest matches the signed part')).toHaveLength(2)
  })

  it('highlights the section of a clicked segment, and the segment of a clicked section', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() } })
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
    await user.click(within(other).getByRole('button', { name: /^Highlight Disclosure 1/ }))
    expect(section.classList.contains('selected')).toBe(false)
    expect(other.classList.contains('selected')).toBe(true)
    expect(screen.getByRole('button', { name: 'Disclosure 1: given_name', pressed: true })).toBeTruthy()
    expect(segment.classList.contains('selected')).toBe(false)

    // Clicking again clears it.
    await user.click(screen.getByRole('button', { name: 'Disclosure 1: given_name', pressed: true }))
    expect(other.classList.contains('selected')).toBe(false)
  })

  it('previews on focus and hover without selecting', async () => {
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() } })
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
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: await sdJwt() } })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /^Highlight Holder key/ }))
    expect(screen.getByRole('button', { name: 'Payload', pressed: true })).toBeTruthy()
  })

  it('shows the key binding JWT parts when the credential ends with one', async () => {
    const kb = `${b64({ typ: 'kb+jwt' })}.${b64({ nonce: 'n' })}.a2Jz`
    render(Encoded, { credential: { format: 'dc+sd-jwt', raw: `${await sdJwt()}${kb}` } })
    expect(await screen.findByRole('button', { name: 'Key binding header' })).toBeTruthy()
    expect(within(screen.getByRole('list', { name: 'Colour legend' })).getByText('Key binding JWT')).toBeTruthy()
    expect(screen.queryByText(/only when presenting/)).toBeNull()
  })

  it('shows an error when the credential cannot be decoded', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw: base64UrlEncode(Uint8Array.from([0x81, 0x01])) } })
    expect(await screen.findByRole('alert')).toBeTruthy()
  })
})

describe('Encoded (mdoc)', () => {
  const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()

  it('shows a hex dump coloured by structure and the issuer items with matching digests', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw } })
    expect(await screen.findByText('Encoded mdoc (CBOR, hex)')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Mobile security object' })).toBeTruthy()
    expect(screen.getByRole('button', { name: /^Disclosure 1: / })).toBeTruthy()
    expect(within(screen.getByRole('list', { name: 'Colour legend' })).getByText('CBOR framing')).toBeTruthy()
    expect(screen.getByRole('heading', { level: 3, name: /Issuer signed items/ })).toBeTruthy()
    expect(screen.queryAllByText('Digest not found in the signed part')).toHaveLength(0)
    expect(screen.getByText(/CN=Credimi Test Issuer 002/)).toBeTruthy()
  })

  it('selects the signature section from its segment', async () => {
    render(Encoded, { credential: { format: 'mso_mdoc', raw } })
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
