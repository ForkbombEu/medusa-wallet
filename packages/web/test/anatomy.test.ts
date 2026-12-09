import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { condense, describeEncoded, shorten } from '../src/lib/anatomy.js'
import { base64UrlEncode } from '../src/lib/bytes.js'
import { sdJwtAnatomy, splitSdJwt, walkDigests } from '../src/lib/sdjwt.js'

const encoder = new TextEncoder()
const b64 = (value: unknown) => base64UrlEncode(encoder.encode(JSON.stringify(value)))
async function sha256(text: string) {
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))))
}

/** A hand-made SD-JWT with real digests; the signature is a placeholder, which the walker never checks. */
async function build({ kb = false, trailing = true, tamper = false } = {}) {
  const given = b64(['salt-1', 'given_name', 'Ada'])
  const family = b64(['salt-2', 'family_name', 'Lovelace'])
  const nationality = b64(['salt-3', 'NL'])
  const payload = {
    iss: 'https://issuer.example',
    _sd_alg: 'sha-256',
    cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'xx', y: 'yy' } },
    _sd: [await sha256(given), tamper ? 'not-a-digest' : await sha256(family)],
    nationalities: [{ '...': await sha256(nationality) }],
  }
  const jwt = `${b64({ alg: 'ES256', typ: 'dc+sd-jwt' })}.${b64(payload)}.c2ln`
  const keyBinding = `${b64({ typ: 'kb+jwt', alg: 'ES256' })}.${b64({ nonce: 'n', aud: 'v' })}.a2Jz`
  const raw = `${jwt}~${given}~${family}~${nationality}~${kb ? keyBinding : trailing ? '' : ''}`
  return { raw: kb || trailing ? raw : raw.slice(0, -1), jwt, given, family, nationality, keyBinding }
}

describe('condense', () => {
  it('keeps strings and writes other values as compact JSON, cut to one bounded line', () => {
    expect(condense('Ada')).toBe('Ada')
    expect(condense(42)).toBe('42')
    expect(condense(true)).toBe('true')
    expect(condense(null)).toBe('null')
    expect(condense(undefined)).toBe('—')
    expect(condense({ street: 'Main', n: [1, 2] })).toBe('{"street":"Main","n":[1,2]}')
    expect(condense(['IT', 'NL'])).toBe('["IT","NL"]')
    expect(condense('x'.repeat(300))).toBe(`${'x'.repeat(200)}…`)
    expect(condense('abcdef', 3)).toBe('abc…')
  })
})

describe('splitSdJwt', () => {
  it('splits issuer JWT, disclosures and a trailing tilde', async () => {
    const { raw, jwt, given, family, nationality } = await build()
    expect(splitSdJwt(raw)).toEqual({ jwt, disclosures: [given, family, nationality], keyBinding: undefined })
  })

  it('finds the key binding JWT after the last tilde', async () => {
    const { raw, keyBinding, given } = await build({ kb: true })
    const split = splitSdJwt(raw)
    expect(split.keyBinding).toBe(keyBinding)
    expect(split.disclosures[0]).toBe(given)
    expect(split.disclosures).toHaveLength(3)
  })

  it('handles a bare JWT and a JWT with a single trailing tilde', () => {
    expect(splitSdJwt('a.b.c')).toEqual({ jwt: 'a.b.c', disclosures: [], keyBinding: undefined })
    expect(splitSdJwt('a.b.c~')).toEqual({ jwt: 'a.b.c', disclosures: [], keyBinding: undefined })
  })
})

describe('sdJwtAnatomy', () => {
  it('covers every character of the credential with coloured segments, in order', async () => {
    const { raw } = await build({ kb: true })
    const anatomy = await sdJwtAnatomy(raw)
    expect(anatomy.segments.map((segment) => segment.text).join('')).toBe(raw)
    const kinds = anatomy.segments.filter((segment) => segment.kind !== 'separator').map((segment) => segment.kind)
    expect(kinds).toEqual([
      'header',
      'payload',
      'signature',
      'disclosure',
      'disclosure',
      'disclosure',
      'kb',
      'kb',
      'kb',
    ])
    expect(
      anatomy.segments
        .filter((segment) => segment.kind === 'separator')
        .every((segment) => segment.group === undefined),
    ).toBe(true)
    expect(anatomy.segments.find((segment) => segment.group === 'disclosure-1')?.label).toBe(
      'Disclosure 2: family_name',
    )
  })

  it('covers the credential without a key binding JWT and notes that it is made when presenting', async () => {
    const { raw } = await build()
    const anatomy = await sdJwtAnatomy(raw)
    expect(anatomy.segments.map((segment) => segment.text).join('')).toBe(raw)
    expect(anatomy.segments.some((segment) => segment.kind === 'kb')).toBe(false)
    const note = anatomy.keyBinding.find((section) => section.key === 'kb-note')
    expect(note?.note).toMatch(/only when presenting/)
  })

  it('shows the header, payload with _sd and _sd_alg, and the holder key', async () => {
    const anatomy = await sdJwtAnatomy((await build()).raw)
    const [header, payload, signature] = anatomy.issuer
    expect(header?.json).toEqual({ alg: 'ES256', typ: 'dc+sd-jwt' })
    expect(payload?.json).toMatchObject({
      iss: 'https://issuer.example',
      _sd_alg: 'sha-256',
      _sd: [expect.any(String), expect.any(String)],
    })
    expect(signature?.facts).toEqual([['Signature', 'c2ln']])
    expect(signature?.note).toMatch(/no certificate or key/)
    const cnf = anatomy.keyBinding[0]
    expect(cnf?.json).toEqual({ jwk: { kty: 'EC', crv: 'P-256', x: 'xx', y: 'yy' } })
    expect(cnf?.group).toBe('issuer-payload')
  })

  it('decodes the key binding JWT when present', async () => {
    const anatomy = await sdJwtAnatomy((await build({ kb: true })).raw)
    const titles = anatomy.keyBinding.map((section) => section.title)
    expect(titles).toEqual(['Holder key (cnf)', 'Key binding header', 'Key binding payload', 'Key binding signature'])
    expect(anatomy.keyBinding[1]?.json).toEqual({ typ: 'kb+jwt', alg: 'ES256' })
    expect(anatomy.keyBinding[2]?.json).toEqual({ nonce: 'n', aud: 'v' })
  })

  it('computes each disclosure digest and matches it to the signed part, including array elements', async () => {
    const { raw, given, nationality } = await build()
    const anatomy = await sdJwtAnatomy(raw)
    expect(anatomy.disclosures.map((section) => section.match)).toEqual(['matched', 'matched', 'matched'])
    expect(anatomy.disclosures[0]?.title).toBe('Disclosure 1: given_name')
    expect(anatomy.disclosures[0]?.facts).toContainEqual(['Digest', await sha256(given)])
    expect(anatomy.disclosures[0]?.facts?.[0]).toEqual(['Salt', 'salt-1'])
    expect(anatomy.disclosures[0]?.json).toBe('Ada')
    expect(anatomy.disclosures[2]?.title).toBe('Disclosure 3 (array element)')
    expect(anatomy.disclosures[2]?.facts).toContainEqual(['Digest', await sha256(nationality)])
  })

  it('names each disclosure for its card: the claim, or the path of an array element', async () => {
    const anatomy = await sdJwtAnatomy((await build()).raw)
    expect(anatomy.disclosures.map((section) => section.name)).toEqual([
      'given_name',
      'family_name',
      'nationalities[0]',
    ])
  })

  it('finds array elements inside other disclosures, and names an unplaced one plainly', async () => {
    const element = b64(['salt-e', 'IT'])
    const nested = b64(['salt-n', 'citizenships', [{ '...': await sha256(element) }]])
    const stray = b64(['salt-s', 'FR'])
    const payload = { _sd_alg: 'sha-256', address: { _sd: [await sha256(nested)] } }
    const jwt = `${b64({ alg: 'ES256' })}.${b64(payload)}.c2ln`
    const anatomy = await sdJwtAnatomy(`${jwt}~${nested}~${element}~${stray}~@@@~`)
    expect(anatomy.disclosures.map((section) => section.name)).toEqual([
      'citizenships',
      'address.citizenships[0]',
      'array element',
      'undecodable',
    ])
  })

  it('matches a disclosure whose digest sits inside another disclosure the payload reveals', async () => {
    const street = b64(['salt-s', 'street_address', 'Via Europa'])
    const address = b64(['salt-a', 'address', { locality: 'Roma', _sd: [await sha256(street)] }])
    const italy = b64(['salt-i', 'IT'])
    const nationalities = b64(['salt-n', 'nationalities', [{ '...': await sha256(italy) }]])
    const payload = { _sd_alg: 'sha-256', _sd: [await sha256(address), await sha256(nationalities)] }
    const jwt = `${b64({ alg: 'ES256' })}.${b64(payload)}.c2ln`
    const anatomy = await sdJwtAnatomy(`${jwt}~${address}~${street}~${nationalities}~${italy}~`)
    expect(anatomy.disclosures.map((section) => [section.name, section.match])).toEqual([
      ['address', 'matched'],
      ['street_address', 'matched'],
      ['nationalities', 'matched'],
      ['nationalities[0]', 'matched'],
    ])
  })

  it('still flags a disclosure referenced only by a disclosure the payload never reaches', async () => {
    const street = b64(['salt-s', 'street_address', 'Via Europa'])
    const orphan = b64(['salt-o', 'address', { _sd: [await sha256(street)] }])
    const element = b64(['salt-e', 'FR'])
    const orphanList = b64(['salt-l', 'nationalities', [{ '...': await sha256(element) }]])
    const given = b64(['salt-g', 'given_name', 'Mario'])
    const payload = { _sd_alg: 'sha-256', _sd: [await sha256(given)] }
    const jwt = `${b64({ alg: 'ES256' })}.${b64(payload)}.c2ln`
    const anatomy = await sdJwtAnatomy(`${jwt}~${given}~${orphan}~${street}~${orphanList}~${element}~`)
    expect(anatomy.disclosures.map((section) => section.match)).toEqual([
      'matched',
      'unmatched',
      'unmatched',
      'unmatched',
      'unmatched',
    ])
    // Not reached from the payload, the orphan's element has no known position either.
    expect(anatomy.disclosures[4]?.name).toBe('array element')
  })

  it('reveals each disclosure once, so digests that reference each other end the walk', () => {
    const byDigest = new Map<string, unknown[]>([
      ['a', ['s', 'first', { _sd: ['b'] }]],
      ['b', ['s', 'second', [{ '...': 'c' }, { _sd: ['a'] }]]],
      ['c', ['s', { _sd: ['b', 'c'] }]],
    ])
    const { signed, elements } = walkDigests({ _sd: ['a'] }, byDigest)
    expect([...signed].sort()).toEqual(['a', 'b', 'c'])
    expect(elements.get('c')).toBe('first.second[0]')
    expect(walkDigests({ _sd: ['x'] }, byDigest).signed).toEqual(new Set(['x']))
  })

  it('flags a disclosure whose digest is not in the signed part', async () => {
    const anatomy = await sdJwtAnatomy((await build({ tamper: true })).raw)
    expect(anatomy.disclosures.map((section) => section.match)).toEqual(['matched', 'unmatched', 'matched'])
  })

  it('reports an unsupported _sd_alg instead of a match', async () => {
    const jwt = `${b64({ alg: 'ES256' })}.${b64({ _sd_alg: 'md5', _sd: [] })}.c2ln`
    const anatomy = await sdJwtAnatomy(`${jwt}~${b64(['s', 'a', 1])}~`)
    expect(anatomy.disclosures[0]?.match).toBe('unchecked')
    expect(anatomy.disclosures[0]?.facts).toContainEqual(['Digest', 'md5 is not supported'])
  })

  it('names the issuer key from an embedded JWK, and survives undecodable parts', async () => {
    const jwk = { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' }
    const jwt = `${b64({ alg: 'ES256', jwk })}.@@@.c2ln`
    const anatomy = await sdJwtAnatomy(`${jwt}~`)
    expect(anatomy.issuer[2]?.json).toEqual(jwk)
    expect(anatomy.issuer[1]?.note).toMatch(/Could not decode/)
    expect(anatomy.keyBinding[0]?.note).toMatch(/no `cnf`/)
  })

  it('shortens long values for display', () => {
    expect(shorten('x'.repeat(200))).toMatch(/… \(200 characters\)$/)
    expect(shorten(new Uint8Array(40))).toBe('<40 bytes>')
    expect(shorten({ a: [new Uint8Array([1])] })).toEqual({ a: ['0x01'] })
  })
})

describe('mdoc anatomy (a PID issued by capture-wallet)', async () => {
  const raw = readFileSync(resolve(import.meta.dirname, 'fixtures/pid.mdoc.b64url.txt'), 'utf8').trim()
  const anatomy = await describeEncoded({ format: 'mso_mdoc', raw })

  it('covers every byte of the credential in the hex dump', () => {
    const bytes = anatomy.segments
      .map((segment) => segment.text)
      .join('')
      .trim()
      .split(' ')
    const expected = Buffer.from(raw, 'base64url')
    expect(bytes).toHaveLength(expected.length)
    expect(bytes.join('')).toBe(expected.toString('hex'))
  })

  it('colours the COSE parts, the MSO and each IssuerSignedItem', () => {
    const named = anatomy.segments.filter((segment) => segment.kind !== 'separator')
    expect(
      named.filter((segment) => segment.kind !== 'disclosure').map((segment) => [segment.kind, segment.group]),
    ).toEqual([
      ['header', 'header'],
      ['header', 'header'],
      ['payload', 'payload'],
      ['signature', 'signature'],
    ])
    const disclosures = named.filter((segment) => segment.kind === 'disclosure')
    expect(disclosures.length).toBe(anatomy.disclosures.length)
    expect(disclosures.length).toBeGreaterThan(10)
    expect(new Set(disclosures.map((segment) => segment.group)).size).toBe(disclosures.length)
    expect(anatomy.segments.some((segment) => segment.kind === 'separator')).toBe(true)
  })

  it('reads the COSE headers, the certificate chain and the mobile security object', () => {
    const [headers, payload, signature] = anatomy.issuer
    expect(headers?.json).toMatchObject({ protected: { alg: 'ES256 (-7)' }, unprotected: { x5chain: '1 certificate' } })
    expect(payload?.json).toMatchObject({
      version: '1.0',
      digestAlgorithm: 'SHA-256',
      docType: 'eu.europa.ec.eudi.pid.1',
      validityInfo: { validFrom: expect.any(String), validUntil: expect.any(String) },
      valueDigests: { 'eu.europa.ec.eudi.pid.1': expect.any(Object) },
    })
    expect(JSON.stringify(payload?.json)).not.toContain('deviceKeyInfo')
    expect(signature?.facts?.[0]?.[1]).toMatch(/^[0-9a-f]{128}$/)
    expect(signature?.certificates?.[0]?.subject).toContain('CN=Credimi Test Issuer 002')
    expect(signature?.certificates?.[0]?.issuer).toContain('CN=PID Issuer CA 02')
    expect(signature?.certificates?.[0]?.notBefore).toMatch(/^2026-09-30T/)
  })

  it('shows the device key as JWK fields', () => {
    const key = anatomy.keyBinding[0]
    expect(key?.group).toBe('payload')
    expect(key?.json).toMatchObject({ kty: 'EC', crv: 'P-256', x: expect.any(String), y: expect.any(String) })
  })

  it('lists each IssuerSignedItem with its digest matched against valueDigests', () => {
    expect(anatomy.disclosures.every((section) => section.match === 'matched')).toBe(true)
    const family = anatomy.disclosures.find((section) => section.title.endsWith('family_name'))
    expect(family?.json).toBe('Rossi')
    expect(family?.name).toBe('family_name')
    expect(family?.facts?.map(([label]) => label)).toEqual(['Namespace', 'Digest ID', 'Random', 'Digest'])
    const picture = anatomy.disclosures.find((section) => section.title.endsWith(': portrait'))
    expect(JSON.stringify(picture?.json)).toMatch(/bytes|characters/)
  })

  it('rejects something that is not an IssuerSigned map', async () => {
    await expect(
      describeEncoded({ format: 'mso_mdoc', raw: base64UrlEncode(Uint8Array.from([0x81, 0x01])) }),
    ).rejects.toThrow(/CBOR map/)
  })
})
