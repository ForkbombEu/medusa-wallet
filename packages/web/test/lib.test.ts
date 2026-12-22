import defaults from '@medusa-wallet/config/defaults.json'
import { IssuanceError, OfferResolutionError } from '@medusa-wallet/core'
import { describe, expect, it, vi } from 'vitest'
import { selfSignedCertificate } from '../../core/test/support/certificate.js'
import {
  authorizationResponse,
  callbackUri,
  chooseFlow,
  clearPendingAuthorization,
  loadPendingAuthorization,
  PENDING_AUTHORIZATION_KEY,
  savePendingAuthorization,
} from '../src/lib/authorization.js'
import { describeError, describeExchangeError, toJson } from '../src/lib/errors.js'
import { flattenClaims, formatDate, formatDateTime, formatLabel, imageType } from '../src/lib/format.js'
import { links, parseRoute } from '../src/lib/route.js'
import {
  certificateAnchorInputProblem,
  certificateAnchorView,
  DEFAULT_PROXY_URL,
  DEFAULT_SETTINGS,
  DEPLOYMENT,
  isDefaultFederation,
  loadSettings,
  parseCertificateAnchor,
  parseScopes,
  parseTrustAnchor,
  parseVerifierTrustedClientId,
  parseWalletProvider,
  proxyUrlProblem,
  SETTINGS_KEY,
  saveSettings,
  scopesProblem,
  scopesText,
  trustAnchorInputProblem,
  verifierAttesterInputProblem,
  verifierTrustedClientIdInputProblem,
  walletProviderInputProblem,
} from '../src/lib/settings.js'
import { printSignature } from '../src/lib/signature.js'
import { trustView, verifierTrustView } from '../src/lib/trust.js'
import { offer, session } from './support.js'

const DEFAULT_FEDERATION_TRUST_ANCHORS = defaults.federation.trustAnchors

function memoryStorage(initial: Record<string, string> = {}): Storage {
  const data = new Map(Object.entries(initial))
  return {
    get length() {
      return data.size
    },
    clear: () => data.clear(),
    getItem: (key) => data.get(key) ?? null,
    key: (index) => [...data.keys()][index] ?? null,
    removeItem: (key) => void data.delete(key),
    setItem: (key, value) => void data.set(key, value),
  }
}

describe('settings', () => {
  it('defaults to the Credimi proxy, https only, the default federation, checked, warnings shown, not strict', () => {
    expect(loadSettings(memoryStorage())).toEqual({
      proxyUrl: DEFAULT_PROXY_URL,
      allowInsecureHttp: false,
      federation: true,
      trustAnchors: DEFAULT_FEDERATION_TRUST_ANCHORS,
      issuerTrustAnchors: [],
      verifierTrustAnchors: [],
      verifierTrustedClientIds: [],
      verifierAttesters: [],
      walletProviders: ['https://wallet-provider.eudiw.dev/key-attestation/jwk-set'],
      walletProvider: 'https://wallet-provider.eudiw.dev/key-attestation/jwk-set',
      findingsLevel: 'warning',
      strict: false,
      strictAreas: ['status'],
      requestUriPost: { walletMetadata: true, walletNonce: true, encryption: true },
      scopes: {},
    })
    expect(DEFAULT_SETTINGS.issuerTrustAnchors).toEqual(defaults.issuer.trustAnchors)
    expect(DEFAULT_SETTINGS.verifierTrustAnchors).toEqual(defaults.verifier.trustAnchors)
    expect(DEFAULT_SETTINGS.verifierTrustedClientIds).toEqual(defaults.verifier.trustedClientIds)
    expect(DEFAULT_SETTINGS.verifierAttesters).toEqual(defaults.verifier.attesters)
    expect(DEFAULT_SETTINGS.walletProviders).toEqual(defaults.keyAttestation.walletProviders)
    expect(DEFAULT_SETTINGS.walletProvider).toBe(defaults.keyAttestation.walletProvider)
    expect(DEFAULT_SETTINGS.findingsLevel).toBe(defaults.findings.level)
    expect(DEFAULT_SETTINGS.strict).toBe(defaults.strict.enabled)
    expect(DEFAULT_SETTINGS.strictAreas).toEqual(defaults.strict.areas)
    expect(DEFAULT_SETTINGS.requestUriPost).toEqual({ walletMetadata: true, walletNonce: true, encryption: true })
    expect(DEFAULT_SETTINGS.requestUriPost).toEqual(defaults.presentation.requestUriPost)
    expect(DEFAULT_PROXY_URL).toBe('https://it.proxy.credimi.io/')
    expect(DEFAULT_PROXY_URL).toBe(defaults.web.proxyUrl)
    expect(DEFAULT_FEDERATION_TRUST_ANCHORS.map((anchor) => anchor.entityId)).toEqual(['https://federation.credimi.io'])
  })

  it('round-trips through storage, the federation switched off, its anchors replaced, strict and every finding', () => {
    const storage = memoryStorage()
    const anchor = { entityId: 'http://localhost:9000', jwks: { keys: [{ kty: 'EC', kid: 'k1' }] } }
    const settings = {
      proxyUrl: 'http://localhost:8080/',
      allowInsecureHttp: true,
      federation: false,
      trustAnchors: [anchor],
      issuerTrustAnchors: [selfSignedCertificate('CN issuer')],
      verifierTrustAnchors: [selfSignedCertificate()],
      verifierTrustedClientIds: ['x509_san_dns:verifier.example'],
      verifierAttesters: [{ issuer: 'https://attester.example', jwks: { keys: [{ kty: 'EC', kid: 'a1' }] } }],
      walletProviders: ['http://localhost:8081/keys', 'https://provider.example/keys'],
      walletProvider: null,
      findingsLevel: 'info' as const,
      strict: true,
      strictAreas: ['trust' as const, 'presentation' as const],
      requestUriPost: { walletMetadata: true, walletNonce: false, encryption: false },
      scopes: { pid: { credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] } },
    }
    expect(saveSettings(settings, storage)).toBe(true)
    expect(loadSettings(storage)).toEqual(settings)
  })

  it('maps no scope by default, reads scopes as JSON, and ignores stored ones that are not a map of queries', () => {
    expect(DEFAULT_SETTINGS.scopes).toEqual({})
    expect(DEFAULT_SETTINGS.scopes).toEqual(defaults.presentation.scopes)
    const query = { credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] }
    expect(parseScopes(` { "pid": ${JSON.stringify(query)} } `)).toEqual({ pid: query })
    expect(parseScopes('  ')).toEqual({})
    expect(scopesText({})).toBe('')
    expect(parseScopes(scopesText({ pid: query }))).toEqual({ pid: query })
    expect(scopesProblem('{ "pid": ')).toMatch(/Enter the scopes as JSON/)
    expect(scopesProblem('[]')).toMatch(/an object mapping each scope/)
    expect(scopesProblem('{ "pid": {} }')).toBe(
      'The query for pid is not a DCQL query: give an object with "credentials".',
    )
    expect(scopesProblem('{ "pid": { "credentials": [] } }')).toBeUndefined()
    const stored = (scopes: unknown) =>
      loadSettings(memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ proxyUrl: '', scopes }) })).scopes
    expect(stored({ pid: query })).toEqual({ pid: query })
    expect(stored({ pid: 'nope' })).toEqual({})
    expect(stored(undefined)).toEqual({})
  })

  it('reads the Enforce credential status switch saved before strict mode as strict mode with status', () => {
    const stored = (value: Record<string, unknown>) =>
      loadSettings(memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ proxyUrl: '', ...value }) }))
    expect(stored({ enforceStatus: true })).toMatchObject({ strict: true, strictAreas: ['status'] })
    expect(stored({ enforceStatus: false })).toMatchObject({ strict: false, strictAreas: ['status'] })
    // Saved since: strict mode wins.
    expect(stored({ enforceStatus: true, strict: false, strictAreas: ['trust'] })).toMatchObject({
      strict: false,
      strictAreas: ['trust'],
    })
    expect(stored({ strictAreas: ['presentation', 'status', 'nope'] })).toMatchObject({ strictAreas: ['status'] })
    expect(stored({ strictAreas: ['presentation', 'status'] })).toMatchObject({
      strictAreas: ['status', 'presentation'],
    })
  })

  it('reads the request_uri POST switches, each kept at its default unless stored as true or false', () => {
    const stored = (value: unknown) =>
      loadSettings(memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ proxyUrl: '', requestUriPost: value }) }))
    expect(stored(undefined).requestUriPost).toEqual(DEFAULT_SETTINGS.requestUriPost)
    expect(stored({ walletNonce: false, encryption: 'no' }).requestUriPost).toEqual({
      walletMetadata: true,
      walletNonce: false,
      encryption: true,
    })
  })

  it('keeps an empty proxy URL, which means direct requests, and an empty list of anchors', () => {
    const storage = memoryStorage()
    saveSettings({ ...DEFAULT_SETTINGS, proxyUrl: '', trustAnchors: [] }, storage)
    expect(loadSettings(storage)).toMatchObject({ proxyUrl: '', trustAnchors: [] })
  })

  it.each([
    ['the old text of more anchors', '[{"entityId":"https://anchor.example","jwks":{"keys":[]}}]'],
    ['an invalid anchor', [{ entityId: 'https://anchor.example', jwks: { keys: [] } }]],
    [
      'a plain-http anchor without insecure http',
      [{ entityId: 'http://a.example', jwks: { keys: [{ kty: 'EC', kid: 'k' }] } }],
    ],
  ])('falls back to the default federation on %s', (_name, trustAnchors) => {
    const storage = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ proxyUrl: '', trustAnchors }) })
    expect(loadSettings(storage).trustAnchors).toEqual(DEFAULT_FEDERATION_TRUST_ANCHORS)
  })

  it.each([
    ['corrupt JSON', '{nope'],
    ['a non-object', '42'],
    ['null', 'null'],
  ])('falls back to the defaults on %s', (_name, stored) => {
    expect(loadSettings(memoryStorage({ [SETTINGS_KEY]: stored }))).toEqual(DEFAULT_SETTINGS)
  })

  it.each([
    ['verifier', 'a verifier'],
    ['issuer', 'an issuer'],
  ] as const)(
    'reads %s trust anchors PEM or base64 DER, refusing what is no certificate or already there',
    (party, an) => {
      const der = selfSignedCertificate('CN check')
      const pem = `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g)?.join('\n')}\n-----END CERTIFICATE-----`
      expect(parseCertificateAnchor(party, `  ${pem}\n`)).toBe(pem)
      expect(parseCertificateAnchor(party, der)).toBe(der)
      expect(certificateAnchorView(pem).summary?.subject).toContain('CN check')
      expect(certificateAnchorInputProblem(party, '')).toBe("Paste the anchor's certificate, PEM or base64 DER.")
      expect(certificateAnchorInputProblem(party, 'not a certificate!')).toBe('Paste a certificate, PEM or base64 DER.')
      expect(certificateAnchorInputProblem(party, 'AAAA')).toMatch(/^Not a PEM or base64 DER certificate/)
      expect(certificateAnchorInputProblem(party, pem, [der])).toBe(`This certificate is ${an} trust anchor already.`)
      expect(certificateAnchorView('AAAA')).toEqual({ anchor: 'AAAA' })
    },
  )

  it('reads a wallet provider URL, refusing one medusa cannot use or already there', () => {
    expect(parseWalletProvider(' https://provider.example/keys \n')).toBe('https://provider.example/keys')
    expect(walletProviderInputProblem('')).toBe("Enter the URL of the provider's key attestation endpoint.")
    expect(walletProviderInputProblem('provider')).toBe('Provider is not a URL.')
    expect(walletProviderInputProblem('http://localhost/')).toBe('http://localhost/ is not an https URL.')
    expect(walletProviderInputProblem('http://localhost/', { allowInsecureHttp: true })).toBeUndefined()
    expect(walletProviderInputProblem('https://a.example/', { providers: ['https://a.example/'] })).toBe(
      'https://a.example/ is a wallet provider already.',
    )
  })

  it('reads a verifier trusted client id, refusing one medusa cannot trust or already there', () => {
    expect(parseVerifierTrustedClientId('  x509_san_dns:verifier.example \n')).toBe('x509_san_dns:verifier.example')
    expect(verifierTrustedClientIdInputProblem('')).toBe("Enter the verifier's client id, prefix included.")
    expect(verifierTrustedClientIdInputProblem('verifier.example')).toMatch(
      /^No client identifier prefix medusa can trust \(x509_hash, .*\)\.$/,
    )
    expect(verifierTrustedClientIdInputProblem('redirect_uri:https://verifier.example/cb')).toBe(
      'A redirect_uri client id cannot be trusted: such a request cannot be signed, so nothing authenticates it.',
    )
    expect(
      verifierTrustedClientIdInputProblem('x509_san_dns:verifier.example', ['x509_san_dns:verifier.example']),
    ).toBe('x509_san_dns:verifier.example is a trusted client id already.')
  })

  it('says why the add form holds no verifier attester', () => {
    const jwks = JSON.stringify({ keys: [{ kty: 'EC', kid: 'a1', crv: 'P-256', x: 'x', y: 'y' }] })
    const attester = { issuer: 'https://attester.example', jwks: JSON.parse(jwks) }
    expect(verifierAttesterInputProblem('', jwks)).toBe("Enter the attester's issuer, the iss of its attestations.")
    expect(verifierAttesterInputProblem('https://attester.example', '')).toBe("Paste the attester's JWKS.")
    expect(verifierAttesterInputProblem('https://attester.example', '{')).toBe(
      'Enter the JWKS as JSON: { "keys": [ … ] }.',
    )
    expect(verifierAttesterInputProblem('https://attester.example', '{ "keys": [] }')).toBe(
      'The JWKS of https://attester.example has no keys.',
    )
    expect(verifierAttesterInputProblem('https://attester.example', jwks, [attester])).toBe(
      'https://attester.example is a verifier attester already.',
    )
    expect(verifierAttesterInputProblem(' https://attester.example ', jwks)).toBeUndefined()
  })

  it("keeps this deployment's attester as the stored choice, with or without providers", () => {
    for (const walletProviders of [[], ['https://provider.example/keys']]) {
      const stored = { walletProviders, walletProvider: DEPLOYMENT }
      expect(loadSettings(memoryStorage({ [SETTINGS_KEY]: JSON.stringify(stored) }))).toMatchObject(stored)
    }
  })

  it('falls back to no verifier attesters when a stored one is unusable or listed twice', () => {
    const attester = { issuer: 'https://attester.example', jwks: { keys: [{ kty: 'EC', kid: 'a1' }] } }
    const twice = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ verifierAttesters: [attester, attester] }) })
    expect(loadSettings(twice).verifierAttesters).toEqual([])
    const secret = { ...attester, jwks: { keys: [{ kty: 'EC', d: 'secret' }] } }
    const unusable = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ verifierAttesters: [secret] }) })
    expect(loadSettings(unusable).verifierAttesters).toEqual([])
  })

  it.each([
    ['one that is not https', ['http://provider.example/'], null],
    ['one listed twice', ['https://provider.example/', 'https://provider.example/'], null],
    ['one in use that is not listed', ['https://provider.example/'], 'https://other.example/'],
  ])(
    'falls back to the default wallet provider when the stored ones hold %s',
    (_name, walletProviders, walletProvider) => {
      const storage = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ walletProviders, walletProvider }) })
      expect(loadSettings(storage)).toMatchObject({
        walletProviders: DEFAULT_SETTINGS.walletProviders,
        walletProvider: DEFAULT_SETTINGS.walletProvider,
      })
    },
  )

  it('falls back to no trusted client ids when a stored one cannot be trusted', () => {
    const verifierTrustedClientIds = ['x509_san_dns:verifier.example', 'redirect_uri:https://verifier.example/cb']
    const storage = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ verifierTrustedClientIds }) })
    expect(loadSettings(storage).verifierTrustedClientIds).toEqual([])
  })

  it('falls back to no issuer trust anchors when a stored one is no certificate', () => {
    const storage = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ issuerTrustAnchors: ['AAAA'] }) })
    expect(loadSettings(storage).issuerTrustAnchors).toEqual([])
  })

  it('falls back to no verifier trust anchors when a stored one is no certificate', () => {
    const storage = memoryStorage({ [SETTINGS_KEY]: JSON.stringify({ verifierTrustAnchors: ['AAAA'] }) })
    expect(loadSettings(storage).verifierTrustAnchors).toEqual([])
  })

  it('ignores stored fields of the wrong type', () => {
    const storage = memoryStorage({
      [SETTINGS_KEY]: JSON.stringify({
        proxyUrl: 3,
        allowInsecureHttp: 'yes',
        federation: 'no',
        trustAnchors: {},
        issuerTrustAnchors: 'none',
        verifierTrustAnchors: 'none',
        verifierTrustedClientIds: 'none',
        verifierAttesters: 'none',
        walletProviders: 'none',
        walletProvider: 3,
        findingsLevel: 'debug',
        strict: 'on',
        strictAreas: 'status',
      }),
    })
    expect(loadSettings(storage)).toEqual(DEFAULT_SETTINGS)
  })

  it('survives storage that throws or is missing', () => {
    const broken = {
      getItem: () => {
        throw new Error('blocked')
      },
      setItem: () => {
        throw new Error('blocked')
      },
    } as unknown as Storage
    expect(loadSettings(broken)).toEqual(DEFAULT_SETTINGS)
    expect(saveSettings(DEFAULT_SETTINGS, broken)).toBe(false)
  })

  it('works without localStorage at all', () => {
    vi.stubGlobal('localStorage', undefined)
    try {
      expect(loadSettings()).toEqual(DEFAULT_SETTINGS)
      expect(saveSettings(DEFAULT_SETTINGS)).toBe(false)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('validates the proxy URL', () => {
    expect(proxyUrlProblem('')).toBeUndefined()
    expect(proxyUrlProblem('  ')).toBeUndefined()
    expect(proxyUrlProblem('https://it.proxy.credimi.io/')).toBeUndefined()
    expect(proxyUrlProblem('http://localhost:8080')).toBeUndefined()
    expect(proxyUrlProblem('ghisa')).toMatch(/full URL/)
    expect(proxyUrlProblem('ftp://example.com')).toMatch(/http or https/)
  })
})

describe('authorization', () => {
  it('prefers the pre-authorized flow, as the CLI does', () => {
    const preAuthorizedCode = { txCode: undefined }
    const authorizationCode = { issuerState: undefined }
    expect(chooseFlow(offer({ grants: { preAuthorizedCode } }))).toBe('pre_authorized_code')
    expect(chooseFlow(offer({ grants: { preAuthorizedCode, authorizationCode } }))).toBe('pre_authorized_code')
    expect(chooseFlow(offer({ grants: { authorizationCode } }))).toBe('authorization_code')
    // With no grant the pre-authorized flow runs, and core says what is missing.
    expect(chooseFlow(offer({ grants: {} }))).toBe('pre_authorized_code')
  })

  it('puts the callback page beside the app', () => {
    expect(callbackUri('http://localhost:5173', '/')).toBe('http://localhost:5173/callback')
    expect(callbackUri('https://example.org', '/wallet/')).toBe('https://example.org/wallet/callback')
  })

  it('reads the authorization response on the callback page only, with or without a trailing slash', () => {
    const query = '?code=abc&iss=https%3A%2F%2Fissuer.example'
    for (const path of ['/callback', '/callback/']) {
      expect(authorizationResponse(`http://localhost:4173${path}${query}`, '/')).toBe(
        `http://localhost:4173/callback${query}`,
      )
    }
    expect(authorizationResponse(`https://example.org/wallet/callback/${query}`, '/wallet/')).toBe(
      `https://example.org/wallet/callback${query}`,
    )
    expect(authorizationResponse('http://localhost:4173/#/receive', '/')).toBeUndefined()
    expect(authorizationResponse(`http://localhost:4173/${query}`, '/')).toBeUndefined()
    expect(authorizationResponse(`http://localhost:4173/callbacks${query}`, '/')).toBeUndefined()
  })

  it('keeps one pending session until it is cleared', () => {
    const storage = memoryStorage()
    expect(loadPendingAuthorization(storage)).toBeUndefined()
    savePendingAuthorization(session(), storage)
    expect(loadPendingAuthorization(storage)).toEqual(session())
    savePendingAuthorization(session({ exchangeId: 'second' }), storage)
    expect(loadPendingAuthorization(storage)?.exchangeId).toBe('second')
    clearPendingAuthorization(storage)
    expect(storage.length).toBe(0)
  })

  it.each([
    ['corrupt JSON', '{nope'],
    ['a non-object', '42'],
    ['an object that is no session', '{"code":"abc"}'],
  ])('reads %s as no session', (_name, stored) => {
    expect(loadPendingAuthorization(memoryStorage({ [PENDING_AUTHORIZATION_KEY]: stored }))).toBeUndefined()
  })

  it('throws when the browser refuses to keep the session, and survives storage that throws on read', () => {
    const broken = {
      getItem: () => {
        throw new Error('blocked')
      },
      setItem: () => {
        throw new Error('blocked')
      },
      removeItem: () => {
        throw new Error('blocked')
      },
    } as unknown as Storage
    expect(() => savePendingAuthorization(session(), broken)).toThrow(/refused to keep the login session/)
    expect(loadPendingAuthorization(broken)).toBeUndefined()
    expect(() => clearPendingAuthorization(broken)).not.toThrow()
  })

  it('uses sessionStorage by default, and refuses to start without it', () => {
    savePendingAuthorization(session())
    expect(JSON.parse(sessionStorage.getItem(PENDING_AUTHORIZATION_KEY) ?? 'null')).toEqual(session())
    expect(loadPendingAuthorization()).toEqual(session())
    clearPendingAuthorization()
    expect(sessionStorage.length).toBe(0)
    vi.stubGlobal('sessionStorage', undefined)
    try {
      expect(() => savePendingAuthorization(session())).toThrow(/refused to keep the login session/)
      expect(loadPendingAuthorization()).toBeUndefined()
    } finally {
      vi.unstubAllGlobals()
    }
  })
})

describe('errors', () => {
  it('names the error and keeps a multi-line message intact', () => {
    const view = describeError(new OfferResolutionError('Could not resolve the offer:\nline two\nline three'))
    expect(view).toEqual({
      name: 'OfferResolutionError',
      message: 'Could not resolve the offer:\nline two\nline three',
      response: undefined,
      responseLabel: 'Issuer response',
    })
  })

  it('pretty-prints the issuer response of an IssuanceError', () => {
    const view = describeError(new IssuanceError('Token request failed', { error: 'invalid_grant' }))
    expect(view.name).toBe('IssuanceError')
    expect(JSON.parse(view.response ?? '')).toEqual({ error: 'invalid_grant' })
    expect(view.response).toContain('\n')
  })

  it('has no response when the issuer sent none', () => {
    expect(describeError(new IssuanceError('The issuer returned no credential', undefined)).response).toBeUndefined()
  })

  it('describes errors that are not Errors', () => {
    expect(describeError('boom')).toEqual({
      name: 'Error',
      message: 'boom',
      response: undefined,
      responseLabel: 'Issuer response',
    })
  })

  it('describes the error a stored exchange kept, labelling detail that is not an issuer response', () => {
    const issuance = describeExchangeError({ name: 'IssuanceError', message: 'refused', detail: { error: 'x' } })
    expect(issuance).toMatchObject({ name: 'IssuanceError', message: 'refused', responseLabel: 'Issuer response' })
    expect(JSON.parse(issuance.response ?? '')).toEqual({ error: 'x' })
    expect(
      describeExchangeError({ name: 'TxCodeRequiredError', message: 'code', detail: { length: 4 } }),
    ).toMatchObject({ responseLabel: 'Detail' })
    expect(describeExchangeError({ name: 'Error', message: 'boom' }).response).toBeUndefined()
  })

  it('renders bytes, bigints and cycles as text instead of throwing', () => {
    expect(toJson({ bytes: new Uint8Array([1, 255]), big: 10n })).toBe('{\n  "bytes": "0x01ff",\n  "big": "10"\n}')
    const cycle: Record<string, unknown> = {}
    cycle.self = cycle
    expect(toJson(cycle)).toBe('[object Object]')
    expect(toJson(undefined)).toBe('undefined')
  })
})

describe('format', () => {
  it('formats dates as DD/MM/YYYY and date-times as DD MMM YYYY, HH:mm', () => {
    const date = new Date(2026, 4, 20, 14, 32)
    expect(formatDate(date)).toBe('20/05/2026')
    expect(formatDateTime(date)).toBe('20 May 2026, 14:32')
    expect(formatDate(new Date(2026, 0, 5))).toBe('05/01/2026')
    expect(formatDate(undefined)).toBe('—')
    expect(formatDateTime(undefined)).toBe('—')
  })

  it('names the credential formats and passes unknown ones through', () => {
    expect(formatLabel('dc+sd-jwt')).toBe('SD-JWT VC')
    expect(formatLabel('mso_mdoc')).toBe('mDoc')
    expect(formatLabel('jwt_vc_json')).toBe('jwt_vc_json')
  })

  it('keeps long strings whole: the screen shortens them', () => {
    const [row] = flattenClaims({ note: 'x'.repeat(500) })
    expect(row?.value).toHaveLength(500)
    expect(row?.image).toBeUndefined()
  })

  it('turns data: image strings into images and never into text', () => {
    const uri = `data:image/jpeg;base64,${'A'.repeat(500)}`
    expect(flattenClaims({ picture: uri })).toEqual([{ path: 'picture', value: 'Image', image: uri }])
    expect(flattenClaims({ p: 'data:image/svg+xml;base64,AAAA' })[0]?.image).toBeUndefined()
    expect(flattenClaims({ p: 'data:image/png;base64,<script>' })[0]?.image).toBeUndefined()
  })

  it('renders byte claims as images only when the magic number says so', () => {
    const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 1, 2])
    const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0])
    const junk = Uint8Array.from([1, 2, 3])
    expect(flattenClaims({ portrait: jpeg })[0]?.image).toBe(
      `data:image/jpeg;base64,${btoa('\xff\xd8\xff\xe0\x01\x02')}`,
    )
    expect(flattenClaims({ portrait: png })[0]?.image).toMatch(/^data:image\/png;base64,/)
    expect(flattenClaims({ portrait: junk })).toEqual([{ path: 'portrait', value: '3 bytes' }])
    expect(imageType(Uint8Array.from([0x47, 0x49, 0x46, 0x38]))).toBe('image/gif')
    expect(imageType(Uint8Array.from([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]))).toBe('image/webp')
    expect(imageType(new Uint8Array())).toBeUndefined()
  })

  it('treats a long array of byte numbers as one byte value', () => {
    const bytes = [0xff, 0xd8, 0xff, ...Array.from({ length: 20 }, () => 7)]
    expect(flattenClaims({ portrait: bytes })[0]?.image).toMatch(/^data:image\/jpeg;base64,/)
    expect(flattenClaims({ small: [1, 2, 3] })).toHaveLength(3)
  })

  it('flattens nested claims into dotted paths', () => {
    expect(
      flattenClaims({
        name: 'Ada',
        address: { country: 'NL' },
        nationalities: ['NL', 'IT'],
        portrait: new Uint8Array(3),
        empty: {},
        none: [],
        gone: null,
        age: 36,
      }),
    ).toEqual([
      { path: 'name', value: 'Ada' },
      { path: 'address.country', value: 'NL' },
      { path: 'nationalities[0]', value: 'NL' },
      { path: 'nationalities[1]', value: 'IT' },
      { path: 'portrait', value: '3 bytes' },
      { path: 'empty', value: '{}' },
      { path: 'none', value: '[]' },
      { path: 'gone', value: 'null' },
      { path: 'age', value: '36' },
    ])
    expect(flattenClaims({})).toEqual([])
    expect(flattenClaims({ born: new Date('2000-01-02T00:00:00Z') })).toEqual([
      { path: 'born', value: '2000-01-02T00:00:00.000Z' },
    ])
  })
})

describe('route', () => {
  it('parses hash routes, Home and its issuances tab by default', () => {
    expect(parseRoute('')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/issuances')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/verifications')).toEqual({ name: 'home', tab: 'verifications' })
    expect(parseRoute('#/receive')).toEqual({ name: 'receive' })
    expect(parseRoute('#/verify')).toEqual({ name: 'verify' })
    // The old address of the credentials list lands on the issuances tab.
    expect(parseRoute('#/credentials')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/credentials/a%20b')).toEqual({ name: 'credential', id: 'a b' })
    expect(parseRoute('#/issuances/ex-1')).toEqual({ name: 'issuance', id: 'ex-1' })
    expect(parseRoute('#/issuances/ex-1/log')).toEqual({ name: 'log', kind: 'issuance', id: 'ex-1' })
    expect(parseRoute('#/verifications/ex-2/log')).toEqual({ name: 'log', kind: 'verification', id: 'ex-2' })
    expect(parseRoute('#/notifications/n-1/log')).toEqual({ name: 'log', kind: 'notification', id: 'n-1' })
    expect(parseRoute('#/notifications/n-1')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/statuses/s-1/log')).toEqual({ name: 'log', kind: 'status', id: 's-1' })
    expect(parseRoute('#/statuses/s-1')).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute('#/settings')).toEqual({ name: 'settings' })
    expect(parseRoute('#/unknown')).toEqual({ name: 'home', tab: 'issuances' })
  })

  it('builds links that parse back', () => {
    expect(parseRoute(links.home)).toEqual({ name: 'home', tab: 'issuances' })
    expect(parseRoute(links.verifications)).toEqual({ name: 'home', tab: 'verifications' })
    expect(parseRoute(links.verify)).toEqual({ name: 'verify' })
    expect(parseRoute(links.credential('x/y'))).toEqual({ name: 'credential', id: 'x/y' })
    expect(parseRoute(links.issuance('x/y'))).toEqual({ name: 'issuance', id: 'x/y' })
    expect(parseRoute(links.log('issuance', 'x/y'))).toEqual({ name: 'log', kind: 'issuance', id: 'x/y' })
    expect(parseRoute(links.log('verification', 'v'))).toEqual({ name: 'log', kind: 'verification', id: 'v' })
    expect(parseRoute(links.log('notification', 'n'))).toEqual({ name: 'log', kind: 'notification', id: 'n' })
    expect(parseRoute(links.log('status', 's'))).toEqual({ name: 'log', kind: 'status', id: 's' })
  })
})

describe('console signature', () => {
  it('prints a styled line with the brand colours from the stylesheet', () => {
    const root = document.createElement('div')
    root.style.setProperty('--brand-primary', '#220E7E')
    document.body.append(root)
    const log = vi.fn()
    printSignature(log, root)
    const [format, titleStyle] = log.mock.calls[0] as [string, string]
    expect(format).toContain('%cmedusa wallet')
    expect(titleStyle).toContain('#220E7E')
    expect(titleStyle).toContain('font: 700')
    root.remove()
  })
})

describe('trust anchor input', () => {
  const jwks = { keys: [{ kty: 'EC', kid: 'k1', crv: 'P-256', x: 'x', y: 'y' }] }

  it('reads an entity identifier and its JWKS as one anchor', () => {
    expect(parseTrustAnchor(' https://anchor.example ', JSON.stringify(jwks))).toEqual({
      entityId: 'https://anchor.example',
      jwks,
    })
  })

  it.each([
    ['', JSON.stringify(jwks), "Enter the anchor's entity identifier, an https URL."],
    ['https://anchor.example', ' ', "Paste the anchor's JWKS, or fetch its keys."],
    ['https://anchor.example', '{nope', 'Enter the JWKS as JSON: { "keys": [ … ] }.'],
    ['https://anchor.example', '{"keys":[]}', 'The JWKS of https://anchor.example has no keys.'],
    ['http://anchor.example', JSON.stringify(jwks), 'http://anchor.example is not an https URL.'],
    ['https://federation.credimi.io', JSON.stringify(jwks), 'https://federation.credimi.io is a trust anchor already.'],
  ])('says why %j with %j is no new anchor', (entityId, text, problem) => {
    expect(trustAnchorInputProblem(entityId, text, { anchors: DEFAULT_FEDERATION_TRUST_ANCHORS })).toBe(problem)
  })

  it('accepts a plain-http anchor when insecure http is allowed', () => {
    expect(
      trustAnchorInputProblem('http://localhost:8080', JSON.stringify(jwks), { allowInsecureHttp: true }),
    ).toBeUndefined()
  })

  it('tells the default federation from any other list', () => {
    expect(isDefaultFederation(DEFAULT_FEDERATION_TRUST_ANCHORS)).toBe(true)
    expect(isDefaultFederation(JSON.parse(JSON.stringify(DEFAULT_FEDERATION_TRUST_ANCHORS)))).toBe(true)
    expect(isDefaultFederation([])).toBe(false)
    expect(isDefaultFederation([{ entityId: 'https://federation.credimi.io', jwks }])).toBe(false)
  })
})

describe('verifierTrustView', () => {
  it('warns of a verifier the request does not authenticate, the wallet presenting all the same', () => {
    const reason = 'the Request Object signature does not verify with the key of its x5c leaf'
    expect(verifierTrustView({ status: 'invalid', reason, checkedAt: '' })).toEqual({
      variant: 'warning',
      title: 'Verifier invalid',
      detail:
        'The Request Object signature does not verify with the key of its x5c leaf. The wallet presents to the verifier either way, unless strict mode is on for trust: verifier trust is report only.',
    })
  })
})

describe('trustView', () => {
  const metadata = { matches: true, differences: [], policy: 'none' as const }

  it('makes only a trusted issuer with matching metadata a success', () => {
    expect(trustView({ status: 'trusted', anchor: 'https://a.example', chain: [], metadata, checkedAt: '' })).toEqual({
      variant: 'success',
      title: 'Issuer trusted via https://a.example',
      detail:
        'Every statement from the issuer up to the anchor verifies, and the federation gives the issuer the metadata the wallet used.',
    })
    expect(
      trustView({
        status: 'trusted',
        anchor: 'https://a.example',
        chain: [],
        metadata: { matches: false, differences: ['display'], policy: 'applied' },
        checkedAt: '',
      }),
    ).toMatchObject({
      variant: 'warning',
      detail:
        "The metadata the federation gives the issuer differs from the metadata the wallet used, in display. The wallet applied the federation's metadata policy before comparing.",
    })
  })

  it('tells an issuer outside the known federations from a broken chain', () => {
    expect(trustView({ status: 'unknown', reason: 'no hints', checkedAt: '' })).toMatchObject({
      variant: 'info',
      title: 'Issuer not in a known federation',
    })
    expect(
      trustView({
        status: 'unknown',
        reason: 'could not fetch https://issuer.example/.well-known/openid-federation: HTTP 502',
        unreachable: true,
        checkedAt: '',
      }),
    ).toEqual({
      variant: 'info',
      title: 'Issuer trust unknown: federation unreachable',
      detail:
        'Could not fetch https://issuer.example/.well-known/openid-federation: HTTP 502. The wallet does not refuse an issuer for it: issuer trust is report only.',
    })
    expect(trustView({ status: 'invalid', reason: 'bad signature', checkedAt: '' })).toMatchObject({
      variant: 'warning',
      title: 'Issuer trust chain invalid',
      detail: 'Bad signature. The wallet does not refuse an issuer for it: issuer trust is report only.',
    })
  })

  it('names the metadata differences of a chain whose metadata policy fails', () => {
    expect(
      trustView({
        status: 'invalid',
        reason:
          "the federation's metadata policy fails: metadata_policy on display: the parameter is essential and absent",
        metadata: { matches: false, differences: ['credential_endpoint'], policy: 'failed' },
        checkedAt: '',
      }),
    ).toEqual({
      variant: 'warning',
      title: 'Issuer trust chain invalid',
      detail:
        "The federation's metadata policy fails: metadata_policy on display: the parameter is essential and absent. Without the metadata policy, the metadata the federation gives the issuer differs from the metadata the wallet used, in credential_endpoint. The wallet does not refuse an issuer for it: issuer trust is report only.",
    })
  })
})

describe('verifier trust view', () => {
  const checkedAt = '2026-12-14T12:00:00.000Z'
  it('names the anchor of a trusted verifier, and says why not otherwise, report only unless strict', () => {
    expect(verifierTrustView({ status: 'trusted', anchor: 'CN=Root', checkedAt })).toMatchObject({
      variant: 'success',
      title: 'Verifier trusted via CN=Root',
    })
    expect(verifierTrustView({ status: 'unknown', reason: 'no verifier trust anchors configured', checkedAt })).toEqual(
      {
        variant: 'info',
        title: 'Verifier not trusted',
        detail:
          'No verifier trust anchors configured. The wallet presents to the verifier either way, unless strict mode is on for trust: verifier trust is report only.',
      },
    )
    expect(verifierTrustView({ status: 'unknown', reason: 'HTTP 503', unreachable: true, checkedAt }).title).toBe(
      'Verifier trust unknown: federation unreachable',
    )
    expect(verifierTrustView({ status: 'invalid', reason: 'CN=Leaf expired', checkedAt })).toMatchObject({
      variant: 'warning',
      title: 'Verifier invalid',
    })
  })

  it('says when the verifier is trusted by its client id', () => {
    const anchor = 'x509_san_dns:verifier.example'
    expect(verifierTrustView({ status: 'trusted', anchor, clientId: true, checkedAt })).toEqual({
      variant: 'success',
      title: 'Verifier trusted by its client id, x509_san_dns:verifier.example',
      detail:
        "The request is signed by a key bound to its client id, one of the wallet's trusted client identifiers (Settings).",
    })
  })
})
