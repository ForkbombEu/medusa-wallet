import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  DEFAULT_REDIRECT_URI,
  type Exchange,
  openWallet,
  StrictModeError,
  type Wallet,
  type WalletOptions,
  type WalletPlatform,
} from '../src/index.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'
import { PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

/*
 * What the `@openid4vc` 0.11 libraries under Credo 0.8 refuse of an issuer and 0.6, under Credo 0.7.5, took: medusa
 * goes on, reports it, and keeps the original (`src/issuance/tolerance.ts`). Only strict mode refuses, and only for an
 * `error`.
 */

type Json = Record<string, unknown>

const ISSUER_METADATA = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const [PAR, TOKEN, NONCE, CREDENTIAL, NOTIFICATION, INTERACTIVE, CHALLENGE] = [
  ...['par', 'token', 'nonce', 'credential', 'notification', 'interactive', 'challenge'],
].map((path) => `${FAKE_ISSUER}/${path}`) as [string, string, string, string, string, string, string]
const NOT_DER = Buffer.from('not a certificate').toString('base64')
const TWICE_JSON = 'application/json, application/json'
const EC = { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU' }
const ENCRYPTION_KEY = { ...EC, y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0', kid: 'key-1', alg: 'ECDH-ES' }

let testIssuer: TestIssuer
beforeAll(async () => {
  testIssuer = await TestIssuer.create()
})
afterAll(async () => {
  await testIssuer.close()
})

const platforms: [string, (issuer: FakeIssuer, dir: string) => WalletPlatform][] = [
  ['node', (issuer, dir) => issuer.platform(join(dir, 'wallet.db'))],
  [
    'browser',
    (issuer) => {
      const platform = browserPlatform({ indexedDB: new IDBFactory() })
      return { ...platform, dependencies: { ...platform.dependencies, fetch: issuer.fetch } }
    },
  ],
]

const decodePart = (part: string | undefined) => JSON.parse(Buffer.from(part ?? '', 'base64url').toString()) as Json
/** The key of a credential request's proof. */
const holderOf = (body: Json) => {
  const { jwt } = body.proofs as { jwt: string[] }
  return Kms.PublicJwk.fromUnknown(decodePart(jwt[0]?.split('.')[0]).jwk)
}
const found = (exchange: Exchange | undefined, code: string) =>
  exchange?.findings.filter((finding) => finding.code === code).map(({ severity }) => severity)

describe.each(platforms)('an issuer the libraries refuse, on the %s platform', (_name, platformFor) => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-issuance-tolerance-'))
    issuer = new FakeIssuer()
    issuer.routes[TOKEN] = () => Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[NONCE] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[CREDENTIAL] = async (request) => {
      const holder = holderOf((await request.json()) as Json)
      return Response.json({ credentials: [{ credential: await testIssuer.sdJwtVc(undefined, holder) }] })
    }
    // Returns the `state` pushed, as RFC 6749 §4.1.2 requires: what is wrong with this issuer is elsewhere.
    issuer.routes[`${FAKE_ISSUER}/authorize`] = async () => {
      const pushed = issuer.requests.findLast((request) => request.url === PAR)
      const state = new URLSearchParams(await pushed?.clone().text()).get('state') ?? ''
      const answer = new URLSearchParams({ code: 'code-1', iss: FAKE_ISSUER, state })
      return new Response(null, { status: 302, headers: { location: `${DEFAULT_REDIRECT_URI}?${answer}` } })
    }
  })
  afterEach(async () => {
    await wallet?.close()
    await rm(dir, { recursive: true, force: true })
  })

  async function open(options: Omit<WalletOptions, 'platform'> = {}) {
    wallet = await openWallet({ platform: platformFor(issuer, dir), ...options })
  }
  const STRICT = { strict: { enabled: true, areas: ['issuance'] } } as const

  /** Changes the JSON `url` answers. */
  function patch(url: string, change: (json: Json) => void) {
    const original = issuer.routes[url]
    issuer.routes[url] = async (request) => {
      const response = (await original?.(request)) as Response
      const json = (await response.json()) as Json
      change(json)
      return Response.json(json, { status: response.status })
    }
  }
  const configuration = (json: Json) =>
    (json.credential_configurations_supported as Record<string, Json>)[FAKE_CONFIGURATION] as Json
  function retype(url: string) {
    const original = issuer.routes[url]
    issuer.routes[url] = async (request) => {
      const response = (await original?.(request)) as Response
      return new Response(await response.text(), {
        status: response.status,
        headers: { 'content-type': TWICE_JSON },
      })
    }
  }
  const encryption = (change: (parameters: Json, key: Json) => void) => () =>
    patch(ISSUER_METADATA, (json) => {
      const key: Json = { ...ENCRYPTION_KEY }
      const parameters: Json = {
        jwks: { keys: [key] },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      }
      change(parameters, key)
      json.credential_request_encryption = parameters
    })

  async function receive(flow: 'pre-authorized_code' | 'authorization_code', uri = issuer.offer(flow)) {
    const offer = await wallet.issuance.resolveOffer(uri)
    return flow === 'authorization_code'
      ? wallet.issuance.receiveWithAuthorization(offer)
      : wallet.issuance.receivePreAuthorized(offer)
  }

  type Flow = Parameters<typeof receive>[0]
  const cases: [name: string, code: string, severity: 'warning' | 'error', arrange: () => void, flow?: Flow][] = [
    [
      'an empty scope',
      'vci.issuer_metadata.scope_invalid',
      'warning',
      () =>
        patch(ISSUER_METADATA, (json) => {
          configuration(json).scope = ''
        }),
    ],
    [
      'an empty scope, asked with the authorization code flow',
      'vci.issuer_metadata.scope_invalid',
      'warning',
      () =>
        patch(ISSUER_METADATA, (json) => {
          configuration(json).scope = ''
        }),
      'authorization_code',
    ],
    [
      'an empty vct',
      'vci.issuer_metadata.vct_missing',
      'error',
      () =>
        patch(ISSUER_METADATA, (json) => {
          configuration(json).vct = ''
        }),
    ],
    [
      'another configuration without a format',
      'vci.issuer_metadata.format_missing',
      'error',
      () =>
        patch(ISSUER_METADATA, (json) => {
          ;(json.credential_configurations_supported as Json).other = { format: '' }
        }),
    ],
    [
      'an issuer_info that is no array',
      'vci.issuer_metadata.issuer_info_invalid',
      'warning',
      () =>
        patch(ISSUER_METADATA, (json) => {
          json.issuer_info = { name: 'Issuer' }
        }),
    ],
    [
      'an encryption key without kid',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((_parameters, key) => {
        delete key.kid
      }),
    ],
    [
      'an encryption key without alg',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((_parameters, key) => {
        delete key.alg
      }),
    ],
    ...['kid', 'alg', 'crv'].map((parameter): (typeof cases)[number] => [
      `an encryption key with an empty ${parameter}`,
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((_parameters, key) => {
        key[parameter] = ''
      }),
    ]),
    [
      'two encryption keys of one kid',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((parameters, key) => {
        parameters.jwks = { keys: [key, key] }
      }),
    ],
    [
      'an encryption key whose x5c is not DER',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((_parameters, key) => {
        key.x5c = [NOT_DER]
      }),
    ],
    [
      'an encryption key with an empty use',
      'vci.issuer_metadata.encryption_invalid',
      'warning',
      encryption((_parameters, key) => {
        key.use = ''
      }),
    ],
    [
      'request encryption without enc values',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((parameters) => {
        parameters.enc_values_supported = []
      }),
    ],
    [
      'request encryption that does not say whether it is required',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      encryption((parameters) => {
        delete parameters.encryption_required
      }),
    ],
    [
      'a zip list that is a string',
      'vci.issuer_metadata.encryption_invalid',
      'error',
      () =>
        patch(ISSUER_METADATA, (json) => {
          json.credential_response_encryption = {
            alg_values_supported: ['ECDH-ES'],
            enc_values_supported: ['A128GCM'],
            zip_values_supported: 'DEF',
            encryption_required: false,
          }
        }),
    ],
    [
      'issuer metadata served as JSON twice',
      'vci.issuer_metadata.content_type',
      'error',
      () => retype(ISSUER_METADATA),
    ],
    ['server metadata served as JSON twice', 'vci.as_metadata.content_type', 'error', () => retype(AS_METADATA)],
    [
      'DPoP with none',
      'vci.as_metadata.alg_invalid',
      'error',
      () =>
        patch(AS_METADATA, (json) => {
          json.dpop_signing_alg_values_supported = ['ES256', 'none']
        }),
    ],
    [
      'only an empty introspection algorithm',
      'vci.as_metadata.alg_invalid',
      'warning',
      () =>
        patch(AS_METADATA, (json) => {
          json.introspection_endpoint_auth_signing_alg_values_supported = ['']
        }),
    ],
    [
      'a PAR response served as JSON twice',
      'vci.par_response.content_type',
      'error',
      () => retype(PAR),
      'authorization_code',
    ],
    ['a token response served as JSON twice', 'vci.token_response.content_type', 'error', () => retype(TOKEN)],
    [
      'a token response with an empty scope',
      'vci.token_response.empty_parameter',
      'warning',
      () =>
        patch(TOKEN, (json) => {
          json.scope = ''
        }),
    ],
    [
      'a token response with an empty refresh_token',
      'vci.token_response.empty_parameter',
      'warning',
      () =>
        patch(TOKEN, (json) => {
          json.refresh_token = ''
        }),
    ],
    [
      'a token response with an empty c_nonce',
      'vci.token_response.empty_parameter',
      'warning',
      () =>
        patch(TOKEN, (json) => {
          json.c_nonce = ''
        }),
    ],
    [
      'a token response with an empty token_type',
      'vci.token_response.empty_parameter',
      'error',
      () =>
        patch(TOKEN, (json) => {
          json.token_type = ''
        }),
    ],
    ['a nonce response served as JSON twice', 'vci.nonce_response.content_type', 'error', () => retype(NONCE)],
    [
      'a credential response served as JSON twice',
      'vci.credential_response.content_type',
      'error',
      () => retype(CREDENTIAL),
    ],
    [
      'a credential response with an empty notification_id',
      'vci.credential_response.empty_parameter',
      'warning',
      () =>
        patch(CREDENTIAL, (json) => {
          json.notification_id = ''
        }),
    ],
    [
      'a credential response with an empty c_nonce',
      'vci.credential_response.empty_parameter',
      'warning',
      () =>
        patch(CREDENTIAL, (json) => {
          json.c_nonce = ''
        }),
    ],
  ]

  it('names the text that requires what is empty in its encryption keys, once each', async () => {
    encryption((parameters, key) => {
      parameters.jwks = {
        keys: [
          { ...key, kid: '' },
          { ...key, kid: '' },
          { ...key, alg: '' },
        ],
      }
    })()
    await open()

    const { findings } = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

    const ofKeys = findings.filter(({ code }) => code === 'vci.issuer_metadata.encryption_invalid')
    expect(ofKeys.map(({ severity, spec }) => [severity, spec])).toEqual([
      ['error', 'OpenID4VCI 1.0 §12.2.4'],
      ['error', 'OpenID4VCI 1.0 §12.2.4'],
      ['error', 'OpenID4VCI 1.0 §10'],
    ])
  })

  it.each(cases)('receives from one with %s, and reports it', async (_case, code, severity, arrange, flow) => {
    arrange()
    await open()

    const [credential] = await receive(flow ?? 'pre-authorized_code')

    expect(credential).toMatchObject({ format: 'dc+sd-jwt', type: PID_VCT })
    const [exchange] = await wallet.exchanges.list()
    expect(exchange?.status).toBe('succeeded')
    expect(found(exchange, code)).toEqual([severity])
  })

  it.each(cases)(
    'with strict mode, refuses one with %s only for an error',
    async (_case, code, severity, arrange, flow) => {
      arrange()
      await open(STRICT)

      const attempt = receive(flow ?? 'pre-authorized_code')

      if (severity === 'error') await expect(attempt).rejects.toBeInstanceOf(StrictModeError)
      else await expect(attempt).resolves.toHaveLength(1)
      expect(await wallet.credentials.list()).toHaveLength(severity === 'error' ? 0 : 1)
      expect(found((await wallet.exchanges.list())[0], code)).toEqual([severity])
    },
  )

  it('keeps every document and answer in the log as it came', async () => {
    patch(ISSUER_METADATA, (json) => {
      configuration(json).scope = ''
    })
    patch(TOKEN, (json) => {
      json.scope = ''
    })
    await open()
    await receive('pre-authorized_code')

    const messages = (await wallet.exchanges.list())[0]?.steps.flatMap((step) => step.messages) ?? []
    const body = (url: string) => messages.find(({ request }) => request.url === url)?.response?.body
    expect(configuration(JSON.parse(body(ISSUER_METADATA) ?? '{}')).scope).toBe('')
    expect(JSON.parse(body(TOKEN) ?? '{}').scope).toBe('')
  })

  it('receives an mdoc whose configuration has an empty doctype, comparing with the empty one', async () => {
    patch(ISSUER_METADATA, (json) => {
      Object.assign(configuration(json), { format: 'mso_mdoc', doctype: '', vct: undefined })
      configuration(json).credential_signing_alg_values_supported = [-7]
    })
    issuer.routes[CREDENTIAL] = async (request) => {
      const holder = holderOf((await request.json()) as Json)
      return Response.json({
        credentials: [{ credential: await testIssuer.mdoc(undefined, { holder, signedAt: new Date() }) }],
      })
    }
    await open()

    const [credential] = await receive('pre-authorized_code')

    expect(credential).toMatchObject({ format: 'mso_mdoc', type: PID_DOCTYPE })
    const [exchange] = await wallet.exchanges.list()
    expect(found(exchange, 'vci.issuer_metadata.doctype_missing')).toEqual(['error'])
    expect(found(exchange, 'issuance.credential.doctype_mismatch')).toEqual(['warning'])
  })

  it('encrypts to the key an issuer requires though its x5c is not DER', async () => {
    const key = await testIssuer.encryptionKey(`issuer-key-${crypto.randomUUID()}`)
    encryption((parameters) => {
      parameters.jwks = { keys: [{ ...key, x5c: [NOT_DER] }] }
      parameters.encryption_required = true
    })()
    let sent: Json | undefined
    issuer.routes[CREDENTIAL] = async (request) => {
      expect(request.headers.get('content-type')).toBe('application/jwt')
      sent = JSON.parse(await testIssuer.decrypt(await request.text())) as Json
      return Response.json({ credentials: [{ credential: await testIssuer.sdJwtVc(undefined, holderOf(sent)) }] })
    }
    await open()

    await expect(receive('pre-authorized_code')).resolves.toHaveLength(1)
    expect(sent).toHaveProperty('proofs')
  })

  it('takes an offer with an empty issuer_state, and sends none', async () => {
    await open()
    const uri = issuer.offer('authorization_code').replace('state-1', '')

    await expect(receive('authorization_code', uri)).resolves.toHaveLength(1)

    expect(found((await wallet.exchanges.list())[0], 'vci.offer.issuer_state_invalid')).toEqual(['warning'])
    const par = issuer.requests.find(({ url }) => url === PAR)
    expect(new URLSearchParams(await par?.text()).has('issuer_state')).toBe(false)
  })

  it.each([
    ['not strict', {}],
    ['strict', STRICT],
  ])('takes an offer by reference served as JSON twice, %s', async (_mode, options) => {
    const value = new URLSearchParams(issuer.offer('pre-authorized_code').split('?')[1]).get('credential_offer')
    issuer.routes[`${FAKE_ISSUER}/offer`] = () => new Response(value, { headers: { 'content-type': TWICE_JSON } })
    await open(options)
    const uri = `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(`${FAKE_ISSUER}/offer`)}`

    const attempt = receive('pre-authorized_code', uri)

    if ('strict' in options) await expect(attempt).rejects.toBeInstanceOf(StrictModeError)
    else await expect(attempt).resolves.toHaveLength(1)
    expect(found((await wallet.exchanges.list())[0], 'vci.offer.content_type')).toEqual(['error'])
  })

  it.each([
    ['a token response without a token', TOKEN, 'access_token', 'vci.token_response.empty_parameter'],
    ['a PAR response without a request_uri', PAR, 'request_uri', 'vci.par_response.empty_parameter'],
  ] as const)('stops at %s, naming it', async (_case, url, parameter, code) => {
    patch(url, (json) => {
      json[parameter] = ''
    })
    await open()

    await expect(receive('authorization_code')).rejects.toMatchObject({
      findings: expect.arrayContaining([expect.objectContaining({ code, severity: 'error' })]),
    })
  })

  it("keeps the issuer's error of a credential request served as JSON twice", async () => {
    issuer.routes[CREDENTIAL] = () =>
      new Response(JSON.stringify({ error: 'invalid_proof', c_nonce: '' }), {
        status: 400,
        headers: { 'content-type': TWICE_JSON },
      })
    await open()

    await expect(receive('pre-authorized_code')).rejects.toMatchObject({ response: { error: 'invalid_proof' } })
  })

  describe('whose configurations have no scope', () => {
    const REDIRECT = { status: 'require_interaction', type: 'redirect_to_web', request_uri: 'urn:medusa:request-1' }
    beforeEach(() => {
      patch(ISSUER_METADATA, (json) => {
        delete configuration(json).scope
      })
    })
    const form = async (url: string) =>
      new URLSearchParams(await issuer.requests.find((request) => request.url === url)?.text())

    it.each([
      ['not strict', {}],
      ['strict', STRICT],
    ])('asks its interactive authorization endpoint, without a scope parameter, %s', async (_mode, options) => {
      patch(AS_METADATA, (json) => {
        json.interactive_authorization_endpoint = INTERACTIVE
      })
      issuer.routes[INTERACTIVE] = () => Response.json({ ...REDIRECT, auth_session: 'session-1' })
      await open(options)

      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      const { authorizationUrl } = await wallet.issuance.startAuthorization(offer)

      expect(new URL(authorizationUrl).searchParams.get('request_uri')).toBe('urn:medusa:request-1')
      const sent = await form(INTERACTIVE)
      expect(sent.has('scope')).toBe(false)
      expect(sent.get('issuer_state')).toBe('state-1')
      expect((await wallet.exchanges.list())[0]?.findings.filter(({ severity }) => severity === 'error')).toEqual([])
    })

    it('asks for one configuration by name without a scope parameter', async () => {
      patch(AS_METADATA, (json) => {
        json.interactive_authorization_endpoint = INTERACTIVE
      })
      issuer.routes[INTERACTIVE] = () => Response.json({ ...REDIRECT, auth_session: 'session-1' })
      await open()

      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      await wallet.issuance.startAuthorization(offer, { credentialConfigurationIds: [FAKE_CONFIGURATION] })

      expect((await form(INTERACTIVE)).has('scope')).toBe(false)
    })

    it('goes on with an empty auth_session, which nothing needs, and reports it', async () => {
      patch(AS_METADATA, (json) => {
        json.interactive_authorization_endpoint = INTERACTIVE
      })
      issuer.routes[INTERACTIVE] = () => Response.json({ ...REDIRECT, auth_session: '' })
      await open()

      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      await wallet.issuance.startAuthorization(offer)

      expect(found((await wallet.exchanges.list())[0], 'vci.interactive_response.empty_parameter')).toEqual(['error'])
    })

    it('asks its authorization challenge endpoint, and takes an empty auth_session back', async () => {
      patch(AS_METADATA, (json) => {
        json.authorization_challenge_endpoint = CHALLENGE
        delete json.pushed_authorization_request_endpoint
        delete json.require_pushed_authorization_requests
      })
      issuer.routes[CHALLENGE] = () =>
        Response.json(
          { error: 'redirect_to_web', request_uri: 'urn:medusa:request-1', auth_session: '' },
          { status: 400 },
        )
      await open()

      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      await wallet.issuance.startAuthorization(offer)

      expect((await form(CHALLENGE)).has('scope')).toBe(false)
      expect(found((await wallet.exchanges.list())[0], 'vci.challenge_response.empty_parameter')).toEqual(['warning'])
    })

    it('sends no scope parameter with PAR, nor in the URL without PAR', async () => {
      await open()
      const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      await wallet.issuance.startAuthorization(offer)
      expect((await form(PAR)).has('scope')).toBe(false)

      patch(AS_METADATA, (json) => {
        delete json.pushed_authorization_request_endpoint
        delete json.require_pushed_authorization_requests
      })
      const plain = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
      const { authorizationUrl } = await wallet.issuance.startAuthorization(plain)
      expect(new URL(authorizationUrl).searchParams.has('scope')).toBe(false)
      expect(new URL(authorizationUrl).searchParams.get('issuer_state')).toBe('state-1')
    })
  })

  describe('that mixes types in one credential response', () => {
    const OTHER_DOCTYPE = 'org.medusa.other'
    beforeEach(() => {
      patch(ISSUER_METADATA, (json) => {
        Object.assign(configuration(json), { format: 'mso_mdoc', doctype: PID_DOCTYPE, vct: undefined })
        configuration(json).credential_signing_alg_values_supported = [-7]
        json.notification_endpoint = NOTIFICATION
      })
      issuer.routes[NOTIFICATION] = () => new Response(null, { status: 204 })
      issuer.routes[CREDENTIAL] = async (request) => {
        const holder = holderOf((await request.json()) as Json)
        const types = [PID_DOCTYPE, OTHER_DOCTYPE, PID_DOCTYPE]
        const credentials = await Promise.all(
          types.map(async (docType) => ({
            credential: await testIssuer.mdoc(undefined, { holder, signedAt: new Date(), docType }),
          })),
        )
        return Response.json({ credentials, notification_id: 'notification-1' })
      }
    })

    it.each([
      ['not strict', {}],
      ['strict', STRICT],
    ])('stores one credential for each type, names the types and notifies once, %s', async (_mode, options) => {
      await open(options)

      const credentials = await receive('pre-authorized_code')

      expect(credentials.map(({ type }) => type)).toEqual([PID_DOCTYPE, OTHER_DOCTYPE])
      expect(await wallet.credentials.list()).toHaveLength(2)
      expect(credentials.map(({ verificationReport }) => verificationReport?.findings.map(({ code }) => code))).toEqual(
        [[], ['issuance.credential.doctype_mismatch']],
      )
      const [exchange] = await wallet.exchanges.list()
      const mixed = exchange?.findings.filter(({ code }) => code === 'issuance.credential.types_mixed')
      expect(mixed).toEqual([
        expect.objectContaining({
          severity: 'warning',
          area: 'issuance',
          message: expect.stringContaining(`"${PID_DOCTYPE}", "${OTHER_DOCTYPE}"`),
        }),
      ])
      expect(issuer.requests.filter(({ url }) => url === NOTIFICATION)).toHaveLength(1)
    })
  })
})

describe('SD-JWT VCs of several types in one credential response', () => {
  it('are stored as one credential each, the type asked for verified', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'medusa-issuance-tolerance-'))
    const issuer = new FakeIssuer()
    issuer.routes[TOKEN] = () => Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
    issuer.routes[NONCE] = () => Response.json({ c_nonce: 'nonce-1' })
    issuer.routes[CREDENTIAL] = async (request) => {
      const holder = holderOf((await request.json()) as Json)
      const of = async (vct: string) => ({ credential: await testIssuer.sdJwtVc(undefined, holder, { vct }) })
      return Response.json({ credentials: [await of('urn:medusa:other'), await of(PID_VCT)] })
    }
    const wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
    try {
      const offer = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

      const credentials = await wallet.issuance.receivePreAuthorized(offer)

      expect(credentials.map(({ type, verification }) => [type, verification])).toEqual([
        ['urn:medusa:other', 'failed'],
        [PID_VCT, 'verified'],
      ])
      const [exchange] = await wallet.exchanges.list()
      expect(found(exchange, 'issuance.credential.types_mixed')).toEqual(['warning'])
      expect(found(exchange, 'issuance.credential.vct_mismatch')).toEqual(['warning'])
    } finally {
      await wallet.close()
      await rm(dir, { recursive: true, force: true })
    }
  })
})
