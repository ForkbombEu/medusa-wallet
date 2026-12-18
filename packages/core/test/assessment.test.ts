import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  type Finding,
  IssuanceError,
  OfferResolutionError,
  openWallet,
  type ResolvedOffer,
  StrictModeError,
  type Wallet,
} from '../src/index.js'
import { appendedUrl, offerParameters, wellKnownUrl } from '../src/issuance/assessment.js'
import {
  authorizationServerFindings,
  credentialOfferFindings,
  haipFindings,
  issuerMetadataFindings,
  offerParameterFindings,
} from '../src/issuance/assessment-checks.js'
import { FAKE_CONFIGURATION, FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'

const ISSUER_METADATA = `${FAKE_ISSUER}/.well-known/openid-credential-issuer`
const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const PRE_AUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'

/** Rewrites the JSON a route of the fake issuer answers. */
function patch(issuer: FakeIssuer, url: string, change: (json: Record<string, unknown>) => void) {
  const original = issuer.routes[url]
  if (!original) throw new Error(`no route ${url}`)
  issuer.routes[url] = async (request) => {
    const json = (await (await original(request)).json()) as Record<string, unknown>
    change(json)
    return Response.json(json)
  }
}

const codes = (findings: readonly Finding[] | undefined) => (findings ?? []).map((finding) => finding.code)
const errors = (findings: readonly Finding[]) => findings.filter((finding) => finding.severity === 'error')
const offerUri = (offer: Record<string, unknown>) =>
  `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`
const fetched = (issuer: FakeIssuer, url: string) => issuer.requests.filter((request) => request.url === url).length

describe('issuer assessment', () => {
  let dir: string
  let issuer: FakeIssuer
  const wallets: Wallet[] = []

  async function wallet(options: { strict?: boolean } = {}): Promise<Wallet> {
    const opened = await openWallet({
      platform: issuer.platform(join(dir, `wallet-${wallets.length}.db`)),
      ...(options.strict && { strict: { enabled: true, areas: ['issuance'] } }),
    })
    wallets.push(opened)
    return opened
  }

  /** The findings of resolving `uri`, whether Credo resolves it or not. */
  async function assess(uri: string): Promise<{ findings: Finding[]; offer?: ResolvedOffer; error?: unknown }> {
    try {
      const offer = await (await wallet()).issuance.resolveOffer(uri)
      return { findings: offer.findings, offer }
    } catch (error) {
      if (!(error instanceof OfferResolutionError)) throw error
      return { findings: error.findings, error }
    }
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-assessment-test-'))
    issuer = new FakeIssuer()
  })
  afterEach(async () => {
    for (const opened of wallets.splice(0)) await opened.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('finds no error in a well-formed issuer and fetches each document once', async () => {
    const { offer } = await assess(issuer.offer('pre-authorized_code'))

    expect(offer && errors(offer.findings)).toEqual([])
    expect(offer?.findings.every((finding) => finding.area === 'issuance' && finding.step === 'offer')).toBe(true)
    expect(offer?.documents).toEqual([
      expect.objectContaining({ kind: 'credential_issuer_metadata', url: ISSUER_METADATA, status: 200 }),
      expect.objectContaining({ kind: 'authorization_server_metadata', url: AS_METADATA, status: 200 }),
    ])
    // Credo's own requests for the same documents are answered from the assessment's.
    expect(fetched(issuer, ISSUER_METADATA)).toBe(1)
    expect(fetched(issuer, AS_METADATA)).toBe(1)
  })

  it("reports the maintainer's case all at once: no issuer in either metadata document", async () => {
    patch(issuer, ISSUER_METADATA, (json) => delete json.credential_issuer)
    patch(issuer, AS_METADATA, (json) => delete json.issuer)
    const target = await wallet()

    const error = await target.issuance.resolveOffer(issuer.offer('pre-authorized_code')).catch((caught) => caught)

    // Credo still fails on the first problem its parsing meets...
    expect(error).toBeInstanceOf(OfferResolutionError)
    expect((error as Error).message).toMatch(/Validation of metadata .* failed/)
    // ...but the assessment reported both, and the exchange keeps them.
    const failure = error as OfferResolutionError
    expect(codes(failure.findings)).toEqual(
      expect.arrayContaining(['vci.issuer_metadata.credential_issuer_missing', 'vci.as_metadata.issuer_missing']),
    )
    expect(failure.exchangeId).toBeDefined()
    const exchange = await target.exchanges.get(failure.exchangeId ?? '')
    expect(exchange?.status).toBe('failed')
    expect(exchange?.findings).toEqual(failure.findings)
  })

  it('reports an issuer identifier that is not the one the metadata was fetched for', async () => {
    patch(issuer, ISSUER_METADATA, (json) => {
      json.credential_issuer = 'https://other.medusa.test'
    })
    patch(issuer, AS_METADATA, (json) => {
      json.issuer = `${FAKE_ISSUER}/`
    })

    const { findings, error } = await assess(issuer.offer('pre-authorized_code'))

    expect(error).toBeInstanceOf(OfferResolutionError)
    expect(codes(findings)).toEqual(
      expect.arrayContaining(['vci.issuer_metadata.credential_issuer_mismatch', 'vci.as_metadata.issuer_mismatch']),
    )
  })

  it.each<[string, () => void, string]>([
    [
      'no credential_endpoint',
      () => patch(issuer, ISSUER_METADATA, (json) => delete json.credential_endpoint),
      'vci.issuer_metadata.credential_endpoint_missing',
    ],
    [
      'a plain http nonce_endpoint',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          json.nonce_endpoint = 'http://issuer.medusa.test/nonce'
        }),
      'vci.issuer_metadata.not_https',
    ],
    [
      'a dc+sd-jwt configuration without vct',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          delete (json.credential_configurations_supported as Record<string, Record<string, unknown>>)[
            FAKE_CONFIGURATION
          ]?.vct
        }),
      'vci.issuer_metadata.vct_missing',
    ],
    [
      'binding methods without proof types',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          delete (json.credential_configurations_supported as Record<string, Record<string, unknown>>)[
            FAKE_CONFIGURATION
          ]?.proof_types_supported
        }),
      'vci.issuer_metadata.proof_types_invalid',
    ],
    [
      'a batch size below 2',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          json.batch_credential_issuance = { batch_size: 1 }
        }),
      'vci.issuer_metadata.batch_invalid',
    ],
    [
      'response encryption without encryption_required',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          json.credential_response_encryption = { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A256GCM'] }
        }),
      'vci.issuer_metadata.encryption_invalid',
    ],
    [
      'a credential display without name',
      () =>
        patch(issuer, ISSUER_METADATA, (json) => {
          const configurations = json.credential_configurations_supported as Record<string, Record<string, unknown>>
          configurations[FAKE_CONFIGURATION] = {
            ...configurations[FAKE_CONFIGURATION],
            credential_metadata: { display: [{ locale: 'en' }] },
          }
        }),
      'vci.issuer_metadata.credential_metadata_invalid',
    ],
    [
      'no token_endpoint',
      () => patch(issuer, AS_METADATA, (json) => delete json.token_endpoint),
      'vci.as_metadata.token_endpoint_missing',
    ],
    [
      'no pre-authorized grant type',
      () =>
        patch(issuer, AS_METADATA, (json) => {
          json.grant_types_supported = ['authorization_code']
        }),
      'vci.as_metadata.grant_type_not_advertised',
    ],
    ['no Authorization Server Metadata', () => delete issuer.routes[AS_METADATA], 'vci.as_metadata.not_found'],
    [
      'metadata served as text/plain',
      () => {
        issuer.routes[AS_METADATA] = () =>
          new Response(JSON.stringify({ issuer: FAKE_ISSUER, token_endpoint: `${FAKE_ISSUER}/token` }), {
            headers: { 'content-type': 'text/plain' },
          })
      },
      'vci.as_metadata.content_type',
    ],
    [
      'an unreachable issuer metadata',
      () => {
        issuer.routes[ISSUER_METADATA] = () => {
          throw new TypeError('fetch failed')
        }
      },
      'vci.issuer_metadata.unreachable',
    ],
  ])('reports %s', async (_name, misbehave, code) => {
    misbehave()
    const { findings } = await assess(issuer.offer('pre-authorized_code'))

    expect(codes(findings)).toContain(code)
  })

  it('reports every problem of the offer itself, and an undefined configuration', async () => {
    const description = 'x'.repeat(301)
    const { findings, error } = await assess(
      offerUri({
        credential_issuer: FAKE_ISSUER,
        credential_configuration_ids: [FAKE_CONFIGURATION, 'unknown', 'unknown'],
        grants: {
          [PRE_AUTHORIZED]: {
            tx_code: { input_mode: 'digits', length: 0, description },
            authorization_server: FAKE_ISSUER,
          },
        },
      }),
    )

    expect(error).toBeInstanceOf(OfferResolutionError)
    expect(codes(findings)).toEqual(
      expect.arrayContaining([
        'vci.offer.credential_configuration_ids_invalid',
        'vci.offer.pre_authorized_code_missing',
        'vci.offer.tx_code_invalid',
        'vci.offer.credential_configuration_unknown',
        'vci.offer.authorization_server_unexpected',
      ]),
    )
    expect(findings.filter((finding) => finding.code === 'vci.offer.tx_code_invalid')).toHaveLength(3)
  })

  it('fetches an offer by reference once, and reports how it is served', async () => {
    const offerUrl = `${FAKE_ISSUER}/offer/1`
    const offer = { credential_issuer: FAKE_ISSUER, credential_configuration_ids: [FAKE_CONFIGURATION], grants: {} }
    issuer.routes[offerUrl] = () => new Response(JSON.stringify(offer), { headers: { 'content-type': 'text/plain' } })

    const { findings, error } = await assess(
      `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(offerUrl)}`,
    )

    // Credo refuses the media type; the assessment reported it and read the offer all the same.
    expect(error).toBeInstanceOf(OfferResolutionError)
    expect(codes(findings)).toEqual(expect.arrayContaining(['vci.offer.content_type', 'vci.offer.no_grants']))
    expect(fetched(issuer, offerUrl)).toBe(1)
  })

  it('does not fetch a plain http offer URI without allowInsecureHttp', async () => {
    const { findings } = await assess(
      'openid-credential-offer://?credential_offer_uri=http%3A%2F%2Fissuer.medusa.test%2Foffer',
    )

    expect(codes(findings)).toEqual(['vci.offer.not_https', 'vci.offer.not_fetched'])
    // The one request is Credo's own, as before the assessment: it alone decides what it fetches.
    expect(issuer.requests).toHaveLength(1)
  })

  it('reports metadata found only where the well-known suffix is appended', async () => {
    const tenant = `${FAKE_ISSUER}/tenant`
    issuer.routes[appendedUrl(tenant, '.well-known/openid-credential-issuer')] = () =>
      Response.json({
        credential_issuer: tenant,
        credential_endpoint: `${tenant}/credential`,
        credential_configurations_supported: {},
      })

    const { findings } = await assess(offerUri({ credential_issuer: tenant, credential_configuration_ids: ['x'] }))

    expect(codes(findings)).toContain('vci.issuer_metadata.legacy_location')
  })

  it('rates HAIP findings errors for a haip-vci:// offer, warnings otherwise', async () => {
    patch(issuer, AS_METADATA, (json) => delete json.dpop_signing_alg_values_supported)
    const haip = issuer.offer('pre-authorized_code').replace('openid-credential-offer://', 'haip-vci://')

    const plain = (await assess(issuer.offer('pre-authorized_code'))).findings
    const profiled = (await assess(haip)).findings

    expect(plain.find((finding) => finding.code === 'haip.vci.dpop_missing')?.severity).toBe('warning')
    expect(profiled.find((finding) => finding.code === 'haip.vci.dpop_missing')?.severity).toBe('error')
  })

  describe('strict mode for issuance', () => {
    // An error Credo does not mind: the server supports the authorization code grant without response types.
    beforeEach(() => patch(issuer, AS_METADATA, (json) => delete json.response_types_supported))

    it('refuses before the token request', async () => {
      const strict = await wallet({ strict: true })
      const offer = await strict.issuance.resolveOffer(issuer.offer('pre-authorized_code'))
      expect(codes(offer.findings)).toContain('vci.as_metadata.response_types_missing')

      const error = await strict.issuance.receivePreAuthorized(offer).catch((caught) => caught)

      expect(error).toBeInstanceOf(StrictModeError)
      expect(codes((error as StrictModeError).findings)).toEqual(['vci.as_metadata.response_types_missing'])
      expect(fetched(issuer, `${FAKE_ISSUER}/token`)).toBe(0)
      const exchange = await strict.exchanges.get((error as StrictModeError).exchangeId ?? '')
      expect(exchange?.status).toBe('failed')
    })

    it('refuses the authorization code flow before the pushed authorization request', async () => {
      const strict = await wallet({ strict: true })
      const offer = await strict.issuance.resolveOffer(issuer.offer('authorization_code'))

      await expect(strict.issuance.startAuthorization(offer)).rejects.toBeInstanceOf(StrictModeError)
      expect(fetched(issuer, `${FAKE_ISSUER}/par`)).toBe(0)
    })

    it('goes on without strict mode until the issuer fails, keeping the findings in the error and the exchange', async () => {
      const plain = await wallet()
      const offer = await plain.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

      const error = await plain.issuance.receivePreAuthorized(offer).catch((caught) => caught)

      expect(error).toBeInstanceOf(IssuanceError)
      expect(fetched(issuer, `${FAKE_ISSUER}/token`)).toBe(1)
      const failure = error as IssuanceError
      expect(codes(failure.findings)).toContain('vci.as_metadata.response_types_missing')
      const exchange = await plain.exchanges.get(failure.exchangeId ?? '')
      expect(exchange?.findings).toEqual(failure.findings)
    })
  })
})

describe('assessment checks', () => {
  it('builds well-known URLs by inserting the suffix, as the libraries do', () => {
    expect(wellKnownUrl('https://issuer.example/tenant/', '.well-known/openid-credential-issuer')).toBe(
      'https://issuer.example/.well-known/openid-credential-issuer/tenant',
    )
    expect(wellKnownUrl('https://issuer.example', '.well-known/oauth-authorization-server')).toBe(
      'https://issuer.example/.well-known/oauth-authorization-server',
    )
    expect(appendedUrl('https://issuer.example/tenant/', '.well-known/openid-configuration')).toBe(
      'https://issuer.example/tenant/.well-known/openid-configuration',
    )
  })

  it('reads the parameters of an offer of any scheme', () => {
    expect(
      offerParameters('haip-vci://?credential_offer_uri=https%3A%2F%2Fa.example').get('credential_offer_uri'),
    ).toBe('https://a.example')
  })

  it('checks an mso_mdoc configuration for its doctype', () => {
    const findings = issuerMetadataFindings(
      {
        credential_issuer: 'https://issuer.example',
        credential_endpoint: 'https://issuer.example/credential',
        credential_configurations_supported: { mdl: { format: 'mso_mdoc' } },
      },
      'https://issuer.example',
      ['mdl'],
    )

    expect(codes(findings)).toEqual(['vci.issuer_metadata.doctype_missing'])
  })

  it('rates plain http an error, a warning when allowInsecureHttp is on, and any other scheme an error', () => {
    const issuer = 'http://issuer.example'
    const offer = { credential_issuer: issuer, credential_configuration_ids: ['x'] }
    const metadata = {
      credential_issuer: issuer,
      credential_endpoint: `${issuer}/credential`,
      authorization_servers: [issuer],
      credential_configurations_supported: {},
    }
    const server = { issuer, token_endpoint: `${issuer}/token`, response_types_supported: ['code'] }
    const parameters = new URLSearchParams({ credential_offer_uri: `${issuer}/offer` })
    const severities = (allowInsecureHttp: boolean) =>
      [
        ...offerParameterFindings(parameters, { allowInsecureHttp }),
        ...credentialOfferFindings(offer, { allowInsecureHttp }),
        ...issuerMetadataFindings(metadata, issuer, [], { allowInsecureHttp }),
        ...authorizationServerFindings(
          server,
          issuer,
          { preAuthorized: true, authorizationCode: false },
          {
            allowInsecureHttp,
          },
        ),
      ]
        .filter((finding) => /not_https|credential_issuer_invalid|authorization_servers_invalid/.test(finding.code))
        .map((finding) => `${finding.code} ${finding.severity}`)
    const expected = (severity: string) => [
      `vci.offer.not_https ${severity}`,
      `vci.offer.credential_issuer_invalid ${severity}`,
      `vci.issuer_metadata.not_https ${severity}`,
      `vci.issuer_metadata.authorization_servers_invalid ${severity}`,
      `vci.as_metadata.not_https ${severity}`,
    ]

    expect(severities(false)).toEqual(expected('error'))
    expect(severities(true)).toEqual(expected('warning'))
    for (const credential_issuer of ['ftp://issuer.example', `${issuer}/?a=b`]) {
      expect(credentialOfferFindings({ ...offer, credential_issuer }, { allowInsecureHttp: true })).toContainEqual(
        expect.objectContaining({ code: 'vci.offer.credential_issuer_invalid', severity: 'error' }),
      )
    }
  })

  it('checks the HAIP 1.0 requirements on the issuer and its authorization server', () => {
    const findings = haipFindings(
      {
        credential_configurations_supported: {
          pid: {
            format: 'jwt_vc_json',
            cryptographic_binding_methods_supported: ['jwk'],
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['EdDSA'] } },
          },
        },
      },
      { identifier: 'https://as.example', metadata: { grant_types_supported: [PRE_AUTHORIZED] } },
      'error',
    )

    expect(codes(findings)).toEqual([
      'haip.vci.format_unsupported',
      'haip.vci.scope_missing',
      'haip.vci.nonce_endpoint_missing',
      'haip.vci.proof_es256_missing',
      'haip.vci.authorization_code_unsupported',
      'haip.vci.par_missing',
      'haip.vci.pkce_s256_missing',
      'haip.vci.dpop_missing',
      'haip.vci.iss_not_advertised',
      'haip.vci.wallet_attestation_not_advertised',
    ])
  })
})
