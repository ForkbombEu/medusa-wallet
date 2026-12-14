import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, Kms, LogLevel, type X509Certificate, X509KeyUsage } from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'
import { getOid4vcDecryptJweCallback } from '@credo-ts/openid4vc'
import { nodePlatform } from '@medusa-wallet/node'
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs'
import type { WalletPlatform } from '../../src/index.js'
import { encryptJwe, isP256PublicJwk } from '../../src/issuance/jwe.js'

export const FAKE_VERIFIER = 'https://verifier.medusa.test'
/** The DNS name in the verifier certificate's subjectAltName, for `x509_san_dns`. */
export const FAKE_VERIFIER_HOST = 'verifier.medusa.test'
export const FAKE_RESPONSE_URI = `${FAKE_VERIFIER}/response`

/** A DCQL query for an SD-JWT VC PID's names, as `TestIssuer.sdJwtVc` issues it (`PID_VCT`). */
export const FAKE_SD_JWT_PID_QUERY = {
  credentials: [
    {
      id: 'pid-sd-jwt',
      format: 'dc+sd-jwt',
      meta: { vct_values: ['urn:eudi:pid:1'] },
      claims: [{ path: ['given_name'] }, { path: ['family_name'] }],
    },
  ],
}

/** A DCQL query for an mdoc PID's names, as `TestIssuer.mdoc` issues it (`PID_DOCTYPE`). */
export const FAKE_MDOC_PID_QUERY = {
  credentials: [
    {
      id: 'pid-mdoc',
      format: 'mso_mdoc',
      meta: { doctype_value: 'eu.europa.ec.eudi.pid.1' },
      claims: [
        { path: ['eu.europa.ec.eudi.pid.1', 'given_name'] },
        { path: ['eu.europa.ec.eudi.pid.1', 'family_name'] },
      ],
    },
  ],
}

export type FakeClientIdPrefix = 'x509_san_dns' | 'x509_hash' | 'decentralized_identifier' | 'redirect_uri'

export interface FakeRequestOptions {
  dcqlQuery: Record<string, unknown>
  /** Default `redirect_uri` for a plain request, `x509_san_dns` for a signed one. */
  clientIdPrefix?: FakeClientIdPrefix
  /** Default `direct_post`. */
  responseMode?: 'direct_post' | 'direct_post.jwt'
  /** Default `by_reference`. */
  delivery?: 'plain' | 'by_value' | 'by_reference'
  /** For `by_reference`: sent as `request_uri_method` when given; the request endpoint answers GET and POST. */
  requestUriMethod?: 'get' | 'post' | string
  /**
   * How the request endpoint answers a POST (OpenID4VP 1.0 §5.10.1): it signs the Request Object afresh with the
   * `wallet_nonce` it received (`walletNonce`: `echo`, the default, `omit`, or a value to send instead) and, with
   * `encrypt`, encrypts it to the first key of the `wallet_metadata.jwks` it received, or to a key of its own when it
   * received none (`kid` overrides the kid it names).
   */
  post?: { walletNonce?: 'echo' | 'omit' | { value: string }; encrypt?: boolean; kid?: string }
  /** `transaction_data` entries, each encoded as base64url JSON. */
  transactionData?: Record<string, unknown>[]
  /** Request parameters added to, or replacing, the generated ones; `undefined` removes one. */
  parameters?: Record<string, unknown>
  /** JOSE header parameters added to, or replacing, those of a signed request; `undefined` removes one. */
  header?: Record<string, unknown>
}

export interface FakeRequest {
  /** The authorization request URI to give the wallet. */
  uri: string
  /** The request's parameters: the Request Object's claims for a signed request. */
  payload: Record<string, unknown>
  /** The signed Request Object, for `by_value` and `by_reference`. */
  requestObject?: string
}

/** An Authorization Response, or Error Response, the response endpoint received. */
export interface ReceivedResponse {
  /** The form parameters as POSTed. */
  form: Record<string, string>
  /** Its parameters: decrypted from `response` for `direct_post.jwt`; JSON-valued ones (`vp_token`) parsed. */
  payload: Record<string, unknown>
  /** Whether it came encrypted, as `direct_post.jwt` sends it. */
  encrypted: boolean
}

type Route = (request: Request) => Response | Promise<Response>

const base64Url = (value: Uint8Array | string) => Buffer.from(value).toString('base64url')

const defined = (value: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined))

// A form value that is JSON (an object, an array) is parsed; anything else stays a string.
function parseFormValue(value: string): unknown {
  if (!value.startsWith('{') && !value.startsWith('[')) return value
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

/**
 * An OpenID4VP 1.0 verifier for tests, answering through a fake fetch: it makes DCQL authorization requests plain, by
 * value or by reference (its Request Objects signed by an X.509 certificate with `verifier.medusa.test` in its
 * subjectAltName, or by a `did:jwk`), serves them at its request endpoint, and records what its response endpoint
 * receives, decrypting `direct_post.jwt`. It verifies no presentation: tests read `responses`. Requests it has no
 * route for go to `next`, e.g. a FakeIssuer's fetch, or answer 404.
 */
export class FakeVerifier {
  readonly requests: Request[] = []
  readonly responses: ReceivedResponse[] = []
  /** What the response endpoint answers; default 200 `{}`. Replace it, or call `refuse`, to make the verifier refuse. */
  answer: (received: ReceivedResponse) => Response | Promise<Response> = () => Response.json({})
  readonly routes: Record<string, Route>
  /** The forms POSTed to the request endpoint (`request_uri_method=post`), in order. */
  readonly posted: Record<string, string>[] = []
  private readonly requestObjects = new Map<string, string>()
  private readonly postAnswers = new Map<
    string,
    { header: Record<string, unknown>; payload: Record<string, unknown>; post: NonNullable<FakeRequestOptions['post']> }
  >()

  private constructor(
    private readonly agent: Agent,
    private readonly certificate: X509Certificate,
    private readonly encryptionJwk: Record<string, unknown>,
    private readonly did: string,
    private readonly x509Hash: string,
    private readonly next: typeof globalThis.fetch | undefined,
    /** The root that issued `certificate`, when the verifier was created with a certificate authority. */
    private readonly root: X509Certificate | undefined,
  ) {
    this.routes = {
      [FAKE_RESPONSE_URI]: (request) => this.receive(request),
    }
  }

  /**
   * With `certificateAuthority`, the verifier certificate is issued by a root of its own (`rootCertificateBase64`),
   * which `x5c` leaves out, as HAIP 1.0 has it; without, it is self-signed.
   */
  static async create({
    next,
    certificateAuthority = false,
  }: {
    next?: typeof globalThis.fetch
    certificateAuthority?: boolean
  } = {}): Promise<FakeVerifier> {
    const agent = new Agent({
      config: { logger: new ConsoleLogger(LogLevel.Off) },
      dependencies: agentDependencies,
      modules: {
        askar: new AskarModule({
          askar: askarNodeJS,
          store: {
            id: `verifier-${crypto.randomUUID()}`,
            key: 'verifier',
            database: { type: 'sqlite', config: { inMemory: true } },
          },
        }),
      },
    })
    await agent.initialize()

    const { publicJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    const signingKey = Kms.PublicJwk.fromPublicJwk(publicJwk)
    const subject = { commonName: 'Medusa Test Verifier', countryName: 'NL' }
    let root: X509Certificate | undefined
    let rootKey: Kms.PublicJwk | undefined
    if (certificateAuthority) {
      const { publicJwk: rootJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      rootKey = Kms.PublicJwk.fromPublicJwk(rootJwk)
      root = await agent.x509.createCertificate({
        authorityKey: rootKey,
        issuer: { commonName: 'Medusa Test Verifier CA', countryName: 'NL' },
        extensions: {
          basicConstraints: { ca: true },
          keyUsage: { usages: [X509KeyUsage.KeyCertSign] },
        },
      })
    }
    const certificate = await agent.x509.createCertificate({
      ...(root && rootKey
        ? { authorityKey: rootKey, subjectPublicKey: signingKey, issuer: root.subject, subject }
        : { authorityKey: signingKey, issuer: subject }),
      extensions: {
        subjectAlternativeName: { name: [{ type: 'dns', value: FAKE_VERIFIER_HOST }] },
        keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
      },
    })
    const { kty, crv, x, y } = publicJwk as Record<string, unknown>
    const did = `did:jwk:${base64Url(JSON.stringify({ kty, crv, x, y }))}`

    // The `x509_hash` client id: the base64url SHA-256 of the DER of the leaf certificate (OpenID4VP 1.0).
    const x509Hash = base64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', certificate.rawCertificate)))

    const kid = `verifier-enc-${crypto.randomUUID()}`
    const { publicJwk: encryptionJwk } = await agent.kms.createKey({ keyId: kid, type: { kty: 'EC', crv: 'P-256' } })
    const encryption = { ...encryptionJwk, kid, alg: 'ECDH-ES', use: 'enc' }
    return new FakeVerifier(agent, certificate, encryption, did, x509Hash, next, root)
  }

  readonly fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init)
    const path = request.url.split('?')[0] ?? ''
    const route = this.routes[path]
    const requestObject = this.requestObjects.get(path)
    if (!route && requestObject === undefined && this.next) return this.next(input, init)
    this.requests.push(request.clone())
    if (route) return route(request)
    const postAnswer = this.postAnswers.get(path)
    if (postAnswer && request.method === 'POST') return this.answerPost(request, postAnswer)
    if (requestObject !== undefined) {
      return new Response(requestObject, { headers: { 'content-type': 'application/oauth-authz-req+jwt' } })
    }
    return new Response('not found', { status: 404 })
  }) as typeof globalThis.fetch

  /** A Node.js wallet platform whose fetch reaches this verifier (and `next`). */
  platform(path: string): WalletPlatform {
    const platform = nodePlatform({ path })
    return { ...platform, dependencies: { ...platform.dependencies, fetch: this.fetch } }
  }

  /** The client id the verifier uses under `prefix`, prefix included. */
  clientId(prefix: FakeClientIdPrefix): string {
    switch (prefix) {
      case 'x509_san_dns':
        return `x509_san_dns:${FAKE_VERIFIER_HOST}`
      case 'x509_hash':
        return `x509_hash:${this.x509Hash}`
      case 'decentralized_identifier':
        return `decentralized_identifier:${this.did}`
      case 'redirect_uri':
        return `redirect_uri:${FAKE_RESPONSE_URI}`
    }
  }

  /** The verifier certificate, base64 DER, as in `x5c`. */
  get certificateBase64(): string {
    return this.certificate.toString('base64')
  }

  /** The root that issued the verifier certificate, base64 DER, when it was created with a certificate authority. */
  get rootCertificateBase64(): string | undefined {
    return this.root?.toString('base64')
  }

  /** Makes an authorization request; a signed one is served at the request endpoint for `by_reference`. */
  async request(options: FakeRequestOptions): Promise<FakeRequest> {
    const delivery = options.delivery ?? 'by_reference'
    const prefix = options.clientIdPrefix ?? (delivery === 'plain' ? 'redirect_uri' : 'x509_san_dns')
    const responseMode = options.responseMode ?? 'direct_post'
    const clientId = this.clientId(prefix)
    const encrypted = responseMode === 'direct_post.jwt'
    const payload = defined({
      client_id: clientId,
      response_type: 'vp_token',
      response_mode: responseMode,
      response_uri: FAKE_RESPONSE_URI,
      nonce: crypto.randomUUID(),
      state: crypto.randomUUID(),
      dcql_query: options.dcqlQuery,
      client_metadata: {
        vp_formats_supported: {
          'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] },
          mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] },
        },
        ...(encrypted && {
          jwks: { keys: [this.encryptionJwk] },
          encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        }),
      },
      ...(options.transactionData && {
        transaction_data: options.transactionData.map((entry) => base64Url(JSON.stringify(entry))),
      }),
      ...(delivery !== 'plain' && { aud: 'https://self-issued.me/v2', iat: Math.floor(Date.now() / 1000) }),
      ...options.parameters,
    })

    if (delivery === 'plain') {
      const query = new URLSearchParams()
      for (const [key, value] of Object.entries(payload)) {
        query.set(key, typeof value === 'string' ? value : JSON.stringify(value))
      }
      return { uri: `openid4vp://?${query}`, payload }
    }

    const header = defined({
      alg: 'ES256',
      typ: 'oauth-authz-req+jwt',
      ...(prefix === 'decentralized_identifier' ? { kid: `${this.did}#0` } : { x5c: [this.certificateBase64] }),
      ...options.header,
    })
    const requestObject = await this.sign(header, payload)
    if (delivery === 'by_value') {
      const query = new URLSearchParams({ client_id: clientId, request: requestObject })
      return { uri: `openid4vp://?${query}`, payload, requestObject }
    }
    const requestUri = `${FAKE_VERIFIER}/request/${crypto.randomUUID()}`
    this.requestObjects.set(requestUri, requestObject)
    if (options.post || options.requestUriMethod === 'post') {
      this.postAnswers.set(requestUri, { header, payload, post: options.post ?? {} })
    }
    const query = new URLSearchParams({
      client_id: clientId,
      request_uri: requestUri,
      ...(options.requestUriMethod && { request_uri_method: options.requestUriMethod }),
    })
    return { uri: `openid4vp://?${query}`, payload, requestObject }
  }

  /**
   * A request over the Digital Credentials API (OpenID4VP 1.0 Appendix A), as a page passes it in
   * `navigator.credentials.get({ digital: { requests: [it] } })`: unsigned parameters (no `client_id`), or a Request
   * Object signed under `clientIdPrefix` (default `x509_hash`) with `expected_origins` (default `[origin]`).
   */
  async dcApiRequest(options: {
    dcqlQuery: Record<string, unknown>
    origin: string
    signed?: boolean
    clientIdPrefix?: Exclude<FakeClientIdPrefix, 'redirect_uri'>
    /** Default `dc_api`. */
    responseMode?: 'dc_api' | 'dc_api.jwt'
    /** Parameters added to, or replacing, the generated ones; `undefined` removes one. */
    parameters?: Record<string, unknown>
  }): Promise<{ protocol: string; data: Record<string, unknown>; payload: Record<string, unknown> }> {
    const encrypted = options.responseMode === 'dc_api.jwt'
    const prefix = options.clientIdPrefix ?? 'x509_hash'
    const payload = defined({
      ...(options.signed && { client_id: this.clientId(prefix), expected_origins: [options.origin] }),
      response_type: 'vp_token',
      response_mode: options.responseMode ?? 'dc_api',
      nonce: crypto.randomUUID(),
      dcql_query: options.dcqlQuery,
      client_metadata: {
        vp_formats_supported: {
          'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] },
          mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] },
        },
        ...(encrypted && {
          jwks: { keys: [this.encryptionJwk] },
          encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        }),
      },
      ...options.parameters,
    })
    if (!options.signed) return { protocol: 'openid4vp-v1-unsigned', data: payload, payload }
    const header = {
      alg: 'ES256',
      typ: 'oauth-authz-req+jwt',
      ...(prefix === 'decentralized_identifier' ? { kid: `${this.did}#0` } : { x5c: [this.certificateBase64] }),
    }
    return { protocol: 'openid4vp-v1-signed', data: { request: await this.sign(header, payload) }, payload }
  }

  /** Decrypts a JWE encrypted to the verifier's response encryption key, e.g. a `dc_api.jwt` response. */
  async decrypt(jwe: string): Promise<Record<string, unknown>> {
    const result = await getOid4vcDecryptJweCallback(this.agent.context)(jwe)
    if (!result.decrypted) throw new Error('the verifier could not decrypt the JWE')
    return JSON.parse(result.payload) as Record<string, unknown>
  }

  /** Makes the response endpoint refuse what it receives, as a verifier refuses a presentation it cannot verify. */
  refuse(status = 400, body: Record<string, unknown> = { error: 'invalid_request', error_description: 'refused' }) {
    this.answer = () => Response.json(body, { status })
  }

  async close(): Promise<void> {
    await this.agent.shutdown()
  }

  // A compact ES256 JWS signed by the verifier's key, through Askar.
  private async sign(header: Record<string, unknown>, payload: Record<string, unknown>): Promise<string> {
    const input = `${base64Url(JSON.stringify(header))}.${base64Url(JSON.stringify(payload))}`
    const { signature } = await this.agent.kms.sign({
      keyId: this.certificate.keyId as string,
      algorithm: 'ES256',
      data: new TextEncoder().encode(input),
    })
    return `${input}.${base64Url(signature)}`
  }

  // A Request Object signed for this POST, with the wallet_nonce it carried, encrypted when asked.
  private async answerPost(
    request: Request,
    {
      header,
      payload,
      post,
    }: {
      header: Record<string, unknown>
      payload: Record<string, unknown>
      post: NonNullable<FakeRequestOptions['post']>
    },
  ): Promise<Response> {
    const form = Object.fromEntries(new URLSearchParams(await request.text()))
    this.posted.push(form)
    const walletNonce = post.walletNonce ?? 'echo'
    const nonce = walletNonce === 'omit' ? undefined : walletNonce === 'echo' ? form.wallet_nonce : walletNonce.value
    let body = await this.sign(header, defined({ ...payload, wallet_nonce: nonce }))
    if (post.encrypt) {
      const metadata = JSON.parse(form.wallet_metadata ?? '{}') as { jwks?: { keys?: Record<string, unknown>[] } }
      // Without a key from the wallet, one of its own: a verifier the wallet cannot decrypt.
      const key = metadata.jwks?.keys?.[0] ?? this.encryptionJwk
      if (!isP256PublicJwk(key)) return Response.json({ error: 'invalid_request' }, { status: 400 })
      body = await encryptJwe(body, key, 'A256GCM', { kid: post.kid ?? key.kid, cty: 'oauth-authz-req+jwt' })
    }
    return new Response(body, { headers: { 'content-type': 'application/oauth-authz-req+jwt' } })
  }

  private async receive(request: Request): Promise<Response> {
    const form = Object.fromEntries(new URLSearchParams(await request.text()))
    let payload: Record<string, unknown>
    const jwe = form.response
    if (jwe !== undefined) {
      const result = await getOid4vcDecryptJweCallback(this.agent.context)(jwe)
      if (!result.decrypted) return Response.json({ error: 'invalid_request' }, { status: 400 })
      payload = JSON.parse(result.payload) as Record<string, unknown>
    } else {
      payload = Object.fromEntries(Object.entries(form).map(([key, value]) => [key, parseFormValue(value)]))
    }
    const received: ReceivedResponse = { form, payload, encrypted: jwe !== undefined }
    this.responses.push(received)
    return this.answer(received)
  }
}
