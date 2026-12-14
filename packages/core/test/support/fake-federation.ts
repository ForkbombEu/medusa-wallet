import type { FederationJwk } from '../../src/index.js'

/**
 * An OpenID Federation for tests, answering through a fake fetch: entities with fresh P-256 keys, their
 * self-signed Entity Configurations and the Subordinate Statements their superiors serve from a fetch endpoint.
 * Statements are signed when requested, so a test can change claims or signers between requests.
 */

export interface FakeEntity {
  id: string
  kid: string
  privateKey: CryptoKey
  jwk: FederationJwk
}

/** Seconds since the epoch the federation's statements are issued around; pass `now` to the resolver. */
export const FEDERATION_NOW = 1_800_000_000

const base64Url = (bytes: Uint8Array | string) => Buffer.from(bytes).toString('base64url')

export async function fakeEntity(id: string): Promise<FakeEntity> {
  const { privateKey, publicKey } = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const { kty = 'EC', crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
  const kid = crypto.randomUUID()
  return { id, kid, privateKey, jwk: { kty, crv, x, y, kid, alg: 'ES256', use: 'sig' } }
}

/** A compact ES256 JWS of `payload` by `signer`, with `header` overriding the entity statement header. */
export async function signStatement(
  signer: FakeEntity,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const protectedHeader = { alg: 'ES256', typ: 'entity-statement+jwt', kid: signer.kid, ...header }
  const input = `${base64Url(JSON.stringify(protectedHeader))}.${base64Url(JSON.stringify(payload))}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signer.privateKey,
    new TextEncoder().encode(input),
  )
  return `${input}.${base64Url(new Uint8Array(signature))}`
}

export interface StatementOptions {
  /** Claims added to, or replacing, the defaults. */
  claims?: Record<string, unknown>
  /** Signs with this entity's key instead. */
  signer?: FakeEntity
  /** Header parameters replacing the defaults. */
  header?: Record<string, unknown>
}

type Route = () => Promise<Response>

export class FakeFederation {
  /** By full URL, query included. */
  readonly routes = new Map<string, Route>()
  readonly requested: string[] = []

  /** `now`: seconds since the epoch statements are issued around; default FEDERATION_NOW. */
  constructor(private readonly now = FEDERATION_NOW) {}

  readonly fetch = (async (input: string | URL | Request) => {
    const url = input instanceof Request ? input.url : String(input)
    this.requested.push(url)
    const route = this.routes.get(url)
    return route
      ? route()
      : Response.json({ error: 'not_found', error_description: 'Entity not found' }, { status: 404 })
  }) as typeof globalThis.fetch

  static fetchEndpoint = (entity: FakeEntity) => `${entity.id}/fetch`

  private serve(url: string, sign: () => Promise<string>) {
    this.routes.set(
      url,
      async () => new Response(await sign(), { headers: { 'content-type': 'application/entity-statement+jwt' } }),
    )
  }

  private claims(iss: string, sub: string, keys: FederationJwk[], extra: Record<string, unknown> = {}) {
    return { iss, sub, iat: this.now - 60, exp: this.now + 3600, jwks: { keys }, ...extra }
  }

  /**
   * Serves `entity`'s self-signed Entity Configuration, naming `superiors` as its `authority_hints`; with
   * `superiors` undefined it names none and is an anchor or intermediate with a fetch endpoint.
   */
  configuration(entity: FakeEntity, superiors?: FakeEntity[], options: StatementOptions & { metadata?: object } = {}) {
    const metadata = {
      federation_entity: { federation_fetch_endpoint: FakeFederation.fetchEndpoint(entity) },
      ...options.metadata,
    }
    this.serve(`${entity.id}/.well-known/openid-federation`, () =>
      signStatement(
        options.signer ?? entity,
        this.claims(entity.id, entity.id, [entity.jwk], {
          metadata,
          ...(superiors && { authority_hints: superiors.map((superior) => superior.id) }),
          ...options.claims,
        }),
        options.header,
      ),
    )
  }

  /** Serves the Subordinate Statement `superior` makes about `subject`, vouching for its key. */
  subordinate(superior: FakeEntity, subject: FakeEntity, options: StatementOptions = {}) {
    const url = new URL(FakeFederation.fetchEndpoint(superior))
    url.searchParams.set('sub', subject.id)
    this.serve(url.toString(), () =>
      signStatement(
        options.signer ?? superior,
        this.claims(superior.id, subject.id, [subject.jwk], options.claims),
        options.header,
      ),
    )
  }
}
