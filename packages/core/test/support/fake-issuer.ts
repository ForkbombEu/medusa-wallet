import { nodePlatform } from '@medusa-wallet/node'
import type { WalletPlatform } from '../../src/index.js'

export const FAKE_ISSUER = 'https://issuer.medusa.test'
export const FAKE_CONFIGURATION = 'pid-sd-jwt'
const PRE_AUTHORIZED_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'

type Route = (request: Request) => Response | Promise<Response>

/**
 * An OpenID4VCI issuer that is its own authorization server, answering through a fake fetch: metadata, PAR, token
 * and credential endpoints. Tests replace `routes` entries to make an endpoint misbehave.
 */
export class FakeIssuer {
  readonly requests: Request[] = []
  readonly routes: Record<string, Route> = {
    [`${FAKE_ISSUER}/.well-known/openid-credential-issuer`]: () =>
      Response.json({
        credential_issuer: FAKE_ISSUER,
        credential_endpoint: `${FAKE_ISSUER}/credential`,
        nonce_endpoint: `${FAKE_ISSUER}/nonce`,
        credential_configurations_supported: {
          [FAKE_CONFIGURATION]: {
            format: 'dc+sd-jwt',
            vct: 'urn:eudi:pid:1',
            scope: 'pid',
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
          },
        },
      }),
    [`${FAKE_ISSUER}/.well-known/oauth-authorization-server`]: () =>
      Response.json({
        issuer: FAKE_ISSUER,
        token_endpoint: `${FAKE_ISSUER}/token`,
        authorization_endpoint: `${FAKE_ISSUER}/authorize`,
        pushed_authorization_request_endpoint: `${FAKE_ISSUER}/par`,
        require_pushed_authorization_requests: true,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', PRE_AUTHORIZED_GRANT],
        dpop_signing_alg_values_supported: ['ES256'],
        code_challenge_methods_supported: ['S256'],
        'pre-authorized_grant_anonymous_access_supported': true,
      }),
    [`${FAKE_ISSUER}/par`]: () => Response.json({ request_uri: 'urn:medusa:par:1', expires_in: 60 }, { status: 201 }),
    [`${FAKE_ISSUER}/token`]: () => Response.json({ error: 'invalid_grant' }, { status: 400 }),
  }

  readonly fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init)
    this.requests.push(request.clone())
    const route = this.routes[request.url.split('?')[0] ?? '']
    return route ? route(request) : new Response('not found', { status: 404 })
  }) as typeof globalThis.fetch

  /** A Node.js wallet platform whose fetch reaches this issuer. */
  platform(path: string): WalletPlatform {
    const platform = nodePlatform({ path, key: 'secret' })
    return { ...platform, dependencies: { ...platform.dependencies, fetch: this.fetch } }
  }

  /** A by-value offer with the given grants. */
  offer(grants: 'pre-authorized_code' | 'authorization_code'): string {
    const offer = {
      credential_issuer: FAKE_ISSUER,
      credential_configuration_ids: [FAKE_CONFIGURATION],
      grants:
        grants === 'pre-authorized_code'
          ? { [PRE_AUTHORIZED_GRANT]: { 'pre-authorized_code': 'pre-code' } }
          : { authorization_code: { issuer_state: 'state-1' } },
    }
    return `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`
  }
}
