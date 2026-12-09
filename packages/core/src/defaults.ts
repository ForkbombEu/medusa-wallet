import type { FederationTrustAnchor } from './federation/types.js'

/**
 * Defaults the frontends start from. core never applies them on its own: `openWallet` uses only what the caller
 * passes, so a frontend that wants one of these passes it.
 */

/**
 * The OpenID Federation trust anchors the CLI and the web app use until the user configures their own: the Credimi
 * test federation, which capture-wallet's issuers belong to.
 *
 * Its keys are pinned, never fetched: this JWKS is the `jwks` of the Entity Configuration served at
 * https://federation.credimi.io/.well-known/openid-federation on 2026-12-09 (statement `iat` 1796822306,
 * 2026-12-09T13:18:26Z), which verified as self-signed (ES256) by this very key. The `kid` is the key's RFC 7638 JWK
 * thumbprint. When the anchor rotates its key, chains through it report `invalid` until this pin is updated.
 */
export const DEFAULT_FEDERATION_TRUST_ANCHORS: readonly FederationTrustAnchor[] = [
  {
    entityId: 'https://federation.credimi.io',
    jwks: {
      keys: [
        {
          kty: 'EC',
          kid: '95J7AyYs3Z8iG76fb5SWoBAKxlMckr6QV_fJ_Qnx9bo',
          use: 'sig',
          alg: 'ES256',
          crv: 'P-256',
          x: '2sasAI_nURiuRXeDn6KWiddbw51FP9P4jvo64K8ehak',
          y: 'D0QN3AQ9RNC1kv2n6ZPEODKchfUdxRx7lQT6799EUDk',
        },
      ],
    },
  },
]
