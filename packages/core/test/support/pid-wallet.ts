import { Kms } from '@credo-ts/core'
import type { Credential, Wallet } from '../../src/index.js'
import { FAKE_ISSUER, type FakeIssuer } from './fake-issuer.js'
import { PID_DOCTYPE, PID_VCT, type TestIssuer } from './test-issuer.js'

/*
 * A wallet holding an SD-JWT VC PID (`pid-sd-jwt`) and an mdoc PID (`pid-mdoc`) bound to keys of its own KMS,
 * received from a FakeIssuer, for tests that present them.
 */

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

/** Makes `issuer` issue both PIDs, signed by `testIssuer`, bound to the proof's key. */
export function issuePids(issuer: FakeIssuer, testIssuer: TestIssuer): void {
  issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = () =>
    Response.json({
      credential_issuer: FAKE_ISSUER,
      credential_endpoint: `${FAKE_ISSUER}/credential`,
      nonce_endpoint: `${FAKE_ISSUER}/nonce`,
      credential_configurations_supported: {
        'pid-sd-jwt': {
          format: 'dc+sd-jwt',
          vct: PID_VCT,
          scope: 'pid-sd-jwt',
          cryptographic_binding_methods_supported: ['jwk'],
          credential_signing_alg_values_supported: ['ES256'],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
        },
        'pid-mdoc': {
          format: 'mso_mdoc',
          doctype: PID_DOCTYPE,
          scope: 'pid-mdoc',
          cryptographic_binding_methods_supported: ['cose_key'],
          credential_signing_alg_values_supported: [-7],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
        },
      },
    })
  issuer.routes[`${FAKE_ISSUER}/token`] = () =>
    Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 60 })
  issuer.routes[`${FAKE_ISSUER}/nonce`] = () => Response.json({ c_nonce: 'nonce-1' })
  issuer.routes[`${FAKE_ISSUER}/credential`] = async (request) => {
    const body = (await request.json()) as { credential_configuration_id: string; proofs: { jwt: string[] } }
    const { jwk } = decodeSegment((body.proofs.jwt[0] ?? '').split('.')[0]) as { jwk: unknown }
    const holder = Kms.PublicJwk.fromUnknown(jwk)
    const credential =
      body.credential_configuration_id === 'pid-mdoc'
        ? await testIssuer.mdoc({ given_name: 'Ada', family_name: 'Lovelace' }, { holder, signedAt: new Date() })
        : await testIssuer.sdJwtVc({ given_name: 'Ada', family_name: 'Lovelace' }, holder)
    return Response.json({ credentials: [{ credential }] })
  }
}

/** Receives one PID from `issuer` into `wallet`. */
export async function receivePid(
  wallet: Wallet,
  issuer: FakeIssuer,
  configuration: 'pid-sd-jwt' | 'pid-mdoc',
): Promise<Credential> {
  const offer = issuer
    .offer('pre-authorized_code')
    .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent(configuration))
  const [credential] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(offer))
  if (!credential) throw new Error('no credential received')
  return credential
}
