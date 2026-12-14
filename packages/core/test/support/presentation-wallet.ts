import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Kms } from '@credo-ts/core'
import { type Credential, openWallet, type Wallet, type WalletOptions } from '../../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './fake-issuer.js'
import { type FakeRequestOptions, FakeVerifier } from './fake-verifier.js'
import { PID_DOCTYPE, PID_VCT, type TestIssuer } from './test-issuer.js'

/*
 * A wallet that holds credentials from a FakeIssuer, bound to its own keys, and answers a FakeVerifier: what the
 * presentation tests share.
 */

export const SD_JWT_CLAIMS = {
  given_name: 'Ada',
  family_name: 'Lovelace',
  birthdate: '1815-12-10',
  address: { street_address: '12 St James Square', locality: 'London' },
}
export const MDOC_CLAIMS = { given_name: 'Ada', family_name: 'Lovelace', birth_date: '1815-12-10' }

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

/**
 * Makes the fake issuer issue an SD-JWT VC PID (`pid-sd-jwt`) or an mdoc PID (`pid-mdoc`) bound to the proof's key;
 * `sdJwtClaims` gives the claims of the next SD-JWT VC, default SD_JWT_CLAIMS.
 */
export function issuing(issuer: FakeIssuer, testIssuer: TestIssuer, sdJwtClaims: () => Record<string, unknown>) {
  issuer.routes[`${FAKE_ISSUER}/.well-known/openid-credential-issuer`] = () =>
    Response.json({
      credential_issuer: FAKE_ISSUER,
      credential_endpoint: `${FAKE_ISSUER}/credential`,
      nonce_endpoint: `${FAKE_ISSUER}/nonce`,
      credential_configurations_supported: {
        'pid-sd-jwt': {
          format: 'dc+sd-jwt',
          vct: PID_VCT,
          cryptographic_binding_methods_supported: ['jwk'],
          credential_signing_alg_values_supported: ['ES256'],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
        },
        'pid-mdoc': {
          format: 'mso_mdoc',
          doctype: PID_DOCTYPE,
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
        ? await testIssuer.mdoc(MDOC_CLAIMS, { holder, signedAt: new Date() })
        : await testIssuer.sdJwtVc(sdJwtClaims(), holder)
    return Response.json({ credentials: [{ credential }] })
  }
}

/** The parts of an SD-JWT VC presentation: the disclosed claim names and the KB-JWT payload. */
export function sdJwtPresentation(presentation: unknown) {
  const parts = String(presentation).split('~')
  const kbJwt = parts.at(-1) ?? ''
  const disclosed = parts
    .slice(1, -1)
    .map((disclosure) => (JSON.parse(Buffer.from(disclosure, 'base64url').toString()) as unknown[])[1])
  return { disclosed, kbJwt: decodeSegment(kbJwt.split('.')[1]) }
}

/** A wallet over a temporary store, a fake issuer to receive from and a fake verifier to present to. */
export class PresentationWallet {
  /** The claims of the next SD-JWT VC received. */
  sdJwtClaims: Record<string, unknown> = SD_JWT_CLAIMS

  private constructor(
    readonly dir: string,
    readonly issuer: FakeIssuer,
    readonly verifier: FakeVerifier,
    public wallet: Wallet,
  ) {}

  static async create(
    testIssuer: TestIssuer,
    options: Omit<WalletOptions, 'platform'> = {},
    fetch?: (next: typeof globalThis.fetch) => typeof globalThis.fetch,
  ): Promise<PresentationWallet> {
    const dir = await mkdtemp(join(tmpdir(), 'medusa-dcql-test-'))
    const issuer = new FakeIssuer()
    const next = fetch ? fetch(issuer.fetch) : issuer.fetch
    const verifier = await FakeVerifier.create({ next })
    const wallet = await openWallet({ platform: verifier.platform(join(dir, 'wallet.db')), ...options })
    const created = new PresentationWallet(dir, issuer, verifier, wallet)
    issuing(issuer, testIssuer, () => created.sdJwtClaims)
    return created
  }

  async receive(configuration: 'pid-sd-jwt' | 'pid-mdoc'): Promise<Credential> {
    const offer = this.issuer
      .offer('pre-authorized_code')
      .replace(encodeURIComponent('pid-sd-jwt'), encodeURIComponent(configuration))
    const [credential] = await this.wallet.issuance.receivePreAuthorized(await this.wallet.issuance.resolveOffer(offer))
    if (!credential) throw new Error('no credential received')
    return credential
  }

  async request(options: FakeRequestOptions) {
    return this.verifier.request(options)
  }

  async close(): Promise<void> {
    await this.wallet.close()
    await this.verifier.close()
    await rm(this.dir, { recursive: true, force: true })
  }
}
