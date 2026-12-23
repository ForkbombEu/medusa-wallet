import { NativeAskar } from '@askar-ts/nodejs'
import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, Kms, LogLevel, type X509Certificate, X509KeyUsage } from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'

const base64Url = (value: Uint8Array | string) => Buffer.from(value).toString('base64url')

/**
 * Signs Credential Issuer Metadata as an issuer serving it as `application/jwt` (OpenID4VCI 1.0 §12.2.3) would: a P-256
 * key with a certificate issued by a test CA (`x5c`, the CA left out), an expired certificate for the same key, and a
 * DID (`did:jwk`) of it, all through an in-memory Askar agent.
 */
export class MetadataSigner {
  private constructor(
    private readonly agent: Agent,
    private readonly keyId: string,
    /** The signing key's public JWK, for a `jwk` header. */
    readonly publicJwk: Record<string, unknown>,
    /** The CA that issued the signing certificate, base64 DER: an issuer trust anchor in tests. */
    readonly rootBase64: string,
    /** The signing certificate, base64 DER, as in `x5c`. */
    readonly certificateBase64: string,
    /** The same key's certificate, expired a day ago. */
    readonly expiredBase64: string,
    /** A `did:jwk` of the signing key. */
    readonly did: string,
    /** A certificate of another key, issued by the same CA: the metadata does not verify with it. */
    readonly otherBase64: string,
  ) {}

  static async create(): Promise<MetadataSigner> {
    const agent = new Agent({
      config: { logger: new ConsoleLogger(LogLevel.Off) },
      dependencies: agentDependencies,
      modules: {
        askar: new AskarModule({
          askar: NativeAskar,
          store: {
            id: `metadata-signer-${crypto.randomUUID()}`,
            key: 'metadata-signer',
            database: { type: 'sqlite', config: { inMemory: true } },
          },
        }),
      },
    })
    await agent.initialize()
    const createKey = async () => {
      const { keyId, publicJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      return { keyId, publicJwk, key: Kms.PublicJwk.fromPublicJwk(publicJwk) }
    }
    const signing = await createKey()
    const rootKey = (await createKey()).key
    const root = await agent.x509.createCertificate({
      authorityKey: rootKey,
      issuer: { commonName: 'Medusa Test Issuer CA', countryName: 'NL' },
      extensions: { basicConstraints: { ca: true }, keyUsage: { usages: [X509KeyUsage.KeyCertSign] } },
    })
    const issue = (subjectPublicKey: Kms.PublicJwk, validity?: { notBefore: Date; notAfter: Date }) =>
      agent.x509.createCertificate({
        authorityKey: rootKey,
        subjectPublicKey,
        issuer: root.subject,
        subject: { commonName: 'Medusa Test Issuer', countryName: 'NL' },
        ...(validity && { validity }),
        extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
      })
    const day = 24 * 60 * 60 * 1000
    const base64 = (certificate: X509Certificate) => certificate.toString('base64')
    const { kty, crv, x, y } = signing.publicJwk as unknown as Record<string, string>
    return new MetadataSigner(
      agent,
      signing.keyId,
      { kty, crv, x, y },
      base64(root),
      base64(await issue(signing.key)),
      base64(
        await issue(signing.key, { notBefore: new Date(Date.now() - 30 * day), notAfter: new Date(Date.now() - day) }),
      ),
      `did:jwk:${base64Url(JSON.stringify({ kty, crv, x, y }))}`,
      base64(await issue((await createKey()).key)),
    )
  }

  /** The metadata as a compact ES256 JWS with `header` over the defaults (`alg`, `typ`). */
  async sign(header: Record<string, unknown>, payload: Record<string, unknown>): Promise<string> {
    const input = `${base64Url(JSON.stringify({ alg: 'ES256', typ: 'openidvci-issuer-metadata+jwt', ...header }))}.${base64Url(JSON.stringify(payload))}`
    const { signature } = await this.agent.kms.sign({
      keyId: this.keyId,
      algorithm: 'ES256',
      data: new TextEncoder().encode(input),
      expectedPublicJwk: null,
    })
    return `${input}.${base64Url(signature)}`
  }

  async close(): Promise<void> {
    await this.agent.shutdown()
  }
}
