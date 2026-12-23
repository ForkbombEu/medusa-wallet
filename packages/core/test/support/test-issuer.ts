import { NativeAskar } from '@askar-ts/nodejs'
import { AskarModule } from '@credo-ts/askar'
import {
  Agent,
  ConsoleLogger,
  JwsService,
  JwtPayload,
  Kms,
  LogLevel,
  StatusListCwt,
  type X509Certificate,
  X509KeyUsage,
} from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'
import { getOid4vcDecryptJweCallback, getOid4vcEncryptJweCallback } from '@credo-ts/openid4vc'
import { CoseKey } from '@owf/mdoc'

export const ISSUER_URL = 'https://issuer.medusa.test'
export const PID_VCT = 'urn:eudi:pid:1'
export const PID_DOCTYPE = 'eu.europa.ec.eudi.pid.1'

/** Who signs a Status List Token: the credential issuer's own key, or a status list key of its own. */
export type StatusListSigner = 'issuer' | 'status-list'

/** A Status List Token in JWT format, as `TestIssuer.statusListToken` signs it. */
export interface StatusListTokenOptions {
  signer?: StatusListSigner
  /** How the token names its key: its certificate (`x5c`, default) or the bare key (`jwk`), or nothing (`kid`). */
  keyIn?: 'x5c' | 'jwk' | 'kid'
  header?: Record<string, unknown>
  payload: Record<string, unknown>
}

/** A Status List Token in CWT format, as `TestIssuer.statusListCwt` signs it. */
export interface StatusListCwtOptions {
  signer?: StatusListSigner
  /** Leave out the `x5chain` (33) protected header, naming the key by `kid` (4) instead. */
  withoutX5chain?: boolean
  subject: string
  statuses: number[]
  bits?: 1 | 2 | 4 | 8
  issuedAt?: Date
  expiresAt?: Date
  ttl?: number
  aggregationUri?: string
}

/** ZLIB-compresses `statuses` packed `bits` per entry from the least significant bit, base64url: a `lst`. */
export async function encodeStatusList(statuses: number[], bits: 1 | 2 | 4 | 8 = 1): Promise<string> {
  const bytes = new Uint8Array(Math.ceil((statuses.length * bits) / 8))
  statuses.forEach((status, index) => {
    const position = index * bits
    bytes[Math.floor(position / 8)] = (bytes[Math.floor(position / 8)] ?? 0) | (status << (position % 8))
  })
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate'))
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer())
  return Buffer.from(compressed).toString('base64url')
}

/**
 * A throwaway Credo agent that signs SD-JWT VC and mdoc credentials, so core
 * tests can exercise storage and decoding without a network issuer.
 */
export class TestIssuer {
  private constructor(
    private readonly agent: Agent,
    private readonly certificate: X509Certificate,
    private readonly statusListCertificate: X509Certificate,
  ) {}

  static async create(): Promise<TestIssuer> {
    const agent = new Agent({
      config: { logger: new ConsoleLogger(LogLevel.Off) },
      dependencies: agentDependencies,
      modules: {
        askar: new AskarModule({
          askar: NativeAskar,
          store: {
            id: `issuer-${crypto.randomUUID()}`,
            key: 'issuer',
            database: { type: 'sqlite', config: { inMemory: true } },
          },
        }),
      },
    })
    await agent.initialize()

    const { publicJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    const issuerKey = Kms.PublicJwk.fromPublicJwk(publicJwk)
    const certificate = await agent.x509.createCertificate({
      authorityKey: issuerKey,
      issuer: { commonName: 'Medusa Test Issuer', countryName: 'NL' },
      extensions: {
        subjectAlternativeName: { name: [{ type: 'url', value: ISSUER_URL }] },
        keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
      },
    })
    const { publicJwk: statusListJwk } = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    const statusListKey = Kms.PublicJwk.fromPublicJwk(statusListJwk)
    const statusListCertificate = await agent.x509.createCertificate({
      authorityKey: statusListKey,
      issuer: { commonName: 'Medusa Test Status List' },
      extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
    })
    return new TestIssuer(agent, certificate, statusListCertificate)
  }

  /** The Credo agent itself, for tests that use its token status list support. */
  get credo(): Agent {
    return this.agent
  }

  /** The certificate `signer` signs with. */
  signerCertificate(signer: StatusListSigner = 'issuer'): X509Certificate {
    return signer === 'issuer' ? this.certificate : this.statusListCertificate
  }

  /** Signs a Status List Token with exactly the given payload and header, `typ` `statuslist+jwt` unless overridden. */
  async statusListToken({ signer = 'status-list', keyIn = 'x5c', header = {}, payload }: StatusListTokenOptions) {
    const certificate = this.signerCertificate(signer)
    return this.agent.dependencyManager.resolve(JwsService).createJwsCompact(this.agent.context, {
      payload: new JwtPayload({ additionalClaims: payload }),
      key: certificate.publicJwk,
      protectedHeaderOptions: {
        alg: 'ES256',
        typ: 'statuslist+jwt',
        ...(keyIn === 'x5c' && { x5c: [certificate.toString('base64')] }),
        ...(keyIn === 'jwk' && { jwk: certificate.publicJwk }),
        ...(keyIn === 'kid' && { kid: 'status-list-key' }),
        ...header,
      },
    })
  }

  /** Signs a Status List Token in CWT format (COSE_Sign1, ES256), `x5chain` in its protected header by default. */
  async statusListCwt(options: StatusListCwtOptions): Promise<Uint8Array> {
    const { signer = 'status-list', subject, statuses, bits = 1, aggregationUri } = options
    const certificate = this.signerCertificate(signer)
    const statusList = StatusListCwt.createFromStatusListAndSubject(
      { statusList: statuses, bitsPerStatus: bits, ...(aggregationUri !== undefined && { aggregationUri }) },
      subject,
    ).payload.getClaim(65533)
    const cwt = new StatusListCwt({
      payload: {
        subject,
        statusList,
        issuedAt: options.issuedAt ?? new Date(),
        ...(options.expiresAt !== undefined && { expirationTime: options.expiresAt }),
        ...(options.ttl !== undefined && { timeToLive: options.ttl }),
      },
      protectedHeaders: new Map<number, unknown>([
        [1, -7],
        ...(options.withoutX5chain
          ? [[4, new TextEncoder().encode('status-list-key')] as [number, unknown]]
          : [[33, [certificate.rawCertificate]] as [number, unknown]]),
      ]),
    })
    const sign = async ({ toBeSigned }: { toBeSigned: Uint8Array }) =>
      (
        await this.agent.kms.sign({
          keyId: certificate.keyId as string,
          algorithm: 'ES256',
          data: toBeSigned,
          expectedPublicJwk: null,
        })
      ).signature
    const signingKey = CoseKey.fromJwk(certificate.publicJwk.toJson() as Record<string, unknown>)
    return cwt.signAndEncode({ signingKey, algorithm: -7 }, { sign } as never)
  }

  /** A holder key generated by the issuer agent; good enough for storage tests. */
  private async holderKey() {
    const { publicJwk } = await this.agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    return Kms.PublicJwk.fromPublicJwk(publicJwk)
  }

  /**
   * Bound to `holder`, or to a key of its own. `registered` claims, e.g. `status`, are not selectively disclosable; an
   * `iss` among them replaces the one the issuer certificate names.
   */
  async sdJwtVc(
    claims: Record<string, unknown> = { given_name: 'Ada', family_name: 'Lovelace' },
    holder?: Kms.PublicJwk,
    registered: Record<string, unknown> = {},
  ): Promise<string> {
    const { compact } = await this.agent.sdJwtVc.sign({
      issuer: { method: 'x5c', x5c: [this.certificate], issuer: String(registered.iss ?? ISSUER_URL) },
      holder: { method: 'jwk', jwk: holder ?? (await this.holderKey()) },
      payload: { vct: PID_VCT, iat: 1_700_000_000, exp: 2_000_000_000, ...registered, ...claims },
      disclosureFrame: { _sd: Object.keys(claims) },
    })
    return compact
  }

  /**
   * Bound to `holder`, or to a key of its own; its MSO points at `status` when given. Signed on 2026-01-01 unless
   * `signedAt` says otherwise: receiving one needs a date within the validity of the fresh issuer certificate.
   */
  async mdoc(
    claims: Record<string, unknown> = { given_name: 'Ada', family_name: 'Lovelace' },
    {
      holder,
      status,
      signedAt = new Date('2026-01-01T00:00:00Z'),
      docType = PID_DOCTYPE,
    }: { holder?: Kms.PublicJwk; status?: { uri: string; idx: number }; signedAt?: Date; docType?: string } = {},
  ): Promise<string> {
    const mdoc = await this.agent.mdoc.sign({
      docType,
      holderKey: holder ?? (await this.holderKey()),
      ...(status && { statusInfo: { uri: status.uri, index: status.idx } }),
      issuerCertificate: this.certificate,
      namespaces: { [PID_DOCTYPE]: claims },
      validityInfo: {
        signed: signedAt,
        validFrom: signedAt,
        validUntil: new Date('2036-01-01T00:00:00Z'),
      },
    })
    return mdoc.base64Url
  }

  /**
   * A P-256 encryption key kept by Askar under `kid`, as an issuer publishes in `credential_request_encryption`: an
   * implementation of ECDH-ES independent from medusa's.
   */
  async encryptionKey(kid: string): Promise<Record<string, unknown>> {
    const { publicJwk } = await this.agent.kms.createKey({ keyId: kid, type: { kty: 'EC', crv: 'P-256' } })
    return { ...publicJwk, kid, alg: 'ECDH-ES', use: 'enc' }
  }

  /** Decrypts a JWE sent to a key of `encryptionKey`, named by the `kid` in its header. */
  async decrypt(jwe: string): Promise<string> {
    const { kid } = JSON.parse(Buffer.from(jwe.split('.')[0] ?? '', 'base64url').toString()) as { kid: string }
    const { publicKey } = await this.agent.kms.getPublicKey({ keyId: kid })
    const result = await getOid4vcDecryptJweCallback(this.agent.context)(jwe, { jwk: { ...publicKey, kid } as never })
    if (!result.decrypted) throw new Error('Askar could not decrypt the JWE')
    return result.payload
  }

  /** Encrypts `payload` to `jwk` (which needs a `kid`) with ECDH-ES, through Askar. */
  async encrypt(payload: string, jwk: Record<string, unknown>, enc: 'A128GCM' | 'A256GCM'): Promise<string> {
    const encrypt = getOid4vcEncryptJweCallback(this.agent.context)
    const { jwe } = await encrypt({ method: 'jwk', publicJwk: jwk as never, alg: 'ECDH-ES', enc }, payload)
    return jwe
  }

  async close(): Promise<void> {
    await this.agent.shutdown()
  }
}
