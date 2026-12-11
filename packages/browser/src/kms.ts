import { type AgentContext, Kms } from '@credo-ts/core'
import { committed, KEYS, request, type WalletDatabase } from './database.js'

// The only key type: P-256, with ES256, what HAIP requires of holder keys, and ECDH-ES key agreement.
const CURVE = { name: 'ECDSA', namedCurve: 'P-256' } as const
const SIGNATURE = { name: 'ECDSA', hash: 'SHA-256' } as const
const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const

// The content encryptions of ECDH-ES (RFC 7518 §4.6, direct key agreement), with their key length in bits:
// what Credo encrypts an OpenID4VP `direct_post.jwt` response with. WebCrypto has no 192-bit AES in every browser.
const CONTENT_ENCRYPTION_BITS: Partial<Record<string, number>> = { A128GCM: 128, A256GCM: 256 }

// What the keys store holds. CryptoKeys survive structured clone, so the private key is stored as
// handles the page can sign and agree keys with but never read.
interface StoredKey {
  keyId: string
  publicJwk: Kms.KmsJwkPublicEc
  privateKey: CryptoKey
  publicKey: CryptoKey
  /** The same private key for ECDH; absent on a key stored before medusa agreed keys in the browser. */
  agreementKey?: CryptoKey
}

const utf8 = (text: string) => new TextEncoder().encode(text)

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

const uint32 = (value: number) => {
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, value)
  return bytes
}

// A field of the Concat KDF's OtherInfo: its length as 32 bits big-endian, then its bytes.
const lengthPrefixed = (bytes: Uint8Array) => concat(uint32(bytes.length), bytes)

/**
 * The Concat KDF (NIST SP 800-56A §5.8.1, SHA-256) as RFC 7518 §4.6.2 has ECDH-ES derive the content encryption key
 * of direct key agreement: AlgorithmID is the `enc`, PartyUInfo and PartyVInfo `apu` and `apv`, SuppPubInfo the
 * key length in bits. One round: 256 bits at most. Exported for its test against RFC 7518 Appendix C.
 */
export async function concatKdf(z: Uint8Array, enc: string, bits: number, apu?: Uint8Array, apv?: Uint8Array) {
  const otherInfo = concat(
    lengthPrefixed(utf8(enc)),
    lengthPrefixed(apu ?? new Uint8Array()),
    lengthPrefixed(apv ?? new Uint8Array()),
    uint32(bits),
  )
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', concat(uint32(1), z, otherInfo)))
  return digest.slice(0, bits / 8)
}

const isP256 = (jwk: { kty?: string; crv?: string } | undefined) => jwk?.kty === 'EC' && jwk.crv === 'P-256'

/**
 * Key management over WebCrypto: P-256 keys for ES256 and for ECDH-ES with AES-GCM, private keys non-extractable and
 * kept in IndexedDB.
 */
export class WebCryptoKeyManagementService implements Kms.KeyManagementService {
  static readonly backend = 'webcrypto'
  readonly backend = WebCryptoKeyManagementService.backend

  constructor(private readonly database: WalletDatabase) {}

  isOperationSupported(_agentContext: AgentContext, operation: Kms.KmsOperation): boolean {
    switch (operation.operation) {
      case 'createKey':
        return operation.type.kty === 'EC' && operation.type.crv === 'P-256'
      case 'sign':
      case 'verify':
        return operation.algorithm === 'ES256'
      case 'encrypt': {
        const { keyAgreement, encryption } = operation
        if (!keyAgreement || keyAgreement.algorithm !== 'ECDH-ES') return false
        if (!CONTENT_ENCRYPTION_BITS[encryption.algorithm]) return false
        return !('externalPublicJwk' in keyAgreement) || isP256(keyAgreement.externalPublicJwk)
      }
      case 'deleteKey':
      case 'randomBytes':
        return true
      default:
        return false
    }
  }

  async getPublicKey(_agentContext: AgentContext, keyId: string): Promise<Kms.KmsJwkPublic | null> {
    return (await this.find(keyId))?.publicJwk ?? null
  }

  async createKey<Type extends Kms.KmsCreateKeyType>(
    _agentContext: AgentContext,
    options: Kms.KmsCreateKeyOptions<Type>,
  ): Promise<Kms.KmsCreateKeyReturn<Type>> {
    if (options.type.kty !== 'EC' || options.type.crv !== 'P-256') {
      throw new Kms.KeyManagementAlgorithmNotSupportedError(
        `createKey for ${JSON.stringify(options.type)}`,
        this.backend,
      )
    }
    const keyId = options.keyId ?? crypto.randomUUID()
    if (await this.find(keyId)) throw new Kms.KeyManagementKeyExistsError(keyId, this.backend)

    // WebCrypto binds a key to one algorithm, and Credo asks for a P-256 key without saying whether it will sign
    // (a holder key) or agree a key (the ephemeral key of a `direct_post.jwt` response). So the key is generated
    // extractable once, read into two non-extractable handles, ECDSA and ECDH, and only those are kept.
    const generated = await crypto.subtle.generateKey(CURVE, true, ['sign', 'verify'])
    const {
      key_ops: _operations,
      ext: _extractable,
      ...material
    } = await crypto.subtle.exportKey('jwk', generated.privateKey)
    const [privateKey, agreementKey] = await Promise.all([
      crypto.subtle.importKey('jwk', material, CURVE, false, ['sign']),
      crypto.subtle.importKey('jwk', material, ECDH, false, ['deriveBits']),
    ])
    const publicKey = generated.publicKey
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
    const publicJwk = { kty, crv, x, y, kid: keyId } as Kms.KmsJwkPublicEc

    const transaction = (await this.database.open()).transaction(KEYS, 'readwrite')
    transaction.objectStore(KEYS).add({ keyId, publicJwk, privateKey, publicKey, agreementKey } satisfies StoredKey)
    await committed(transaction)
    return { keyId, publicJwk } as unknown as Kms.KmsCreateKeyReturn<Type>
  }

  importKey(): never {
    throw new Kms.KeyManagementAlgorithmNotSupportedError('importKey', this.backend)
  }

  async deleteKey(_agentContext: AgentContext, { keyId }: Kms.KmsDeleteKeyOptions): Promise<boolean> {
    if (!(await this.find(keyId))) return false
    const transaction = (await this.database.open()).transaction(KEYS, 'readwrite')
    transaction.objectStore(KEYS).delete(keyId)
    await committed(transaction)
    return true
  }

  async sign(_agentContext: AgentContext, { keyId, algorithm, data }: Kms.KmsSignOptions): Promise<Kms.KmsSignReturn> {
    if (algorithm !== 'ES256')
      throw new Kms.KeyManagementAlgorithmNotSupportedError(`sign with ${algorithm}`, this.backend)
    const key = await this.find(keyId)
    if (!key) throw new Kms.KeyManagementKeyNotFoundError(keyId, [this.backend])
    // WebCrypto returns the raw r || s form that JWS ES256 uses.
    return { signature: new Uint8Array(await crypto.subtle.sign(SIGNATURE, key.privateKey, new Uint8Array(data))) }
  }

  async verify(
    _agentContext: AgentContext,
    { key, algorithm, data, signature }: Kms.KmsVerifyOptions,
  ): Promise<Kms.KmsVerifyReturn> {
    if (algorithm !== 'ES256')
      throw new Kms.KeyManagementAlgorithmNotSupportedError(`verify with ${algorithm}`, this.backend)
    let publicKey: CryptoKey
    let publicJwk: Kms.KmsJwkPublic
    if (key.keyId !== undefined) {
      const stored = await this.find(key.keyId)
      if (!stored) throw new Kms.KeyManagementKeyNotFoundError(key.keyId, [this.backend])
      ;({ publicKey, publicJwk } = stored)
    } else {
      publicJwk = key.publicJwk
      publicKey = await crypto.subtle.importKey('jwk', publicJwk as JsonWebKey, CURVE, false, ['verify'])
    }
    const verified = await crypto.subtle.verify(SIGNATURE, publicKey, new Uint8Array(signature), new Uint8Array(data))
    return verified ? { verified: true, publicJwk } : { verified: false }
  }

  /**
   * ECDH-ES direct key agreement (RFC 7518 §4.6) between a key of this KMS and the recipient's P-256 public key, then
   * AES-GCM: what Credo encrypts an OpenID4VP `direct_post.jwt` response with. Nothing else.
   */
  async encrypt(
    _agentContext: AgentContext,
    { key, encryption, data }: Kms.KmsEncryptOptions,
  ): Promise<Kms.KmsEncryptReturn> {
    const keyAgreement = key.keyAgreement
    const bits = CONTENT_ENCRYPTION_BITS[encryption.algorithm]
    if (
      !keyAgreement ||
      keyAgreement.algorithm !== 'ECDH-ES' ||
      !('externalPublicJwk' in keyAgreement) ||
      !isP256(keyAgreement.externalPublicJwk) ||
      bits === undefined
    ) {
      throw new Kms.KeyManagementAlgorithmNotSupportedError(
        `encrypt with ${keyAgreement ? `${keyAgreement.algorithm} key agreement and ` : ''}${encryption.algorithm}`,
        this.backend,
      )
    }
    const stored = await this.find(keyAgreement.keyId)
    if (!stored) throw new Kms.KeyManagementKeyNotFoundError(keyAgreement.keyId, [this.backend])
    if (!stored.agreementKey) {
      throw new Kms.KeyManagementAlgorithmNotSupportedError(
        `ECDH-ES with key ${keyAgreement.keyId}, stored before medusa agreed keys in the browser`,
        this.backend,
      )
    }
    const { kty, crv, x, y } = keyAgreement.externalPublicJwk as Kms.KmsJwkPublicEc
    const recipient = await crypto.subtle.importKey('jwk', { kty, crv, x, y }, ECDH, false, [])
    const z = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, stored.agreementKey, 256),
    )
    const cek = await crypto.subtle.importKey(
      'raw',
      await concatKdf(z, encryption.algorithm, bits, keyAgreement.apu, keyAgreement.apv),
      'AES-GCM',
      false,
      ['encrypt'],
    )
    const iv = 'iv' in encryption && encryption.iv ? encryption.iv : crypto.getRandomValues(new Uint8Array(12))
    const aad = 'aad' in encryption ? encryption.aad : undefined
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: new Uint8Array(iv),
          ...(aad && { additionalData: new Uint8Array(aad) }),
          tagLength: 128,
        },
        cek,
        new Uint8Array(data),
      ),
    )
    return { encrypted: sealed.slice(0, -16), tag: sealed.slice(-16), iv }
  }

  decrypt(): never {
    throw new Kms.KeyManagementAlgorithmNotSupportedError('decrypt', this.backend)
  }

  randomBytes(_agentContext: AgentContext, { length }: Kms.KmsRandomBytesOptions): Kms.KmsRandomBytesReturn {
    return crypto.getRandomValues(new Uint8Array(length))
  }

  private async find(keyId: string): Promise<StoredKey | undefined> {
    const store = (await this.database.open()).transaction(KEYS, 'readonly').objectStore(KEYS)
    return (await request(store.get(keyId))) as StoredKey | undefined
  }
}
