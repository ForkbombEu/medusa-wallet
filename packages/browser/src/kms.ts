import { type AgentContext, Kms } from '@credo-ts/core'
import { committed, KEYS, request, type WalletDatabase } from './database.js'

// The only key type and algorithm: P-256 with ES256, what HAIP requires of holder keys.
const CURVE = { name: 'ECDSA', namedCurve: 'P-256' } as const
const SIGNATURE = { name: 'ECDSA', hash: 'SHA-256' } as const

// What the keys store holds. CryptoKeys survive structured clone, so the private key is stored as a
// handle the page can sign with but never read.
interface StoredKey {
  keyId: string
  publicJwk: Kms.KmsJwkPublicEc
  privateKey: CryptoKey
  publicKey: CryptoKey
}

/** Key management over WebCrypto: P-256 / ES256 only, private keys non-extractable and kept in IndexedDB. */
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

    const { privateKey, publicKey } = await crypto.subtle.generateKey(CURVE, false, ['sign', 'verify'])
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
    const publicJwk = { kty, crv, x, y, kid: keyId } as Kms.KmsJwkPublicEc

    const transaction = (await this.database.open()).transaction(KEYS, 'readwrite')
    transaction.objectStore(KEYS).add({ keyId, publicJwk, privateKey, publicKey } satisfies StoredKey)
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

  encrypt(): never {
    throw new Kms.KeyManagementAlgorithmNotSupportedError('encrypt', this.backend)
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
